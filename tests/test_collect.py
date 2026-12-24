from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from botocore.exceptions import ClientError, EndpointConnectionError
from freezegun import freeze_time
from inventory import seed_everything

from aws_resource_audit import snapshot as snapshots
from aws_resource_audit.aws import collect as collect_module
from aws_resource_audit.aws.collect import RESOURCE_TYPES, collect
from aws_resource_audit.aws.session import Clients, Identity, gap_from
from aws_resource_audit.compare.changes import compare
from aws_resource_audit.errors import AccessError
from aws_resource_audit.model import Manager, Severity, Snapshot, Status

EAST, WEST = "us-east-1", "us-west-2"


def find(snapshot: Snapshot, type_: str) -> list[Any]:
    return list(snapshot.of_type(type_))


def coverage(snapshot: Snapshot, type_: str, region: str) -> Any:
    return next(c for c in snapshot.coverage if (c.type, c.region) == (type_, region))


class FaultyClients(Clients):
    """Answers chosen operations with an AWS error, at the HTTP layer, so retries really run.

    The operation "*" stands for every operation of every service in that region.
    """

    def __init__(self, faults: dict[tuple[str, str], Callable[[int], tuple[int, str] | None]]):
        super().__init__(max_attempts=3)
        self.calls: dict[tuple[str, str], int] = {}
        self._faults = faults

    def get(self, service: str, region: str) -> Any:
        client = super().get(service, region)
        for (operation, where), fault in self._faults.items():
            if where == region:
                event = f"before-send.{client.meta.service_model.service_id.hyphenize()}"
                client.meta.events.register_first(
                    event if operation == "*" else f"{event}.{operation}",
                    self._handler(operation, region, fault, client.meta.service_model.protocol),
                    unique_id=f"fault-{operation}-{region}",
                )
        return client

    def _handler(self, operation: str, region: str, fault: Any, protocol: str) -> Any:
        def respond(request: Any, **_: Any) -> AWSResponse | None:
            key = (operation, region)
            self.calls[key] = self.calls.get(key, 0) + 1
            answer = fault(self.calls[key])
            if answer is None:
                return None
            status, code = answer
            message = f"{code} for test (RequestId: 1b2c-{self.calls[key]})"
            error = f"<Error><Code>{code}</Code><Message>{message}</Message></Error>"
            body = {
                "ec2": f"<Response><Errors>{error}</Errors><RequestID>x</RequestID></Response>",
                "query": f"<ErrorResponse>{error}</ErrorResponse>",
                "rest-xml": error,
            }.get(protocol, json.dumps({"__type": code, "message": message}))
            response = AWSResponse(request.url, status, {"x-amzn-errortype": code}, None)
            response._content = body.encode()
            return response

        return respond


def always(status: int, code: str) -> Callable[[int], tuple[int, str]]:
    return lambda _: (status, code)


def test_collects_every_supported_type(aws):
    seed_everything()
    snapshot = collect(Clients(), [EAST])
    assert {r.type for r in snapshot.resources} == set(RESOURCE_TYPES)
    assert snapshot.gaps == []


def test_two_runs_over_the_same_account_write_the_same_bytes(aws):
    seed_everything()
    boto3.client("ec2", region_name=WEST).allocate_address(Domain="vpc")
    with freeze_time("2026-06-01"):
        first = snapshots.dumps(collect(Clients(), [WEST, EAST], concurrency=1))
        second = snapshots.dumps(collect(Clients(), [EAST, WEST], concurrency=8))
    assert first == second
    assert snapshots.dumps(snapshots.loads(first)) == first


def test_environment_values_never_reach_the_snapshot(aws):
    seed_everything()
    text = snapshots.dumps(collect(Clients(), [EAST]))
    assert "API_TOKEN" in text
    assert "hunter2" not in text


def test_a_denied_region_is_a_gap_and_the_other_region_is_complete(aws):
    for region in (EAST, WEST):
        boto3.client("ec2", region_name=region).create_volume(Size=8, AvailabilityZone=f"{region}a")
    clients = FaultyClients({("DescribeVolumes", WEST): always(403, "UnauthorizedOperation")})
    snapshot = collect(clients, [EAST, WEST])

    assert [v.region for v in find(snapshot, "ec2/volume")] == [EAST]
    entry = coverage(snapshot, "ec2/volume", WEST)
    assert entry.status is Status.FAILED
    assert entry.gaps[0].reason == "access-denied"
    assert entry.gaps[0].operation == "DescribeVolumes"
    assert coverage(snapshot, "ec2/volume", EAST).status is Status.COMPLETE
    assert coverage(snapshot, "ec2/instance", WEST).status is Status.COMPLETE
    assert clients.calls["DescribeVolumes", WEST] == 1, "a denial is final and is not retried"


DISABLED = "ap-east-1"


@pytest.mark.parametrize("regions", [[DISABLED, EAST], [EAST, DISABLED]])
def test_a_region_that_is_not_enabled_costs_only_itself(aws, regions):
    """Such a region rejects credentials that work everywhere else, whichever is named first."""
    seed_everything()
    # S3 has its own name for the same refusal.
    clients = FaultyClients(
        {
            ("*", DISABLED): always(403, "InvalidClientTokenId"),
            ("ListBuckets", DISABLED): always(403, "InvalidAccessKeyId"),
        }
    )
    snapshot = collect(clients, regions)

    assert {r.type for r in snapshot.resources if r.region == EAST} == set(RESOURCE_TYPES)
    assert {(c.region, c.status, c.gaps[0].reason) for c in snapshot.gaps} == {
        (DISABLED, Status.FAILED, "region-not-enabled")
    }


@pytest.mark.parametrize("code", ["InvalidAccessKeyId", "ServiceUnavailable"])
def test_buckets_are_listed_from_another_region_when_the_first_cannot(aws, code):
    boto3.client("s3").create_bucket(Bucket="assets")
    clients = FaultyClients({("ListBuckets", EAST): always(503, code)})
    snapshot = collect(clients, [EAST, WEST], types=["s3/bucket"])
    assert [b.id for b in snapshot.resources] == ["assets"]
    assert snapshot.gaps == []


def test_a_denied_bucket_list_is_not_asked_for_again_elsewhere(aws):
    denied = always(403, "AccessDenied")
    clients = FaultyClients({("ListBuckets", EAST): denied, ("ListBuckets", WEST): denied})
    snapshot = collect(clients, [EAST, WEST], types=["s3/bucket"])
    assert coverage(snapshot, "s3/bucket", "global").gaps[0].reason == "access-denied"
    assert clients.calls == {("ListBuckets", EAST): 1}


def test_throttling_is_retried_and_then_succeeds(aws):
    boto3.client("ec2").create_volume(Size=8, AvailabilityZone="us-east-1a")
    clients = FaultyClients(
        {("DescribeVolumes", EAST): lambda n: (503, "RequestLimitExceeded") if n < 3 else None}
    )
    snapshot = collect(clients, [EAST], types=["ec2/volume"])
    assert len(find(snapshot, "ec2/volume")) == 1
    assert snapshot.gaps == []
    assert clients.calls["DescribeVolumes", EAST] == 3


def test_throttling_that_outlasts_the_retries_is_a_gap(aws):
    clients = FaultyClients({("DescribeVolumes", EAST): always(503, "RequestLimitExceeded")})
    snapshot = collect(clients, [EAST], types=["ec2/volume", "ec2/instance"])
    gap = coverage(snapshot, "ec2/volume", EAST).gaps[0]
    assert (gap.reason, gap.code) == ("throttled", "RequestLimitExceeded")
    assert clients.calls["DescribeVolumes", EAST] == 3
    assert coverage(snapshot, "ec2/instance", EAST).status is Status.COMPLETE


def test_failure_after_the_first_page_keeps_that_page_and_is_partial(aws, monkeypatch):
    clients = Clients()
    pages = [
        {"Functions": [_function("one"), _function("two")], "NextMarker": "more"},
        ClientError({"Error": {"Code": "ServiceException", "Message": "down"}}, "ListFunctions"),
    ]

    def list_functions(self, operation, kwargs):
        if operation == "ListTags":
            return {"Tags": {}}
        page = pages.pop(0)
        if isinstance(page, Exception):
            raise page
        return page

    client = clients.get("lambda", EAST)
    monkeypatch.setattr(type(client), "_make_api_call", list_functions)
    snapshot = collect_without_sts(clients, monkeypatch, "lambda/function")
    assert [f.name for f in find(snapshot, "lambda/function")] == ["one", "two"]
    assert coverage(snapshot, "lambda/function", EAST).status is Status.PARTIAL


def test_every_page_is_read(aws, monkeypatch):
    seen = []

    def two_pages(self, operation, kwargs):
        if operation == "ListTags":
            return {"Tags": {}}
        seen.append(kwargs.get("Marker"))
        if kwargs.get("Marker") == "p2":
            return {"Functions": [_function("two")]}
        return {"Functions": [_function("one")], "NextMarker": "p2"}

    clients = Clients()
    monkeypatch.setattr(type(clients.get("lambda", EAST)), "_make_api_call", two_pages)
    snapshot = collect_without_sts(clients, monkeypatch, "lambda/function")
    assert seen == [None, "p2"]
    assert [f.name for f in find(snapshot, "lambda/function")] == ["one", "two"]


def test_ec2_lists_are_requested_in_pages_of_an_allowed_size(aws):
    clients = Clients()
    asked = {}
    clients.get("ec2", EAST).meta.events.register(
        "before-parameter-build.ec2",
        lambda params, model, **_: asked.update({model: params.get("MaxResults")}),
    )
    collect(clients, [EAST], [t for t in RESOURCE_TYPES if t.startswith("ec2/")])

    sizes = {model.name: size for model, size in asked.items()}
    # This one has no pages.
    assert sizes.pop("DescribeAddresses") is None
    # AWS documents this limit but leaves it out of the service model.
    assert sizes["DescribeLaunchTemplateVersions"] <= 200
    for model, size in asked.items():
        if model.name in sizes:
            limits = model.input_shape.members["MaxResults"].metadata
            assert limits.get("min", 5) <= size <= limits.get("max", 1000), model.name


def test_a_list_longer_than_a_page_is_read_to_the_end(aws):
    ec2 = boto3.client("ec2", region_name=EAST)
    for _ in range(12):
        ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)
    clients = Clients()
    tokens = []

    def small_pages(params, **_):
        tokens.append(params.get("NextToken"))
        params["MaxResults"] = 5

    clients.get("ec2", EAST).meta.events.register(
        "before-parameter-build.ec2.DescribeInstances", small_pages
    )
    snapshot = collect(clients, [EAST], ["ec2/instance"])
    assert len(tokens) == 3
    assert len(snapshot.resources) == 12


# Every call that reads one more detail of a listed resource: what it fills in, and for what.
DETAILS = [
    ("GetBucketTagging", "s3/bucket", "tags"),
    ("GetBucketVersioning", "s3/bucket", "versioning"),
    ("GetPublicAccessBlock", "s3/bucket", "public_access_block"),
    ("GetBucketEncryption", "s3/bucket", "encryption"),
    ("ListTags", "lambda/function", "tags"),
    ("ListTagsForResource", "logs/log-group", "tags"),
    ("DescribeListeners", "elb/load-balancer", "listeners"),
    ("DescribeTargetHealth", "elb/target-group", "targets"),
    ("DescribeTags", "elb/load-balancer", "tags"),
    ("DescribeTags", "elb/target-group", "tags"),
    ("DescribeTags", "elb/classic-load-balancer", "tags"),
]


@pytest.mark.parametrize(("operation", "type_", "field"), DETAILS)
def test_a_detail_that_could_not_be_read_is_unknown_not_empty(aws, operation, type_, field):
    seed_everything()
    clients = FaultyClients({(operation, EAST): always(403, "AccessDenied")})
    snapshot = collect(clients, [EAST], [type_])
    (item,) = snapshot.resources
    assert item.unknown == (field,)
    assert item.tags == {} or field != "tags"
    assert item.config.get(field) is None
    assert item.observed.get(field) is None
    (entry,) = snapshot.gaps
    assert entry.status is Status.COMPLETE, "the list itself is complete"
    assert [(g.field, g.resources, g.reason) for g in entry.gaps] == [(field, 1, "access-denied")]


def test_a_bucket_whose_region_could_not_be_read_is_kept(aws):
    """It may be in an audited region, so leaving it out would hide it."""
    boto3.client("s3").create_bucket(Bucket="assets")
    clients = FaultyClients({("GetBucketLocation", EAST): always(403, "AccessDenied")})
    snapshot = collect(clients, [EAST], ["s3/bucket"])
    assert [(b.region, b.unknown) for b in snapshot.resources] == [("unknown", ("region",))]


def test_a_new_bucket_is_reported_once_its_region_can_be_read(aws):
    baseline = collect(Clients(), [EAST], ["s3/bucket"])
    boto3.client("s3").create_bucket(Bucket="assets")
    clients = FaultyClients({("GetBucketLocation", EAST): always(403, "AccessDenied")})
    unread = compare(baseline, collect(clients, [EAST], ["s3/bucket"]))
    assert (unread.changes, unread.keep_baseline) == ([], True)

    read = compare(baseline, collect(Clients(), [EAST], ["s3/bucket"]))
    assert [(c.rule, c.severity, c.subject.id) for c in read.changes] == [
        ("resource-added", Severity.HIGH, "assets")
    ]
    assert not read.keep_baseline


def test_unreadable_tags_are_marked_unknown_not_empty(aws):
    boto3.client("s3").create_bucket(Bucket="one")
    boto3.client("s3").create_bucket(Bucket="two")
    clients = FaultyClients({("GetBucketTagging", EAST): always(403, "AccessDenied")})
    snapshot = collect(clients, [EAST], types=["s3/bucket"])
    assert [b.unknown for b in find(snapshot, "s3/bucket")] == [("tags",), ("tags",)]
    entry = coverage(snapshot, "s3/bucket", "global")
    assert entry.status is Status.COMPLETE, "the list itself is complete"
    assert [(g.field, g.resources) for g in entry.gaps] == [("tags", 2)]


@pytest.mark.parametrize("type_", ["elb/target-group", "elb/classic-load-balancer"])
def test_a_refused_call_for_the_tags_of_several_resources_counts_them_all(aws, type_):
    for name in ("one", "two", "three"):
        boto3.client("elbv2").create_target_group(Name=name, TargetType="lambda")
        boto3.client("elb").create_load_balancer(
            LoadBalancerName=name,
            Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstancePort": 80}],
            AvailabilityZones=[f"{EAST}a"],
        )
    clients = FaultyClients({("DescribeTags", EAST): always(403, "AccessDenied")})
    (entry,) = collect(clients, [EAST], [type_]).gaps
    assert [(g.field, g.resources) for g in entry.gaps] == [("tags", 3)]


def test_buckets_outside_the_audited_regions_are_left_out(aws):
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="here")
    s3.create_bucket(
        Bucket="elsewhere", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"}
    )
    snapshot = collect(Clients(), [EAST, WEST], types=["s3/bucket"])
    assert [b.id for b in find(snapshot, "s3/bucket")] == ["here"]


def test_disabled_images_are_requested(aws):
    """AWS leaves them out by default, which would make their snapshots look orphaned."""
    clients = Clients()
    asked = []
    clients.get("ec2", EAST).meta.events.register(
        "provide-client-params.ec2.DescribeImages", lambda params, **_: asked.append(params)
    )
    collect(clients, [EAST], ["ec2/image"])
    assert [p["IncludeDisabled"] for p in asked] == [True]


def test_launch_template_groups_are_read_by_id_and_by_name(aws):
    ec2 = boto3.client("ec2", region_name=EAST)
    for name, data in (
        ("a", {"SecurityGroups": ["legacy"], "SecurityGroupIds": ["sg-1"]}),
        ("b", {"NetworkInterfaces": [{"DeviceIndex": 0, "Groups": ["sg-2"]}]}),
    ):
        ec2.create_launch_template(LaunchTemplateName=name, LaunchTemplateData=data)
    snapshot = collect(Clients(), [EAST], ["ec2/launch-template"])
    groups = {t.name: t.config["security_groups"] for t in snapshot.resources}
    assert groups == {"a": ["legacy", "sg-1"], "b": ["sg-2"]}


def test_launch_template_keeps_its_snapshots(aws):
    data = {
        "BlockDeviceMappings": [
            {"DeviceName": "/dev/sdb", "Ebs": {"SnapshotId": "snap-1", "VolumeSize": 100}},
            {"DeviceName": "/dev/sdc", "Ebs": {"VolumeSize": 20}},
            {"DeviceName": "/dev/sdd", "NoDevice": ""},
        ]
    }
    boto3.client("ec2", region_name=EAST).create_launch_template(
        LaunchTemplateName="db", LaunchTemplateData=data
    )
    (template,) = collect(Clients(), [EAST], ["ec2/launch-template"]).resources
    assert template.config["snapshots"] == ["snap-1"]


def test_all_regions_are_listed_from_the_session_region(aws, monkeypatch):
    """Credentials for GovCloud or China do not work in us-east-1."""
    monkeypatch.setenv("AWS_REGION", WEST)
    clients = Clients()
    collect(clients, ["all"], ["ec2/elastic-ip"])
    assert ("sts", WEST) in clients._clients
    assert ("sts", EAST) not in clients._clients


def test_terminated_instances_are_not_inventory(aws):
    ec2 = boto3.client("ec2")
    created = ec2.run_instances(ImageId="ami-1", MinCount=2, MaxCount=2)["Instances"]
    ec2.terminate_instances(InstanceIds=[created[0]["InstanceId"]])
    snapshot = collect(Clients(), [EAST], types=["ec2/instance"])
    assert [i.id for i in snapshot.resources] == [created[1]["InstanceId"]]


@pytest.mark.parametrize(
    ("type_", "operation", "change"),
    [
        (
            "ec2/instance",
            "ec2.DescribeInstances",
            lambda r: r["Reservations"][0]["Instances"][0]["State"].update(Name="shutting-down"),
        ),
        *(
            (
                "ec2/nat-gateway",
                "ec2.DescribeNatGateways",
                lambda r, state=state: r["NatGateways"][0].update(State=state),
            )
            for state in ("deleting", "deleted")
        ),
    ],
    ids=["instance", "deleting gateway", "deleted gateway"],
)
def test_what_is_on_its_way_out_is_not_inventory(aws, type_, operation, change):
    """EC2 goes on listing it for up to an hour."""
    seed_everything()
    assert len(collect(Clients(), [EAST], [type_]).resources) == 1
    assert collect(altering(Clients(), operation, change), [EAST], [type_]).resources == ()


@pytest.mark.parametrize(
    ("deleted_with_it", "manager"), [(True, Manager("instance", "i-1")), (False, None)]
)
def test_a_volume_belongs_to_its_instance_only_if_it_goes_with_it(aws, deleted_with_it, manager):
    """A data volume that outlives the instance is somebody's, and losing it is a change."""
    boto3.client("ec2", region_name=EAST).create_volume(Size=8, AvailabilityZone="us-east-1a")
    attachment = {"InstanceId": "i-1", "DeleteOnTermination": deleted_with_it}
    clients = altering(
        Clients(),
        "ec2.DescribeVolumes",
        lambda reply: reply["Volumes"][0].update(Attachments=[attachment]),
    )
    (volume,) = collect(clients, [EAST], ["ec2/volume"]).resources
    assert volume.managed_by == manager


def test_rejected_credentials_stop_the_audit(aws):
    rejected = always(403, "InvalidClientTokenId")
    faults = {("GetCallerIdentity", EAST): rejected, ("GetCallerIdentity", WEST): rejected}
    with pytest.raises(AccessError, match="cannot authenticate"):
        collect(FaultyClients(faults), [EAST, WEST])


def test_gap_message_drops_the_parts_that_change_between_runs():
    error = ClientError(
        {
            "Error": {
                "Code": "UnauthorizedOperation",
                "Message": "You are not authorized. (Request ID: 11aa-22) "
                "Encoded authorization failure message: AAAABBBB",
            }
        },
        "DescribeVolumes",
    )
    assert gap_from(error).message == "You are not authorized."


def test_unreachable_endpoint_is_a_gap_reason():
    assert gap_from(EndpointConnectionError(endpoint_url="https://x")).reason == "unreachable"


@contextmanager
def server_answering(body: bytes, content_type: str) -> Iterator[str]:
    """A real HTTP server that answers every request with status 200 and this body."""

    class Handler(BaseHTTPRequestHandler):
        def answer(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = answer

        def log_message(self, *_: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


SERVICES = (
    "CLOUDWATCH_LOGS",
    "EC2",
    "ELASTIC_LOAD_BALANCING",
    "ELASTIC_LOAD_BALANCING_V2",
    "LAMBDA",
    "RDS",
    "S3",
)


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        (b"<html><body>Blocked by proxy policy</body></html>", "text/html"),
        (b"<html><body><p>Not well-formed<br></body>", "text/html"),
        (b"{}", "application/json"),
        (b"", "text/plain"),
    ],
)
def test_a_reply_that_is_not_from_aws_is_a_gap(aws, monkeypatch, body, content_type):
    """Such as a proxy's block page, sent with status 200. It must not read as an empty account."""
    seed_everything()
    with server_answering(body, content_type) as url:
        for service in SERVICES:
            monkeypatch.setenv(f"AWS_ENDPOINT_URL_{service}", url)
        snapshot = collect(Clients(max_attempts=1), [EAST])
    assert snapshot.resources == ()
    assert {c.status for c in snapshot.coverage} == {Status.FAILED}
    reasons = {c.type: c.gaps[0].reason for c in snapshot.coverage}
    # botocore takes a broken page from S3 for one of S3's own late errors.
    assert reasons.pop("s3/bucket") in ("unexpected-reply", "aws-error")
    assert set(reasons.values()) == {"unexpected-reply"}


def test_a_login_page_in_place_of_sts_is_not_an_identity(aws, monkeypatch):
    with server_answering(b"<html><body>Sign in</body></html>", "text/html") as url:
        monkeypatch.setenv("AWS_ENDPOINT_URL_STS", url)
        with pytest.raises(AccessError, match="not from AWS"):
            collect(Clients(max_attempts=1), [EAST])


def altering(clients: Clients, operation: str, change: Callable[[dict[str, Any]], Any]) -> Clients:
    service, name = operation.split(".")
    clients.get(service, EAST).meta.events.register(
        f"after-call.{service}.{name}", lambda parsed, **_: change(parsed)
    )
    return clients


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda parsed: parsed.pop("Volumes"), "unexpected-reply"),
        (lambda parsed: parsed["Volumes"][0].pop("Size"), "internal-error"),
    ],
    ids=["no list", "a volume without a size"],
)
def test_a_surprise_in_one_reply_costs_only_that_type(aws, caplog, change, reason):
    seed_everything()
    snapshot = collect(altering(Clients(), "ec2.DescribeVolumes", change), [EAST])
    (entry,) = snapshot.gaps
    assert (entry.type, entry.status, entry.gaps[0].reason) == (
        "ec2/volume",
        Status.FAILED,
        reason,
    )
    # A bug must stay visible to whoever can fix it.
    assert ("KeyError: 'Size'" in caplog.text) is (reason == "internal-error")


def test_a_blocked_call_costs_only_the_setting_it_was_for(aws):
    """When S3 redirects without naming the region, botocore looks it up with HeadBucket, which
    the read-only guard does not allow."""
    boto3.client("s3").create_bucket(Bucket="assets")
    clients = FaultyClients({("GetBucketVersioning", EAST): always(301, "PermanentRedirect")})
    snapshot = collect(clients, [EAST], ["s3/bucket"])
    (bucket,) = snapshot.resources
    assert bucket.unknown == ("versioning",)
    assert coverage(snapshot, "s3/bucket", "global").gaps[0].reason == "blocked"


def _function(name: str) -> dict[str, Any]:
    return {
        "FunctionName": name,
        "FunctionArn": f"arn:aws:lambda:{EAST}:123456789012:function:{name}",
        "LastModified": datetime(2026, 1, 1, tzinfo=UTC).isoformat(),
    }


def collect_without_sts(clients: Clients, monkeypatch: Any, *types: str) -> Snapshot:
    """For tests that replace the client's transport, which would also swallow the STS call."""
    identity = Identity("123456789012", "aws")
    monkeypatch.setattr(collect_module, "identify", lambda *_: (identity, EAST))
    return collect(clients, [EAST], types=types)
