"""AWS clients, and the translation of AWS errors into recorded gaps."""

from __future__ import annotations

import logging
import os
import re
import threading
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Executor
from dataclasses import dataclass, field
from typing import Any

import boto3
import botocore.session
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound
from botocore.parsers import ResponseParserError

from aws_resource_audit import __version__
from aws_resource_audit.aws.access import AUDIT_OPERATIONS, ReadOnlyViolation, guard
from aws_resource_audit.errors import AccessError, AuditError
from aws_resource_audit.model import Gap


class UnexpectedReply(Exception):
    """A reply with status 200 that is not the answer, such as a proxy's block page."""

    def __init__(self, operation_name: str, message: str):
        super().__init__(message)
        self.operation_name = operation_name


AwsError = (ClientError, BotoCoreError, ResponseParserError, UnexpectedReply)

_log = logging.getLogger(__name__)

_REASONS = {
    "access-denied": {
        "AccessDenied",
        "AccessDeniedException",
        "AuthorizationError",
        "UnauthorizedOperation",
    },
    "expired-credentials": {"ExpiredToken", "ExpiredTokenException", "RequestExpired"},
    # A region that is not enabled rejects credentials that work everywhere else.
    "region-not-enabled": {
        "AuthFailure",
        "InvalidAccessKeyId",
        "InvalidClientTokenId",
        "OptInRequired",
        "UnrecognizedClientException",
    },
    "throttled": {
        "BandwidthLimitExceeded",
        "LimitExceededException",
        "PriorRequestNotComplete",
        "RequestLimitExceeded",
        "RequestThrottled",
        "RequestThrottledException",
        "SlowDown",
        "Throttling",
        "ThrottledException",
        "ThrottlingException",
        "TooManyRequestsException",
    },
}


def error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "Unknown"))
    return type(error).__name__


_REQUEST_ID_HEADERS = ("x-amzn-requestid", "x-amz-request-id")
_REQUEST_ID_ELEMENT = re.compile(rb"<requestid>", re.IGNORECASE)


def _check_reply(**event: Any) -> None:
    """Refuse a success that AWS did not send.

    botocore looks for the elements it knows and ignores the rest, so it reads a well-formed
    HTML page as an empty list. Every AWS service sends a request ID, and nothing else does.
    The calls that fetch credentials are left alone: a wrong answer there fails by itself.
    """
    reply, model = event["response_dict"], event["operation_model"]
    if (
        (model.service_model.service_name, model.name) in AUDIT_OPERATIONS
        and reply["status_code"] < 300
        and not any(name in reply["headers"] for name in _REQUEST_ID_HEADERS)
        and not _REQUEST_ID_ELEMENT.search(reply["body"])
    ):
        kind = reply["headers"].get("Content-Type", "no content type")
        raise UnexpectedReply(
            model.name, f"the reply is not from AWS: it has no request ID ({kind})"
        )


def _reason(error: Exception) -> str:
    code = error_code(error)
    for reason, codes in _REASONS.items():
        if code in codes:
            return reason
    if isinstance(error, ClientError):
        return "aws-error"
    if isinstance(error, NoCredentialsError):
        return "no-credentials"
    if isinstance(error, UnexpectedReply | ResponseParserError):
        return "unexpected-reply"
    if isinstance(error, ReadOnlyViolation):
        return "blocked"
    return "unreachable" if isinstance(error, BotoCoreError) else "internal-error"


def _message(error: Exception) -> str:
    text = str(error)
    if isinstance(error, ClientError):
        text = str(error.response.get("Error", {}).get("Message", "")) or text
    # EC2 appends a kilobyte-long encoded blob, and several services append a request ID that
    # would make two otherwise equal snapshots differ.
    text = re.split(r"\s*Encoded authorization failure message", text)[0]
    text = re.sub(r"\s*\(?Request ?ID:? ?[0-9A-Za-z-]+\)?", "", text, flags=re.IGNORECASE)
    return text.strip()[:400]


def gap_from(
    error: Exception, operation: str = "", field_name: str = "", resources: int = 0
) -> Gap:
    """Record a failure. One that nobody foresaw is a gap too, but its traceback is logged."""
    if isinstance(error, ClientError | UnexpectedReply):
        operation = error.operation_name
    if _reason(error) == "internal-error":
        _log.error("Unexpected error while reading %s", operation or field_name, exc_info=error)
    return Gap(
        operation=operation,
        reason=_reason(error),
        code=error_code(error),
        message=_message(error),
        field=field_name,
        resources=resources,
    )


class Clients:
    """Creates and caches read-only clients. boto3 clients are thread-safe; sessions are not."""

    def __init__(self, profile: str | None = None, max_attempts: int = 8, connections: int = 10):
        core = botocore.session.Session(profile=profile)
        guard(core)
        core.register("before-parse", _check_reply, unique_id="reply-from-aws")
        self._session = boto3.Session(botocore_session=core)
        self.default_region = os.environ.get("AWS_REGION") or self._session.region_name
        self._config = Config(
            retries={"mode": "adaptive", "total_max_attempts": max_attempts},
            connect_timeout=5,
            read_timeout=30,
            max_pool_connections=connections,
            user_agent_extra=f"aws-resource-audit/{__version__}",
        )
        self._lock = threading.Lock()
        self._clients: dict[tuple[str, str], Any] = {}

    def get(self, service: str, region: str) -> Any:
        with self._lock:
            key = (service, region)
            if key not in self._clients:
                self._clients[key] = self._session.client(
                    service, region_name=region, config=self._config
                )
            return self._clients[key]


@dataclass(frozen=True)
class Identity:
    account_id: str
    partition: str


def identify(clients: Clients, regions: Iterable[str]) -> tuple[Identity, str]:
    """Confirm that the credentials work, and in which region.

    A refusal from one region says little, because the region may not be enabled. A refusal from
    all of them means nothing can be read.
    """
    refusals: dict[str, str] = {}
    for region in regions:
        try:
            caller = clients.get("sts", region).get_caller_identity()
        except AwsError as error:
            refusals.setdefault(error_code(error), _message(error))
        else:
            return Identity(caller["Account"], caller["Arn"].split(":")[1]), region
    raise AccessError(f"cannot authenticate to AWS: {'; '.join(refusals.values())}")


def make_clients(profile: str | None, max_attempts: int, connections: int) -> Clients:
    try:
        return Clients(profile, max_attempts, connections)
    except ProfileNotFound as error:
        raise AuditError(str(error)) from error


def enabled_regions(clients: Clients, home: str) -> list[str]:
    try:
        found = clients.get("ec2", home).describe_regions()["Regions"]
    except AwsError as error:
        raise AccessError(
            f"cannot list the account's regions ({error_code(error)}): {_message(error)}. "
            "Name the regions in the configuration instead of using 'all'."
        ) from error
    return sorted(r["RegionName"] for r in found)


@dataclass
class Scope:
    """What a collector needs to read one region, and where it reports what it could not read."""

    clients: Clients
    identity: Identity
    region: str
    regions: tuple[str, ...]
    details: Executor
    field_gaps: list[Gap] = field(default_factory=list)

    def client(self, service: str, region: str | None = None) -> Any:
        return self.clients.get(service, region or self.region)

    def pages(self, service: str, operation: str, key: str, **kwargs: Any) -> Iterator[Any]:
        """Yield items page by page, so items read before a failure are kept."""
        paginator = self.client(service).get_paginator(operation)
        for page in paginator.paginate(**kwargs):
            if key not in page:
                raise UnexpectedReply(operation, f"the reply has no {key}")
            yield from page[key]

    def arn(self, service: str, resource: str) -> str:
        return (
            f"arn:{self.identity.partition}:{service}:{self.region}"
            f":{self.identity.account_id}:{resource}"
        )

    def read_field(
        self, unknown: list[str], name: str, call: Callable[[], Any], resources: int = 1
    ) -> Any:
        """Read one extra attribute, of as many resources as the call covers.

        On failure, mark it unknown and keep the resources.
        """
        try:
            return call()
        except Exception as error:
            unknown.append(name)
            self.field_gaps.append(gap_from(error, field_name=name, resources=resources))
            return None
