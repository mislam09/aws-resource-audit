# AWS Resource Audit

A read-only audit for small teams running on AWS. It lists what is deployed across your regions and
reports:

- resources that are untagged or break your tag policy
- resources that look unused or orphaned, with the evidence, a confidence level and a next step
- what changed since an earlier snapshot, ranked by how much it matters
- where the deployed resources differ from Terraform or OpenTofu state

It runs from a terminal, a container or a GitHub workflow. It creates, changes and deletes nothing.

![HTML report for the demo account](docs/report.png)

The screenshot and the [sample report](docs/sample-report) come from a simulated account.

## Quick start

You need [uv](https://docs.astral.sh/uv/). This audits a recorded demo account and does not contact
AWS:

```sh
git clone https://github.com/mislam09/aws-resource-audit
cd aws-resource-audit
uv run aws-resource-audit audit --config demo/audit.yml \
  --snapshot demo/captured/current.json \
  --baseline demo/captured/baseline.json \
  --terraform-state demo/captured/terraform.tfstate \
  --output-dir demo-output
```

It exits with 1, because the demo has findings of high severity. Open `demo-output/report.html`.

For your own account, use any credentials that boto3 finds, ideally a role with only
[this policy](iam/read-only-policy.json):

```sh
uv run aws-resource-audit audit --profile audit --region us-east-1 --region eu-west-1 -o audit
```

`-o` writes `report.html`, `report.md`, `report.json` and `snapshot.json`. To see what changed next
time, copy the snapshot to another folder and pass the copy as `--baseline`. Each run replaces the
snapshot in its output folder, so a baseline in that place is refused. If the report says to keep the
current baseline, pass that one again. The run could not read something that may have changed, and a
change to something the baseline lacks cannot be seen. Snapshots list your infrastructure, so store
them as carefully as you would any internal document.

To compare with Terraform as well, write the state to a file and add
`--terraform-state state.json`. The file holds secrets, so delete it afterwards:

```sh
terraform show -json > state.json   # or: tofu show -json
```

To install the command, run `uv tool install .` in the clone. To use a container instead:

```sh
docker build -t aws-resource-audit .
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  --user "$(id -u):$(id -g)" -v "$PWD:/work" \
  aws-resource-audit audit --region us-east-1 -o audit
```

The container reads and writes files in the current folder, as your user.

## Commands

| Command | Purpose |
| --- | --- |
| `audit` | Read an account, or a saved `--snapshot`, and report on it |
| `snapshot FILE` | Read an account and only save what was found |
| `diff OLD NEW` | Compare two snapshots |
| `policy` | Print the IAM policy the audit needs |

| Exit code | Meaning |
| --- | --- |
| 0 | Everything was read, the baseline is complete, and nothing reached the `--fail-on` severity (default: high) |
| 1 | At least one item reached it |
| 2 | Bad arguments, configuration or input file, or the output cannot be written |
| 3 | Part of the account could not be read, or the baseline has such a gap; `--allow-incomplete` turns this into 0 |
| 4 | AWS could not be used at all, for example because the credentials are invalid |
| 5 | The program itself failed; it prints a traceback |

Settings such as the tag policy, age limits, suppressions and prices go in a YAML file. See
[examples/aws-audit.yml](examples/aws-audit.yml). Costs appear only if you supply the prices.

## What it checks

| Rule | Reports | Leaves alone |
| --- | --- | --- |
| `untagged`, `tag-policy` | No tags, or a required tag missing, empty or not allowed | Default and service-owned resources, network interfaces |
| `instance-stopped` | Stopped for 14 days or more | Auto Scaling warm pools |
| `volume-unattached` | Unattached and at least 7 days old | Volumes in use. Kubernetes claims get low confidence |
| `elastic-ip-unassociated` | Associated with nothing | |
| `network-interface-unattached` | Not attached | Interfaces that AWS services own |
| `security-group-unused` | Used by no interface, launch template, load balancer, database or function | Default groups, and groups named in the rules of a group in use |
| `nat-gateway-unrouted` | No route table points to it | |
| `snapshot-orphaned` | Made for an image that is now deregistered | Copies that somebody made, such as for disaster recovery |
| `snapshot-old` | Older than 180 days | Snapshots behind an image or launch template, or managed by a backup policy. Copies get low confidence |
| `load-balancer-idle` | No listeners, or no registered targets | Balancers that only redirect or return a fixed response |
| `target-group-unattached` | Belongs to no load balancer | |
| `db-instance-stopped` | Stopped | |
| `log-group-orphaned` | A Lambda log group whose function is gone or logs elsewhere | Lambda@Edge groups, and groups a function is configured to use |
| `resource-added`, `-removed`, `-changed`, `-replaced` | Differences from the baseline | Instances replaced by Auto Scaling and similar churn, which is only counted unless it exposes something to the internet |
| `drift-changed`, `-missing`, `-unmanaged` | Differences from Terraform state | Resources managed by CloudFormation, Auto Scaling or Kubernetes |

It reads 17 resource types: EC2 instances, volumes, snapshots, images, Elastic IPs, network
interfaces, security groups, NAT gateways, route tables and launch templates; application, network,
gateway and classic load balancers; target groups; RDS instances; Lambda functions; S3 buckets; and
CloudWatch log groups.

Drift is compared for `aws_instance`, `aws_ebs_volume`, `aws_eip`, `aws_network_interface`,
`aws_nat_gateway`, `aws_security_group` and its three kinds of rule resource,
`aws_default_security_group`, `aws_lb`, `aws_lb_target_group`, `aws_db_instance`,
`aws_lambda_function`, `aws_s3_bucket` and its versioning, encryption and public access resources,
and `aws_cloudwatch_log_group`. Other types in the state are counted and named in the report. A rule or
bucket setting is compared as part of its group or bucket. If that is in none of the given states, the
report lists the rule or setting as not checked.

## In a GitHub workflow

```yaml
permissions:
  contents: read
  id-token: write

steps:
  - uses: actions/checkout@v7
  - uses: aws-actions/configure-aws-credentials@v6
    with:
      role-to-assume: arn:aws:iam::111122223333:role/aws-resource-audit
      aws-region: us-east-1
  - uses: mislam09/aws-resource-audit@v0.3.0
    with:
      config: aws-audit.yml
      fail-on: high
```

The action builds the image, runs it as the runner's user with a read-only view of the workspace, and
adds the Markdown report to the job summary. The credentials come from OIDC, so no keys are stored.
Create the role with [this trust policy](iam/github-oidc-trust-policy.json) and
[this permission policy](iam/read-only-policy.json).

[examples/scheduled-audit.yml](examples/scheduled-audit.yml) is a complete workflow that also keeps
the snapshot for the next run to compare with, unless the run could not read something that may have
changed. [action.yml](action.yml) lists every input and output. The job summary and
artifacts describe your infrastructure, so run it in a private repository.

## How it works

**Read-only by construction.** Every AWS call passes a botocore hook that checks the operation
against a [fixed list](src/aws_resource_audit/aws/access.py). Anything else raises an error before a
request is sent. The IAM policy is generated from that list, and a test fails if a full audit uses
one operation more or fewer than the list contains.

**Gaps are recorded.** Each resource type in each region is read on its own, with pagination, bounded
concurrency and adaptive retries. If one is denied, throttled or unreachable, or answered by
something that is not AWS, such as a proxy's block page, the audit goes on and the report says what is
missing. Every later step consults that record. A region that failed is not
shown as deleted resources, a check whose inputs are incomplete is listed as not checked, and an
incomplete audit, or a comparison with an incomplete baseline, has its own exit code. A resource with
a setting that Terraform records and the audit could not read does not count as matching. If the tags
that would name a resource's owner could not be read, the report says so.

**Comparison works on normalised settings.** AWS and Terraform write the same thing differently: rule
order, `-1` against `all`, a rule inside a group or as its own resource, provider default tags. Both
are translated to one form first. Fields that change on their own, such as IP addresses and sizes of
stored logs, are kept as evidence and not compared.

**Secrets stay out.** State files contain secrets. Only the settings listed in
[mapping.py](src/aws_resource_audit/terraform/mapping.py) are read from them, and a value that
Terraform marks as sensitive is compared but shown as `(sensitive)`. That covers the comparison with
Terraform; a name or tag that AWS itself reports is shown wherever else it comes up. For Lambda
environment variables only the names are kept.

## Limits

- It has been tested against moto and OpenTofu, not against a live AWS account. moto differs from AWS
  in places, so expect to find some differences on the first real run.
- It judges whether something is attached or referenced, not whether it is busy. It does not read
  CloudWatch metrics or CloudTrail, and it does not judge whether functions, buckets, databases or
  running instances are used.
- AWS does not record when a volume was detached or an address released from its instance. Passing a
  baseline helps: a resource that was idle in both snapshots gets a higher confidence.
- Security groups can also be referenced from places it does not read, such as ECS services scaled to
  zero, old launch template versions and peered VPCs. The next step in the report says so. Of a launch
  template it reads the default and the latest version.
- Aurora clusters, ECS, EKS, DynamoDB, IAM and other services are not covered. One run reads one
  account.
- A changed value of a Lambda environment variable is not detected. Bucket policies, bucket ACLs and
  IAM policies are not read, so a change that makes a bucket public through them is not reported.
- A function or bucket that was deleted and created again under the same name, with the same settings,
  is not reported as a change. AWS gives a function no creation date, and a bucket's is not reliable.
- The account-level S3 public access block is not read. While it is on, a bucket that loses its own
  block is not exposed, and the change is still ranked high.
- If the audit loses access to something the baseline holds, or cannot read all settings of a new
  resource, the baseline is kept until it can. Each run then reports every change since that baseline,
  including those already reported. Start over with a new baseline if the loss is permanent.
- A resource that is deleted while the audit runs can be listed and then not be found. That is
  recorded as a gap, and the run counts as incomplete.
- Drift is measured against the state file, that is, the last applied configuration. It does not
  evaluate `.tf` files.

## Development

```sh
uv run pytest -n auto
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

The tests use moto and never contact AWS. CI also builds the image, applies the
[demo Terraform](demo) to a local moto server with OpenTofu, audits the result with the image, and
runs the action the way a workflow would.

## Performance

`benchmarks/scale.py` repeats the demo account until it has the wanted size, then times a complete
offline audit: findings, comparison with a baseline, Terraform drift and all reports.

| Resources | Findings | Time, median of 3 | Peak memory | HTML report |
| --- | --- | --- | --- | --- |
| 972 | 432 | 0.4 s | 63 MiB | 0.6 MiB |
| 9,990 | 4,440 | 0.9 s | 191 MiB | 6.3 MiB |

Measured on 2026-12-23 on an Apple M6 with macOS 27.2 and Python 3.13, using
`uv run python benchmarks/scale.py 1000` and `10000`. The machine was also doing other work, and at
busier moments the same runs took up to twice as long. Reading a real account takes longer. That
depends on AWS's response times and rate limits and has not been measured.

## License

[MIT](LICENSE)
