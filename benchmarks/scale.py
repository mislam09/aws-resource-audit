"""Times an audit of a large account, built by repeating the recorded demo account.

Every copy gets its own IDs and names, so findings, changes and drift grow with the account. Names
are not changed in the state, so named resources such as buckets are reported as missing from it.
Usage: uv run python benchmarks/scale.py [RESOURCES]
"""

from __future__ import annotations

import json
import re
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEMO = Path(__file__).parent.parent / "demo"
# The random part of an AWS ID, and the names and ARN suffixes that must stay unique.
AWS_ID = re.compile(
    r"\b((?:i|vol|snap|ami|eni|sg|nat|rtb|lt|eipalloc|subnet|vpc)-)([0-9a-f]{8,17})"
)
NAMED = ("elb/", "lambda/", "logs/", "rds/", "s3/")


def copies(text: str, count: int) -> list[Any]:
    """The same JSON document with the IDs shifted for each copy."""
    return [
        json.loads(AWS_ID.sub(lambda m, n=n: f"{m[1]}{n:05x}{m[2][5:]}", text))
        for n in range(count)
    ]


def rename(item: dict[str, Any], n: int) -> dict[str, Any]:
    if item["type"].startswith(NAMED):
        item["id"] += f"-{n}"
        item["arn"] += f"-{n}"
        if "load_balancers" in item["observed"]:
            item["observed"]["load_balancers"] = [
                f"{arn}-{n}" for arn in item["observed"]["load_balancers"]
            ]
    return item


def enlarge(source: Path, target: Path, count: int) -> int:
    body = json.loads(source.read_text())
    body["resources"] = [
        rename(item, n)
        for n, copy in enumerate(copies(json.dumps(body["resources"]), count))
        for item in copy
    ]
    target.write_text(json.dumps(body))
    return len(body["resources"])


def enlarge_state(source: Path, target: Path, count: int) -> None:
    body = json.loads(source.read_text())
    body["resources"] = [
        {**item, "module": f"module.copy[{n}]" + (f".{item['module']}" if "module" in item else "")}
        for n, copy in enumerate(copies(json.dumps(body["resources"]), count))
        for item in copy
    ]
    target.write_text(json.dumps(body))


def main() -> None:
    wanted = int(sys.argv[1]) if len(sys.argv) > 1 else 10_000
    recorded = DEMO / "captured"
    count = max(1, wanted // len(json.loads((recorded / "current.json").read_text())["resources"]))
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        enlarge(recorded / "baseline.json", work / "baseline.json", count)
        total = enlarge(recorded / "current.json", work / "current.json", count)
        enlarge_state(recorded / "terraform.tfstate", work / "terraform.tfstate", count)
        command = [
            *(sys.executable, "-m", "aws_resource_audit", "audit", "--fail-on", "none"),
            *("--snapshot", str(work / "current.json"), "--baseline", str(work / "baseline.json")),
            *("--terraform-state", str(work / "terraform.tfstate")),
            *("--output-dir", str(work / "out")),
        ]
        seconds = []
        for _ in range(3):
            started = time.perf_counter()
            subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
            seconds.append(time.perf_counter() - started)
        report = json.loads((work / "out" / "report.json").read_text())
        html = (work / "out" / "report.html").stat().st_size
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    peak_mib = peak / 1024 ** (2 if sys.platform == "darwin" else 1)
    print(
        f"{total} resources, {len(report['findings'])} findings, "
        f"{len(report['changes']['items'])} changes, {len(report['drift']['items'])} drift items: "
        f"{sorted(seconds)[1]:.1f} s (median of 3), {peak_mib:.0f} MiB peak, "
        f"{html / 1024**2:.1f} MiB of HTML"
    )


if __name__ == "__main__":
    main()
