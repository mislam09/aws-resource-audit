"""Command line interface."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import traceback
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from aws_resource_audit import __version__
from aws_resource_audit import config as configuration
from aws_resource_audit import snapshot as snapshots
from aws_resource_audit.audit import Outcome, Report, build_report
from aws_resource_audit.aws.access import iam_policy_json
from aws_resource_audit.aws.collect import RESOURCE_TYPES, collect
from aws_resource_audit.aws.session import make_clients
from aws_resource_audit.config import Config, ConfigError
from aws_resource_audit.errors import AuditError
from aws_resource_audit.model import Snapshot
from aws_resource_audit.report.document import render_json
from aws_resource_audit.report.html import render_html
from aws_resource_audit.report.markdown import render_markdown
from aws_resource_audit.report.terminal import render_terminal
from aws_resource_audit.terraform.state import read_state

_EXIT_CODES = """\
exit codes:
  0  passed: everything was read, and nothing reached the --fail-on severity
  1  at least one item reached the --fail-on severity
  2  bad arguments, configuration or input file
  3  part of the account or of the baseline could not be read (see --allow-incomplete)
  4  AWS could not be used at all
"""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-resource-audit",
        description="Read-only audit of an AWS account.",
        epilog=_EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    aws = argparse.ArgumentParser(add_help=False)
    aws.add_argument(
        "-r",
        "--region",
        action="append",
        metavar="NAME",
        help="region to read, or 'all'; repeatable; overrides the configuration",
    )
    aws.add_argument("--profile", help="AWS profile to use")
    aws.add_argument("-q", "--quiet", action="store_true", help="do not show progress")

    settings = argparse.ArgumentParser(add_help=False)
    settings.add_argument("-c", "--config", type=Path, metavar="FILE", help="YAML configuration")

    output = argparse.ArgumentParser(add_help=False)
    output.add_argument(
        "-f",
        "--format",
        choices=["terminal", "markdown", "json"],
        default="terminal",
        help="what to print (default: terminal)",
    )
    output.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        metavar="DIR",
        help="also write report.json, report.md, report.html and snapshot.json here",
    )
    output.add_argument(
        "--fail-on",
        metavar="SEVERITY",
        help="exit 1 at this severity or above: info, low, medium, high or none (default: high)",
    )
    output.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="exit 0 instead of 3 when part of the account or the baseline could not be read",
    )

    def command(name: str, summary: str, *parents: argparse.ArgumentParser) -> None:
        sub = commands.add_parser(
            name,
            help=summary,
            description=summary,
            parents=list(parents),
            epilog=_EXIT_CODES,
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        if name == "audit":
            sub.add_argument(
                "--snapshot",
                type=Path,
                metavar="FILE",
                help="audit all of this snapshot, not AWS; 'regions' and 'exclude_types' in the "
                "configuration do not apply",
            )
            sub.add_argument(
                "--baseline",
                type=Path,
                metavar="FILE",
                help="earlier snapshot to compare with; not the snapshot.json in --output-dir, "
                "which this run replaces",
            )
            sub.add_argument(
                "--terraform-state",
                type=Path,
                action="append",
                metavar="FILE",
                help="'terraform show -json' output or a version 4 state file; repeatable",
            )
        elif name == "snapshot":
            sub.add_argument("output", type=Path, help="file to write")
            sub.add_argument("--allow-incomplete", action="store_true", help="exit 0 despite gaps")
        elif name == "diff":
            sub.add_argument("before", type=Path)
            sub.add_argument("after", type=Path)

    command(
        "audit", "Read an account, or a saved snapshot, and report on it", aws, settings, output
    )
    command("snapshot", "Read an account and save what was found", aws, settings)
    command("diff", "Compare two snapshots", settings, output)
    commands.add_parser("policy", help="Print the IAM policy the audit needs")
    return parser


def _progress(quiet: bool) -> Callable[[str], None]:
    if quiet or not sys.stderr.isatty():
        return lambda _: None

    def show(text: str) -> None:
        end = "\n" if text.endswith(": failed") else ""
        print(f"\r\x1b[K{text}", end=end, file=sys.stderr, flush=True)

    return show


def _load_config(arguments: argparse.Namespace) -> Config:
    path = arguments.config
    config = configuration.load(path, RESOURCE_TYPES) if path else Config()
    if getattr(arguments, "fail_on", None) is not None:
        config = replace(config, fail_on=configuration.parse_fail_on(arguments.fail_on))
    if getattr(arguments, "region", None):
        config = replace(config, regions=configuration.parse_regions(arguments.region, "--region"))
    return config


def _collect(arguments: argparse.Namespace, config: Config) -> Snapshot:
    clients = make_clients(arguments.profile, config.max_attempts, config.concurrency)
    regions = config.regions
    if not regions:
        if not clients.default_region:
            raise ConfigError("no region: use --region, or set 'regions' in the configuration")
        regions = (clients.default_region,)
    types = [t for t in RESOURCE_TYPES if t not in config.exclude_types]
    show = _progress(arguments.quiet)
    try:
        return collect(clients, regions, types, config.concurrency, show)
    finally:
        show("")


def _keep_baseline(baseline: Path | None, directory: Path | None) -> None:
    """Refuse to replace the baseline. The report may say to use it again next time."""
    if baseline and directory:
        target = directory / "snapshot.json"
        if baseline.exists() and target.exists() and baseline.samefile(target):
            raise ConfigError(
                f"{baseline} is where this run writes its own snapshot. "
                "Copy it to another folder first"
            )


def _write_reports(report: Report, directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for name, render in (
        ("report.json", render_json),
        ("report.md", render_markdown),
        ("report.html", render_html),
    ):
        (directory / name).write_text(render(report), encoding="utf-8")
    snapshots.write(report.snapshot, directory / "snapshot.json")


def _print(text: str) -> None:
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader, such as "head", has seen enough. The exit code must still tell the outcome.
        # Python flushes again at shutdown, so give it somewhere to write.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _publish(report: Report, arguments: argparse.Namespace) -> int:
    if arguments.output_dir:
        _write_reports(report, arguments.output_dir)
    if arguments.format == "json":
        text = render_json(report)
    elif arguments.format == "markdown":
        text = render_markdown(report)
    else:
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        text = render_terminal(report, colour, shutil.get_terminal_size((100, 24)).columns)
    _print(text)
    if report.outcome is Outcome.INCOMPLETE and arguments.allow_incomplete:
        return int(Outcome.PASSED)
    return int(report.outcome)


def _run_audit(arguments: argparse.Namespace) -> int:
    _keep_baseline(arguments.baseline, arguments.output_dir)
    if arguments.snapshot and (arguments.region or arguments.profile):
        raise ConfigError("--region and --profile are for reading AWS, so not with --snapshot")
    config = _load_config(arguments)
    # Read the input files first: a mistyped path should not cost a full pass over AWS.
    baseline = snapshots.read(arguments.baseline) if arguments.baseline else None
    state = None
    if arguments.terraform_state:
        state = [r for path in arguments.terraform_state for r in read_state(path)]
    if arguments.snapshot:
        snapshot = snapshots.read(arguments.snapshot)
    else:
        snapshot = _collect(arguments, config)
    today = datetime.now(UTC).date()
    return _publish(build_report(snapshot, config, today, baseline, state), arguments)


def _run_snapshot(arguments: argparse.Namespace) -> int:
    snapshot = _collect(arguments, _load_config(arguments))
    snapshots.write(snapshot, arguments.output)
    count = len(snapshot.resources)
    _print(f"Wrote {count} resources in {', '.join(snapshot.regions)} to {arguments.output}\n")
    for entry in snapshot.gaps:
        for gap in entry.gaps:
            what = f"{gap.field} of {gap.resources} {entry.type}" if gap.field else entry.type
            print(f"Could not read {what} in {entry.region}: {gap.reason}", file=sys.stderr)
    incomplete = snapshot.gaps and not arguments.allow_incomplete
    return int(Outcome.INCOMPLETE if incomplete else Outcome.PASSED)


def _run_diff(arguments: argparse.Namespace) -> int:
    _keep_baseline(arguments.before, arguments.output_dir)
    before, after = snapshots.read(arguments.before), snapshots.read(arguments.after)
    today = datetime.now(UTC).date()
    config = _load_config(arguments)
    return _publish(build_report(after, config, today, before, findings=False), arguments)


def _run_policy(_: argparse.Namespace) -> int:
    _print(iam_policy_json())
    return 0


_COMMANDS = {
    "audit": _run_audit,
    "diff": _run_diff,
    "policy": _run_policy,
    "snapshot": _run_snapshot,
}


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parser().parse_args(arguments)
    try:
        return _COMMANDS[parsed.command](parsed)
    except AuditError as error:
        print(f"aws-resource-audit: {error}", file=sys.stderr)
        return error.exit_code
    except OSError as error:
        print(f"aws-resource-audit: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\naws-resource-audit: interrupted", file=sys.stderr)
        return 130
    except Exception:
        # Python's own exit code for this is 1, which would read as "threshold reached".
        traceback.print_exc()
        return 5
