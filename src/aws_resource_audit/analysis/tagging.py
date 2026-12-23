"""The tag policy."""

from __future__ import annotations

from collections.abc import Iterator

from aws_resource_audit.analysis.findings import Confidence, Finding, NotEvaluated, Subject
from aws_resource_audit.config import TagPolicy
from aws_resource_audit.model import Resource, Severity, Snapshot
from aws_resource_audit.normalise import user_tags

# Interfaces mostly belong to something else that carries the tags. The launch template call
# the audit makes does not return tags.
_NOT_TAG_CHECKED = {"ec2/network-interface", "ec2/launch-template"}
# These copy or create resources on someone's behalf; nobody types the tags.
_EXEMPT_MANAGERS = {"aws-default", "aws-service", "aws-backup"}


def _checked(resource: Resource, policy: TagPolicy) -> bool:
    if resource.type in _NOT_TAG_CHECKED or policy.exempts(resource.id, resource.name):
        return False
    return resource.managed_by is None or resource.managed_by.kind not in _EXEMPT_MANAGERS


def _violations(tags: dict[str, str], policy: TagPolicy) -> Iterator[str]:
    by_folded = {key.casefold(): key for key in tags}
    for required in policy.required:
        value = tags.get(required.key)
        if value is None:
            similar = by_folded.get(required.key.casefold())
            hint = f"; it has '{similar}', and tag keys are case-sensitive" if similar else ""
            yield f"Required tag '{required.key}' is missing{hint}"
        elif not value.strip():
            yield f"Required tag '{required.key}' is empty"
        elif required.allowed and value not in required.allowed:
            yield (
                f"Tag '{required.key}' is '{value}', expected one of: {', '.join(required.allowed)}"
            )


def _next_step(resource: Resource) -> str:
    manager = resource.managed_by
    if manager and manager.kind == "auto-scaling-group":
        return (
            f"Set the tags on Auto Scaling group {manager.name} with 'propagate at launch', so "
            "replacements carry them too."
        )
    if manager and manager.kind == "instance":
        return (
            f"Copy the tags from instance {manager.name}, and set volume tags where it is defined."
        )
    if manager and manager.kind == "cloudformation":
        return f"Add the tags to CloudFormation stack {manager.name}."
    return "Add the tags where the resource is defined. If nobody claims it, treat it as unused."


def check_tags(snapshot: Snapshot, policy: TagPolicy) -> Iterator[Finding | NotEvaluated]:
    for resource in snapshot.resources:
        if not _checked(resource, policy):
            continue
        if "tags" in resource.unknown:
            yield NotEvaluated(
                "tag-policy", resource.region, "its tags could not be read", Subject.of(resource)
            )
            continue
        tags = user_tags(resource.tags)
        violations = tuple(_violations(tags, policy))
        if tags and not violations:
            continue
        yield Finding(
            rule="tag-policy" if tags else "untagged",
            category="tagging",
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            subject=Subject.of(resource),
            title="Breaks the tag policy" if tags else "Has no tags",
            evidence=violations or ("It carries no user-defined tags",),
            next_step=_next_step(resource),
        )
