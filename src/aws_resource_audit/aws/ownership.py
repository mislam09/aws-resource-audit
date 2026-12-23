"""Works out whether something other than a person controls a resource's lifecycle.

An instance in an Auto Scaling group or a network interface created by a load balancer is not
somebody's forgotten resource, and its replacement is not a change worth reporting.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aws_resource_audit.model import Manager

_BY_TAG = {
    "aws:autoscaling:groupName": "auto-scaling-group",
    "aws:ec2spot:fleet-request-id": "spot-fleet",
    "aws:backup:source-resource": "aws-backup",
    "aws:dlm:lifecycle-policy-id": "lifecycle-policy",
    "karpenter.sh/nodepool": "kubernetes",
    "elbv2.k8s.aws/cluster": "kubernetes",
    "aws:cloudformation:stack-name": "cloudformation",
}
_CLUSTER_PREFIX = "kubernetes.io/cluster/"


def from_tags(tags: Mapping[str, str]) -> Manager | None:
    for key, kind in _BY_TAG.items():
        if key in tags:
            return Manager(kind, tags[key])
    for key, value in tags.items():
        # "owned" means the cluster deletes it; "shared" means it only uses it.
        if key.startswith(_CLUSTER_PREFIX) and value == "owned":
            return Manager("kubernetes", key.removeprefix(_CLUSTER_PREFIX))
    return None


def of_interface(item: Mapping[str, Any], tags: Mapping[str, str]) -> Manager | None:
    kind = item.get("InterfaceType", "interface")
    if item.get("RequesterManaged") or kind not in ("interface", "efa", "trunk", "branch"):
        return Manager("aws-service", item.get("Description") or kind)
    attachment = item.get("Attachment") or {}
    if attachment.get("InstanceId") and attachment.get("DeviceIndex") == 0:
        return Manager("instance", attachment["InstanceId"])
    return from_tags(tags)


def of_volume(item: Mapping[str, Any], tags: Mapping[str, str]) -> Manager | None:
    for attachment in item.get("Attachments", []):
        if attachment.get("DeleteOnTermination") and attachment.get("InstanceId"):
            return Manager("instance", attachment["InstanceId"])
    return from_tags(tags)
