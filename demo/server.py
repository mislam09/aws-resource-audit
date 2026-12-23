"""Runs a moto server holding the demo account's old leftovers.

The leftovers are created with the clock set back, so that the audit has real ages to report.
"""

from __future__ import annotations

import argparse
import os
import signal
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_CONFIG_FILE="/dev/null",
    AWS_SHARED_CREDENTIALS_FILE="/dev/null",
    AWS_EC2_METADATA_DISABLED="true",
    # moto otherwise adds hundreds of public images and their snapshots to the account.
    MOTO_EC2_LOAD_DEFAULT_AMIS="false",
)

import boto3
from freezegun import freeze_time
from moto.ec2.models.elastic_block_store import VolumeAttachment
from moto.ec2.models.nat_gateways import NatGateway
from moto.server import ThreadedMotoServer


def fill_in_ownership() -> None:
    """Return two fields that AWS sends and moto leaves out.

    They say who owns a resource. Without them, a NAT gateway's interface looks unattached, and the
    disk of every instance that Auto Scaling starts looks like something somebody created.
    """

    def delete_on_termination(attachment: Any) -> bool:
        device = attachment.instance.block_device_mapping.get(attachment.device)
        return bool(device and device.delete_on_termination)

    VolumeAttachment.delete_on_termination = property(delete_on_termination)

    create = NatGateway.__init__

    def create_with_owned_interface(gateway: Any, *args: Any, **kwargs: Any) -> None:
        create(gateway, *args, **kwargs)
        gateway._eni.requester_managed = True
        gateway._eni.interface_type = "nat_gateway"

    NatGateway.__init__ = create_with_owned_interface


def leftovers(endpoint: str) -> None:
    def client(service: str, region: str = "us-east-1") -> Any:
        return boto3.client(service, region_name=region, endpoint_url=endpoint)

    def days_ago(days: int) -> Any:
        return freeze_time(datetime.now(UTC) - timedelta(days=days), tick=True)

    ec2 = client("ec2")
    with days_ago(400):
        old = ec2.run_instances(
            ImageId="ami-0abcdef1234567890", MinCount=1, MaxCount=1, InstanceType="t2.micro"
        )["Instances"][0]["InstanceId"]
        ec2.create_tags(Resources=[old], Tags=[{"Key": "Name", "Value": "bastion-old"}])
        image = ec2.create_image(InstanceId=old, Name="bastion-2025")["ImageId"]
        ec2.deregister_image(ImageId=image)
    with days_ago(210):
        volume = ec2.create_volume(Size=200, AvailabilityZone="us-east-1b", VolumeType="gp3")
        ec2.create_snapshot(VolumeId=volume["VolumeId"], Description="before migration")
        ec2.stop_instances(InstanceIds=[old])
        client("ec2", "us-west-2").create_volume(
            Size=40, AvailabilityZone="us-west-2a", VolumeType="gp2"
        )
    with days_ago(95):
        ec2.allocate_address(Domain="vpc")
        vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        ec2.create_security_group(
            GroupName="launch-wizard-3",
            Description="launch-wizard-3 created by the console",
            VpcId=vpc,
        )
        client("logs").create_log_group(logGroupName="/aws/lambda/thumbnail-v1")
        subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"][:2]]
        elbv2 = client("elbv2")
        balancer = elbv2.create_load_balancer(Name="staging", Subnets=subnets)
        targets = elbv2.create_target_group(Name="staging", Protocol="HTTP", Port=80, VpcId=vpc)
        elbv2.create_listener(
            LoadBalancerArn=balancer["LoadBalancers"][0]["LoadBalancerArn"],
            Protocol="HTTP",
            Port=80,
            DefaultActions=[
                {
                    "Type": "forward",
                    "TargetGroupArn": targets["TargetGroups"][0]["TargetGroupArn"],
                }
            ],
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18400)
    arguments = parser.parse_args()

    fill_in_ownership()
    server = ThreadedMotoServer(arguments.host, arguments.port, verbose=False)
    server.start()
    leftovers(f"http://127.0.0.1:{arguments.port}")
    print(f"moto is ready on port {arguments.port}", flush=True)

    stopped = threading.Event()
    for name in (signal.SIGINT, signal.SIGTERM):
        signal.signal(name, lambda *_: stopped.set())
    stopped.wait()
    server.stop()


if __name__ == "__main__":
    main()
