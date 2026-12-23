"""Makes the changes that people make in the console, against the demo's moto server."""

from __future__ import annotations

import argparse
import os
from typing import Any
from urllib.parse import urlsplit

os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_CONFIG_FILE="/dev/null",
    AWS_SHARED_CREDENTIALS_FILE="/dev/null",
    AWS_EC2_METADATA_DISABLED="true",
)

import boto3


def by_name(ec2: Any, name: str) -> str:
    found = ec2.describe_instances(Filters=[{"Name": "tag:Name", "Values": [name]}])
    return str(found["Reservations"][0]["Instances"][0]["InstanceId"])


def change_everything(endpoint: str) -> None:
    def client(service: str) -> Any:
        return boto3.client(service, region_name="us-east-1", endpoint_url=endpoint)

    ec2 = client("ec2")

    # SSH opened to the world "for a minute".
    groups = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["app"]}])
    ec2.authorize_security_group_ingress(
        GroupId=groups["SecurityGroups"][0]["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "temporary"}],
            }
        ],
    )

    # An instance resized in place.
    api = by_name(ec2, "api-1")
    ec2.stop_instances(InstanceIds=[api])
    ec2.modify_instance_attribute(InstanceId=api, InstanceType={"Value": "t3.xlarge"})
    ec2.start_instances(InstanceIds=[api])

    # An instance started outside Terraform.
    ec2.run_instances(
        ImageId="ami-0abcdef1234567890",
        InstanceType="g5.xlarge",
        MinCount=1,
        MaxCount=1,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "model-test"}]}
        ],
    )

    # Auto Scaling replaces an instance. This is churn, not a change.
    autoscaling = client("autoscaling")
    members = autoscaling.describe_auto_scaling_groups()["AutoScalingGroups"][0]["Instances"]
    autoscaling.terminate_instance_in_auto_scaling_group(
        InstanceId=members[0]["InstanceId"], ShouldDecrementDesiredCapacity=False
    )

    client("rds").modify_db_instance(
        DBInstanceIdentifier="main",
        DeletionProtection=False,
        BackupRetentionPeriod=1,
        ApplyImmediately=True,
    )
    client("s3").delete_public_access_block(Bucket="demo-example-exports")
    client("logs").delete_log_group(logGroupName="app/requests")

    functions = client("lambda")
    variables = functions.get_function_configuration(FunctionName="resize")["Environment"][
        "Variables"
    ]
    functions.update_function_configuration(
        FunctionName="resize",
        MemorySize=1024,
        Environment={"Variables": {**variables, "DEBUG": "1"}},
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("endpoint", help="for example http://127.0.0.1:18400")
    endpoint = parser.parse_args().endpoint
    if urlsplit(endpoint).hostname not in ("127.0.0.1", "localhost"):
        parser.error("this script changes resources, so it only runs against this machine")
    change_everything(endpoint)


if __name__ == "__main__":
    main()
