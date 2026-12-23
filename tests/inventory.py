"""Creates at least one of every supported resource in moto."""

from __future__ import annotations

import io
import json
import zipfile

import boto3


def zip_code() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app.py", "def handler(event, context): return 1\n")
    return buffer.getvalue()


def lambda_role() -> str:
    trust = {"Version": "2012-10-17", "Statement": []}
    iam = boto3.client("iam")
    created = iam.create_role(RoleName="fn", AssumeRolePolicyDocument=json.dumps(trust))
    return created["Role"]["Arn"]


def seed_everything(region: str = "us-east-1") -> None:
    ec2 = boto3.client("ec2", region_name=region)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{n}.0/24", AvailabilityZone=f"{region}{z}")[
            "Subnet"
        ]["SubnetId"]
        for n, z in enumerate("ab")
    ]
    group = ec2.create_security_group(GroupName="web", Description="web", VpcId=vpc)["GroupId"]
    instance = ec2.run_instances(
        ImageId="ami-12345678", MinCount=1, MaxCount=1, SubnetId=subnets[0]
    )["Instances"][0]["InstanceId"]
    ec2.create_image(InstanceId=instance, Name="golden")
    address = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.create_nat_gateway(SubnetId=subnets[0], AllocationId=address)
    ec2.create_launch_template(
        LaunchTemplateName="web",
        LaunchTemplateData={"ImageId": "ami-12345678", "SecurityGroupIds": [group]},
    )

    elbv2 = boto3.client("elbv2", region_name=region)
    balancer = elbv2.create_load_balancer(Name="web", Subnets=subnets, SecurityGroups=[group])[
        "LoadBalancers"
    ][0]["LoadBalancerArn"]
    targets = elbv2.create_target_group(Name="web", Protocol="HTTP", Port=80, VpcId=vpc)[
        "TargetGroups"
    ][0]["TargetGroupArn"]
    elbv2.create_listener(
        LoadBalancerArn=balancer,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": targets}],
    )
    boto3.client("elb", region_name=region).create_load_balancer(
        LoadBalancerName="old",
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 80, "InstancePort": 80}],
        AvailabilityZones=[f"{region}a"],
    )
    boto3.client("rds", region_name=region).create_db_instance(
        DBInstanceIdentifier="db", Engine="postgres", DBInstanceClass="db.t4g.micro"
    )
    boto3.client("lambda", region_name=region).create_function(
        FunctionName="fn",
        Runtime="python3.13",
        Role=lambda_role(),
        Handler="app.handler",
        Code={"ZipFile": zip_code()},
        Environment={"Variables": {"API_TOKEN": "hunter2-secret"}},
        Tags={"Owner": "platform"},
    )
    boto3.client("logs", region_name=region).create_log_group(logGroupName="/aws/lambda/fn")
    boto3.client("s3", region_name=region).create_bucket(Bucket="acme-assets")
