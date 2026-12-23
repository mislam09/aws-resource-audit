# AWS Resource Audit

**Failed.** 4 items at or above high severity.

Account 123456789012, 2026-12-23 19:57 UTC, 54 resources in us-east-1, us-west-2.

|  | High | Medium | Low | Info |
| --- | --- | --- | --- | --- |
| Changes since 2026\-12\-23 19:57 UTC | 2 | 2 | 3 | 0 |
| Drift from Terraform | 2 | 2 | 10 | 0 |
| Unused and orphaned resources | 0 | 5 | 3 | 0 |
| Tags | 0 | 0 | 16 | 0 |

## Changes since 2026\-12\-23 19:57 UTC

If nobody expected a change, look the resource up in CloudTrail to see who made it and when.

| Severity | Resource | Detail |
| --- | --- | --- |
| high | **app \(sg\-fd51457f741634c95\)**<br>ec2/security\-group<br>us\-east\-1 | **Changed ingress** (resource\-changed)<br>ingress: added tcp 22 from 0.0.0.0/0 \(open to the internet\) |
| high | **demo\-example\-exports**<br>s3/bucket<br>us\-east\-1 | **Changed public\_access\_block** (resource\-changed)<br>public\_access\_block: removed block\_public\_acls, block\_public\_policy, ignore\_public\_acls, restrict\_public\_buckets \(the bucket's own guards against public access are off\) |
| medium | **model\-test \(i\-2824d3462769a70d9\)**<br>ec2/instance<br>us\-east\-1 | **Added** (resource\-added)<br>imds\_tokens: optional \(metadata service v1 is allowed\) |
| medium | **main**<br>rds/db\-instance<br>us\-east\-1 | **Changed backup\_retention\_days, deletion\_protection** (resource\-changed)<br>backup\_retention\_days: 14 \-\> 1 \(backups are kept for less time\)<br>deletion\_protection: true \-\> false \(deletion protection is off\) |
| low | **api\-1 \(i\-a6c7c1ca44c1e93bf\)**<br>ec2/instance<br>us\-east\-1 | **Changed instance\_type** (resource\-changed)<br>instance\_type: t3.medium \-\> t3.xlarge |
| low | **resize**<br>lambda/function<br>us\-east\-1 | **Changed environment\_names, memory\_mib** (resource\-changed)<br>environment\_names: added DEBUG<br>memory\_mib: 512 \-\> 1024 |
| low | **app/requests**<br>logs/log\-group<br>us\-east\-1 | **Removed** (resource\-removed) |

- Not counted as a change: ec2/instance in auto\-scaling\-group web, us\-east\-1: 2 before, 2 now \(1 added, 1 removed\).
- Not counted as a change: instance\-attached ec2/network\-interface, us\-east\-1: 6 before, 8 now \(2 added, 0 removed\).
- Not counted as a change: instance\-attached ec2/volume, us\-east\-1: 6 before, 7 now \(2 added, 1 removed\).

## Drift from Terraform

11 of 17 supported resources match Terraform.

| Severity | Resource | Detail |
| --- | --- | --- |
| high | **aws\_security\_group.app**<br>**app \(sg\-fd51457f741634c95\)**<br>ec2/security\-group<br>us\-east\-1 | **Differs from Terraform in ingress** (drift\-changed)<br>ingress: only deployed: tcp 22 from 0.0.0.0/0 \(open to the internet\)<br>*Next:* Run 'terraform plan'. Apply it to restore the recorded settings, or change the configuration to keep the deployed ones. |
| high | **aws\_s3\_bucket.data\["exports"\]**<br>**demo\-example\-exports**<br>s3/bucket<br>us\-east\-1 | **Differs from Terraform in public\_access\_block** (drift\-changed)<br>public\_access\_block: only in Terraform: block\_public\_acls, block\_public\_policy, ignore\_public\_acls, restrict\_public\_buckets \(the bucket's own guards against public access are off\)<br>*Next:* Run 'terraform plan'. Apply it to restore the recorded settings, or change the configuration to keep the deployed ones. |
| medium | **aws\_db\_instance.main**<br>**main**<br>rds/db\-instance<br>us\-east\-1 | **Differs from Terraform in backup\_retention\_days, deletion\_protection** (drift\-changed)<br>backup\_retention\_days: Terraform has 14, deployed is 1 \(backups are kept for less time\)<br>deletion\_protection: Terraform has true, deployed is false \(deletion protection is off\)<br>*Next:* Run 'terraform plan'. Apply it to restore the recorded settings, or change the configuration to keep the deployed ones. |
| medium | **aws\_cloudwatch\_log\_group.app**<br>**app/requests**<br>logs/log\-group<br>us\-east\-1 | **In Terraform state but not deployed** (drift\-missing)<br>*Next:* Find out who deleted it. 'terraform apply' would create it again; 'terraform state rm' accepts the deletion. |
| low | **module.worker\["api"\].aws\_instance.this\[1\]**<br>**api\-1 \(i\-a6c7c1ca44c1e93bf\)**<br>ec2/instance<br>us\-east\-1 | **Differs from Terraform in instance\_type** (drift\-changed)<br>instance\_type: Terraform has t3.medium, deployed is t3.xlarge<br>*Next:* Run 'terraform plan'. Apply it to restore the recorded settings, or change the configuration to keep the deployed ones. |
| low | **aws\_lambda\_function.resize**<br>**resize**<br>lambda/function<br>us\-east\-1 | **Differs from Terraform in environment\_names, memory\_mib** (drift\-changed)<br>environment\_names: only deployed: DEBUG<br>memory\_mib: Terraform has 512, deployed is 1024<br>*Next:* Run 'terraform plan'. Apply it to restore the recorded settings, or change the configuration to keep the deployed ones. |
| low | **eipalloc\-0971ed4657e6035f5**<br>ec2/elastic\-ip<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **model\-test \(i\-2824d3462769a70d9\)**<br>ec2/instance<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **bastion\-old \(i\-de6f199c0ed1e40e9\)**<br>ec2/instance<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **launch\-wizard\-3 \(sg\-283867d7fded81b2e\)**<br>ec2/security\-group<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **vol\-6a92ce90d040b2382**<br>ec2/volume<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **vol\-a451c99c5fe59de9b**<br>ec2/volume<br>us\-west\-2 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **staging**<br>elb/load\-balancer<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |
| low | **staging**<br>elb/target\-group<br>us\-east\-1 | **Deployed but in none of the given Terraform states** (drift\-unmanaged)<br>*Next:* Import it, delete it, or pass the state file of the stack that owns it. |

- In the state, but of a type that is not compared: aws\_autoscaling\_group \(1\), aws\_db\_subnet\_group \(1\), aws\_iam\_role \(1\), aws\_internet\_gateway \(1\), aws\_launch\_template \(1\), aws\_lb\_listener \(1\), aws\_lb\_target\_group\_attachment \(2\), aws\_route\_table \(2\), aws\_subnet \(4\), aws\_volume\_attachment \(1\), aws\_vpc \(1\).

## Unused and orphaned resources

| Severity | Resource | Detail |
| --- | --- | --- |
| medium | **eipalloc\-0971ed4657e6035f5**<br>ec2/elastic\-ip<br>us\-east\-1 | **Elastic IP is not in use** (elastic\-ip\-unassociated, medium confidence)<br>127.95.171.221 is associated with nothing<br>It was already unassociated in the baseline of 2026\-12\-23<br>*Next:* Check that no DNS record or partner allow\-list names the address, then release it. A released address cannot normally be recovered. |
| medium | **staging**<br>elb/load\-balancer<br>us\-east\-1 | **Load balancer has nothing behind it** (load\-balancer\-idle, medium confidence)<br>No target is registered in any of its target groups<br>Created 2026\-09\-19<br>*Next:* Check that no service scaled to zero registers here, and that no DNS record points to it, then delete it. |
| medium | **snap\-fc40caec1d5ff6926**<br>ec2/snapshot<br>us\-east\-1 | **Snapshot outlived its image** (snapshot\-orphaned, medium confidence)<br>It was made for ami\-5a5e57065ab3cf801, which is in none of the audited regions<br>The source volume was 15 GiB, which is the most the snapshot can hold<br>*Next:* Check that it is not a copy whose image is in a region this audit did not read, then delete it. |
| medium | **vol\-6a92ce90d040b2382**<br>ec2/volume<br>us\-east\-1 | **Volume is not attached to an instance** (volume\-unattached, medium confidence)<br>Attached to nothing<br>Created 210 days ago; AWS does not record when it was last attached<br>It was already unattached in the baseline of 2026\-12\-23<br>200 GiB gp3<br>*Next:* Check its tags and source snapshot for an owner. Take a final snapshot, then delete the volume. |
| medium | **vol\-a451c99c5fe59de9b**<br>ec2/volume<br>us\-west\-2 | **Volume is not attached to an instance** (volume\-unattached, medium confidence)<br>Attached to nothing<br>Created 210 days ago; AWS does not record when it was last attached<br>It was already unattached in the baseline of 2026\-12\-23<br>40 GiB gp2<br>*Next:* Check its tags and source snapshot for an owner. Take a final snapshot, then delete the volume. |
| low | **/aws/lambda/thumbnail\-v1**<br>logs/log\-group<br>us\-east\-1 | **Log group outlived its function** (log\-group\-orphaned, medium confidence)<br>No function in the region logs to it, and thumbnail\-v1 does not exist<br>It stores 0.0 MiB and never expires them<br>*Next:* Delete it, or set a retention period if the logs must be kept. |
| low | **launch\-wizard\-3 \(sg\-283867d7fded81b2e\)**<br>ec2/security\-group<br>us\-east\-1 | **Security group is not in use** (security\-group\-unused, medium confidence)<br>No network interface, launch template, load balancer, database or function uses it<br>*Next:* Check for ECS services scaled to zero, older launch template versions, and rules in peered VPCs, then delete it. |
| low | **snap\-b1b72e76aff0e7adc**<br>ec2/snapshot<br>us\-east\-1 | **Snapshot is older than the retention limit** (snapshot\-old, medium confidence)<br>Created 210 days ago; the limit is 180 days<br>No image or launch template uses it, and no backup policy manages it<br>The source volume was 200 GiB, which is the most the snapshot can hold<br>*Next:* Delete it if newer snapshots of the volume cover the same need. |

## Tags

| Severity | Resource | Detail |
| --- | --- | --- |
| low | **model\-test \(i\-2824d3462769a70d9\)**<br>ec2/instance<br>us\-east\-1 | **Breaks the tag policy** (tag\-policy, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **bastion\-old \(i\-de6f199c0ed1e40e9\)**<br>ec2/instance<br>us\-east\-1 | **Breaks the tag policy** (tag\-policy, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **eipalloc\-0971ed4657e6035f5**<br>ec2/elastic\-ip<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **launch\-wizard\-3 \(sg\-283867d7fded81b2e\)**<br>ec2/security\-group<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **snap\-b1b72e76aff0e7adc**<br>ec2/snapshot<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **snap\-fc40caec1d5ff6926**<br>ec2/snapshot<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **vol\-24388fd5bf72d5ce7**<br>ec2/volume<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Copy the tags from instance i\-de6f199c0ed1e40e9, and set volume tags where it is defined. |
| low | **vol\-38a01af12ff5b331f**<br>ec2/volume<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Copy the tags from instance i\-8005a64977b6eedcb, and set volume tags where it is defined. |
| low | **vol\-6a92ce90d040b2382**<br>ec2/volume<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **vol\-a745b31666c790bfa**<br>ec2/volume<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Copy the tags from instance i\-7c8eb58d3893f1e56, and set volume tags where it is defined. |
| low | **vol\-eb64a487c263ca836**<br>ec2/volume<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Copy the tags from instance i\-2824d3462769a70d9, and set volume tags where it is defined. |
| low | **staging**<br>elb/load\-balancer<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **staging**<br>elb/target\-group<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **demo\-example\-assets**<br>s3/bucket<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **demo\-example\-exports**<br>s3/bucket<br>us\-east\-1 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |
| low | **vol\-a451c99c5fe59de9b**<br>ec2/volume<br>us\-west\-2 | **Has no tags** (untagged, high confidence)<br>Required tag 'Owner' is missing<br>Required tag 'Environment' is missing<br>*Next:* Add the tags where the resource is defined. If nobody claims it, treat it as unused. |

## Suppressed

| Rule | Resource | Reason | Expires |
| --- | --- | --- | --- |
| instance\-stopped | bastion\-old \(i\-de6f199c0ed1e40e9\) | Started by hand when the VPN is down | never |
