# Demo account

A small team's AWS account, simulated by [moto](https://docs.getmoto.org) on this machine.

- `terraform/` describes what the team manages: a VPC, a load balancer, instances from a module with
  `for_each` and `count`, an Auto Scaling group, a database, buckets and a function. Security group
  rules are declared in all three ways the AWS provider allows.
- `server.py` starts moto with leftovers from earlier: an instance stopped months ago, an unattached
  volume, the snapshot of a deregistered image and others. It sets the clock back while it creates
  them, so their ages are real to the audit. It also fills in two fields that AWS sends and moto
  leaves out: `DeleteOnTermination` on volume attachments, and the owner of NAT gateway interfaces.
- `by_hand.py` makes the changes that Terraform does not know about. It refuses to run against
  anything but this machine.
- `capture.sh` runs all of that with OpenTofu and saves two snapshots and the state.
- `captured/` is one recording. The tests, the quick start and the
  [sample report](../docs/sample-report) use it.

The passwords and keys in `terraform/` and in the recorded state are made up. The tests check that
they never appear in a report.

To record it again you need [OpenTofu](https://opentofu.org) and about two minutes:

```sh
demo/capture.sh demo-output/capture
```
