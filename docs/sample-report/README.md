# Sample report

This is the tool's real output for the demo account in [`demo/`](../../demo). The account is
simulated: OpenTofu and boto3 created it on a local [moto](https://docs.getmoto.org) server. No AWS
account was involved.

- [report.md](report.md): the Markdown report, as it appears in a GitHub job summary
- [report.html](report.html): the HTML page (download it to open it)
- [report.txt](report.txt): the terminal output

The two S3 buckets are reported as untagged because moto drops the tags that the AWS provider sends
when it creates a bucket.

To regenerate it:

```sh
COLUMNS=100 uv run aws-resource-audit audit --config demo/audit.yml \
  --snapshot demo/captured/current.json --baseline demo/captured/baseline.json \
  --terraform-state demo/captured/terraform.tfstate \
  --output-dir demo-output > docs/sample-report/report.txt
cp demo-output/report.md demo-output/report.html docs/sample-report/
```
