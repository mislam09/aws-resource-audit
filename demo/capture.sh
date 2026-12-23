#!/usr/bin/env bash
# Builds the demo account on a local moto server and records it:
#   1. old leftovers, 2. an OpenTofu apply, 3. a baseline snapshot,
#   4. changes made by hand, 5. a second snapshot.
#
# usage: demo/capture.sh OUTPUT_DIR
# AUDIT   command that runs the tool (default: uv run aws-resource-audit)
# PORT    port for moto (default: 18400)
# KEEP    set to 1 to leave moto running, for auditing the account live
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
port=${PORT:-18400}
# S3 Control puts the account ID in front of the host name. That resolves under "localhost" and
# not under an IP address.
endpoint=http://localhost:$port
read -ra audit <<<"${AUDIT:-uv run --project . aws-resource-audit}"
cd "$root"

export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
export AWS_EC2_METADATA_DISABLED=true AWS_ENDPOINT_URL=$endpoint
unset AWS_PROFILE AWS_SESSION_TOKEN

uv run python demo/server.py --port "$port" >"$out/moto.log" 2>&1 &
server=$!
[[ ${KEEP:-} == 1 ]] || trap 'kill $server' EXIT
for _ in $(seq 60); do
  grep -q "moto is ready" "$out/moto.log" && break
  kill -0 $server 2>/dev/null || { cat "$out/moto.log" >&2; exit 1; }
  sleep 0.5
done

tofu -chdir=demo/terraform init -input=false -no-color >"$out/tofu.log"

# moto is plain HTTP, so HTTPS from here on could only be a call to real AWS. Send it nowhere.
export HTTPS_PROXY=http://127.0.0.1:9
tofu -chdir=demo/terraform apply -input=false -no-color -auto-approve \
  -var "endpoint=$endpoint" -state="$out/terraform.tfstate" >>"$out/tofu.log"
tofu -chdir=demo/terraform show -json "$out/terraform.tfstate" >"$out/terraform-show.json"

"${audit[@]}" snapshot --region us-east-1 --region us-west-2 "$out/baseline.json"
uv run python demo/by_hand.py "$endpoint"
"${audit[@]}" snapshot --region us-east-1 --region us-west-2 "$out/current.json"
