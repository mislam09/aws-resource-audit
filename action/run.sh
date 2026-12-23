#!/usr/bin/env bash
# Runs the audit image for action.yml and publishes the result to the job.
set -euo pipefail

cd "$GITHUB_WORKSPACE"
arguments=(audit --output-dir "$INPUT_OUTPUT_DIR")

[[ -z $INPUT_CONFIG ]] || arguments+=(--config "$INPUT_CONFIG")
[[ -z $INPUT_SNAPSHOT ]] || arguments+=(--snapshot "$INPUT_SNAPSHOT")
[[ -z $INPUT_FAIL_ON ]] || arguments+=(--fail-on "$INPUT_FAIL_ON")
[[ $INPUT_ALLOW_INCOMPLETE != true ]] || arguments+=(--allow-incomplete)
read -ra regions <<<"$INPUT_REGIONS"
for region in ${regions[@]+"${regions[@]}"}; do
  arguments+=(--region "$region")
done
while IFS= read -r file; do
  [[ -z $file ]] || arguments+=(--terraform-state "$file")
done <<<"$INPUT_TERRAFORM_STATE"
if [[ -n $INPUT_BASELINE ]]; then
  if [[ -f $INPUT_BASELINE ]]; then
    arguments+=(--baseline "$INPUT_BASELINE")
  else
    echo "::notice::No baseline at $INPUT_BASELINE, so this run does not report changes."
  fi
fi

case $INPUT_OUTPUT_DIR in
  "" | /* | *..*) echo "::error::output-dir must be a folder inside the workspace" && exit 2 ;;
esac
mkdir -p "$INPUT_OUTPUT_DIR"
# A report left by an earlier step must not be taken for this run's result.
rm -f "$INPUT_OUTPUT_DIR"/report.{json,md,html} "$INPUT_OUTPUT_DIR/snapshot.json"

# The container sees the workspace read-only, apart from the output folder. "--env NAME" passes
# a variable on only if it is set.
code=0
docker run --rm \
  --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges \
  --volume "$GITHUB_WORKSPACE:/work:ro" \
  --volume "$GITHUB_WORKSPACE/$INPUT_OUTPUT_DIR:/work/$INPUT_OUTPUT_DIR" \
  --env AWS_ACCESS_KEY_ID --env AWS_SECRET_ACCESS_KEY --env AWS_SESSION_TOKEN \
  --env AWS_REGION --env AWS_DEFAULT_REGION --env AWS_ENDPOINT_URL \
  aws-resource-audit:action "${arguments[@]}" || code=$?

outcome=
complete=false
if [[ -f $INPUT_OUTPUT_DIR/report.json ]]; then
  outcome=$(jq -r .outcome "$INPUT_OUTPUT_DIR/report.json")
  complete=$(jq -r .complete "$INPUT_OUTPUT_DIR/report.json")
  cat "$INPUT_OUTPUT_DIR/report.md" >>"$GITHUB_STEP_SUMMARY"
fi
{
  echo "outcome=$outcome"
  echo "complete=$complete"
  echo "exit-code=$code"
} >>"$GITHUB_OUTPUT"
exit "$code"
