#!/usr/bin/env bash
# Runs the image in place of the installed command, for demo/capture.sh on Linux.
# The last argument is the file to write; its folder is mounted at the same path.
set -euo pipefail

folder=$(dirname "${!#}")
exec docker run --rm --network host --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
  --volume "$folder:$folder" \
  --env AWS_ACCESS_KEY_ID --env AWS_SECRET_ACCESS_KEY --env AWS_ENDPOINT_URL \
  "$IMAGE" "$@"
