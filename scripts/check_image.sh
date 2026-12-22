#!/bin/sh
# Start the image locked down and without network, and check what can be checked that way.
# usage: check_image.sh IMAGE
set -eu
image=$1

run() { docker run --rm --read-only --cap-drop ALL --network none "$@"; }
fail() { echo "check_image: $1" >&2; exit 1; }

code=0
output=$(run "$image") || code=$?
[ "$code" = 2 ] || fail "without configuration: exit $code instead of 2"
for name in CF_API_TOKEN CF_ZONE_ID DISCORD_WEBHOOK_URL SLACK_WEBHOOK_URL; do
  case $output in *"$name"*) ;; *) fail "without configuration: $name is not mentioned" ;; esac
done

code=0
output=$(run "$image" --healthcheck) || code=$?
[ "$code" = 1 ] || fail "--healthcheck on an empty volume: exit $code instead of 1"
[ "$output" = "no state file" ] || fail "--healthcheck on an empty volume: unexpected output"

[ "$(run --entrypoint id "$image" -u)" = 1000 ] || fail "does not run as uid 1000"
run --entrypoint touch "$image" /state/x || fail "/state is not writable"
echo "check_image: ok"
