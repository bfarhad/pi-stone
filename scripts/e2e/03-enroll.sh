#!/usr/bin/env bash
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
step "enroll the test agent"
PIN=$(ctl enroll-info -o json | jfirst ca_sha256)
PIN=${PIN#sha256:}
case "$PIN" in *[!0-9a-f]* | "") die "enroll-info returned no usable ca_sha256" ;; esac
[ ${#PIN} -eq 64 ] || die "ca_sha256 is not 64 hex characters"
pass "CA fingerprint from enroll-info"
state_set PIN "$PIN"
TOKEN=$(ctl enroll-token create --ttl 10m --uses 1 -o json | jfirst token)
[ -n "$TOKEN" ] || die "no enroll token returned"
printf '%s' "$TOKEN" > secrets/enroll_token
run "${DC[@]}" run --rm --no-deps -T pi-stone-agent enroll --server https://pi-stone:8443 --token-file /run/secrets/enroll_token --ca-pin "sha256:$PIN" --state-dir /var/lib/pi-stone
pass "pi-stone-agent enrolled"
run "${DC[@]}" up -d --no-deps pi-stone-agent

step "wait for the host to come online"
HOST_ID=""
for i in $(seq 1 60); do
  out=$(ctl host list -o json)
  case "$out" in *'"status": "online"'*) HOST_ID=$(printf '%s\n' "$out" | jfirst id); break ;; esac
  sleep 1
done
[ -n "$HOST_ID" ] || { ctl host list -o json >&2; die "host did not come online"; }
state_set HOST_ID "$HOST_ID"
pass "host $HOST_ID online"

step "negative: the enroll token is single use"
expect_refused "reused enroll token" "" "${DC[@]}" run --rm --no-deps -T pi-stone-agent enroll --server https://pi-stone:8443 --token-file /run/secrets/enroll_token --ca-pin "sha256:$PIN" --state-dir /tmp/reuse
