#!/usr/bin/env bash
# Shared helpers for the compose end-to-end steps in scripts/e2e/NN-*.sh. Local docker compose only.
# Source it from a step. State that one step produces for the next (HOST_ID, ...) goes through
# state_set: a file, so it works both when scripts/e2e.sh runs the steps in a row and when the
# GitHub Actions workflow runs each step in its own shell.
set -euo pipefail

E2E_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$E2E_ROOT/deploy"
PROJECT=${PROJECT:-pi-stone-e2e}
DC=(docker compose -p "$PROJECT" -f compose.yaml --profile agent)
TOUCH_FILE=/tmp/pi-stone-e2e.touch
SERVER_TOKEN_FILE=/var/lib/pi-stone/bootstrap-token
E2E_STATE=${E2E_STATE:-${TMPDIR:-/tmp}/$PROJECT.state}
# the compose file reads this for the image tags
export PISTONE_VERSION=${PISTONE_VERSION:-$(cat "$E2E_ROOT/VERSION")}

# shellcheck disable=SC1090
[ -f "$E2E_STATE" ] && . "$E2E_STATE"
state_set() { printf '%s=%q\n' "$1" "$2" >> "$E2E_STATE"; export "$1=$2"; }

step() { printf '\n==> %s\n' "$*"; }
pass() { printf 'PASS: %s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
run() { printf '+ %s\n' "$*" >&2; "$@"; }

# ctl runs pi-stonectl inside the pi-stone container: loopback reaches the operator API, and the
# bootstrap token is read from the data volume without ever being printed.
ctl() { "${DC[@]}" exec -T pi-stone pi-stonectl --token-file "$SERVER_TOKEN_FILE" "$@"; }
# first value of a JSON key from `-o json` output on stdin
jfirst() { sed -n "/\"$1\": \"/{s/.*\"$1\": \"\\([^\"]*\\)\".*/\\1/p;q;}"; }

assert_contains() { # text needle label
  case "$1" in *"$2"*) pass "$3" ;; *) printf '%s\n' "$1" >&2; die "$3 (missing: $2)" ;; esac
}
# expect_refused LABEL STATUS WORDS... : the command must fail and its message must mention STATUS and WORDS
expect_refused() {
  local label=$1 status=$2 msg
  shift 2
  if msg=$("$@" 2>&1); then printf '%s\n' "$msg" >&2; die "$label: expected the command to fail"; fi
  if [ -z "$status" ]; then pass "$label: refused"; else assert_contains "$msg" "$status" "$label: refused with $status"; fi
}

wait_job() { # id want-state
  local id=$1 want=$2 state="" i
  for i in $(seq 1 90); do
    state=$(ctl job get "$id" -o json | sed -n 's/^  "state": "\([a-z]*\)".*/\1/p')
    case "$state" in succeeded | failed | rejected | expired | cancelled) break ;; esac
    sleep 1
  done
  if [ "$state" != "$want" ]; then ctl job get "$id" -o json >&2 || true; die "job $id is '$state', want '$want'"; fi
  pass "job $id $state"
}

create_job() { # recipe phase [extra args...] -> prints job id
  local recipe=$1 phase=$2
  shift 2
  ctl job create --recipe "$recipe" --host "$HOST_ID" --phase "$phase" "$@" -o json | jfirst id
}
