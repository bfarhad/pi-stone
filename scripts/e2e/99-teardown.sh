#!/usr/bin/env bash
# Runs last, also after a failure. E2E_FAILED=1 prints the server log. KEEP=1 leaves the stack up.
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
if [ "${KEEP:-0}" = 1 ]; then
  echo "KEEP=1: stack left running (project $PROJECT)"
  exit 0
fi
step "tear down"
[ -n "${E2E_FAILED:-}" ] && { "${DC[@]}" logs --no-color --tail 80 pi-stone >&2 || true; }
"${DC[@]}" down -v --rmi local --remove-orphans || true
: > secrets/enroll_token
rm -f "$E2E_STATE"
