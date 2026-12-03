#!/usr/bin/env bash
# Compose smoke test for Pi-Stone. Local docker compose only: it builds the images, starts
# pi-stone + PostgreSQL + a test agent container, runs recipes, checks results and tears everything
# down. Exits non-zero on the first failed assertion. The steps are scripts/e2e/NN-*.sh; the
# GitHub Actions workflow .github/workflows/e2e.yml runs the same files, one per step.
#
#   scripts/e2e.sh            run, then tear down
#   KEEP=1 scripts/e2e.sh     leave the stack up (inspect, then: docker compose -p pi-stone-e2e down -v)
set -euo pipefail
dir=$(cd "$(dirname "$0")/e2e" && pwd)
rm -f "${TMPDIR:-/tmp}/${PROJECT:-pi-stone-e2e}.state"

rc=0
for f in "$dir"/0*.sh; do
  bash "$f" || { rc=$?; break; }
done
E2E_FAILED=$([ $rc -ne 0 ] && echo 1 || true) bash "$dir/99-teardown.sh" || true
[ $rc -eq 0 ] && echo "E2E OK" || echo "E2E FAILED (exit $rc)" >&2
exit $rc
