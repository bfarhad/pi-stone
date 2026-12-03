#!/usr/bin/env bash
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
step "audit chain"
out=$(ctl audit verify -o json) || die "audit verify failed"
assert_contains "$out" '"ok": true' "audit verify ok"
