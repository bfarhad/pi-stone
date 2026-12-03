#!/usr/bin/env bash
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
step "build and start pi-stone + postgres"
run "${DC[@]}" build
run "${DC[@]}" up -d --wait --wait-timeout 180 pi-stone
ctl token list >/dev/null || die "bootstrap token missing or rejected"
pass "pi-stone healthy, bootstrap token in the data volume works"

step "negative: wrong token"
expect_refused "bad token" 401 "${DC[@]}" exec -T pi-stone pi-stonectl --token not-a-real-token host list
