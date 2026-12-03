#!/usr/bin/env bash
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
step "recipe hello (read): draft"
out=$(ctl recipe apply -f - -o json < examples/hello.recipe.yaml)
assert_contains "$out" '"status": "draft"' "hello stored as draft"
J=$(create_job hello check)
wait_job "$J" succeeded
expect_refused "apply of a draft recipe on a non-sandbox host" 409 \
  "${DC[@]}" exec -T pi-stone pi-stonectl --token-file "$SERVER_TOKEN_FILE" job create --recipe hello --host "$HOST_ID" --phase apply

step "recipe hello: promote draft -> candidate -> verified"
expect_refused "skipping candidate" 409 "${DC[@]}" exec -T pi-stone pi-stonectl --token-file "$SERVER_TOKEN_FILE" recipe promote hello --version 1 --to verified
ctl recipe promote hello --version 1 --to candidate >/dev/null
ctl recipe promote hello --version 1 --to verified >/dev/null
pass "hello verified"

step "hello: dry-run apply, then apply"
J=$(create_job hello apply --dry-run --param NAME=world)
wait_job "$J" succeeded
out=$(ctl job get "$J" -o json)
assert_contains "$out" "hello world" "dry-run output greets"
assert_contains "$out" "dry_run=True" "dry-run flag reached the cell"
J=$(create_job hello apply --param NAME=world)
wait_job "$J" succeeded
out=$(ctl job get "$J" -o json)
assert_contains "$out" "hello world" "apply output greets"
assert_contains "$out" "dry_run=False" "apply is not a dry run"
