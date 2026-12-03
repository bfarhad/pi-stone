#!/usr/bin/env bash
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
step "recipe touch-file (write)"
out=$(ctl recipe apply -f - -o json < examples/touch-file.recipe.yaml)
assert_contains "$out" '"name": "touch-file"' "touch-file stored"
ctl recipe promote touch-file --version 1 --to candidate >/dev/null
ctl recipe promote touch-file --version 1 --to verified >/dev/null
J=$(create_job touch-file apply --dry-run)
wait_job "$J" succeeded
if "${DC[@]}" exec -T pi-stone-agent test -e "$TOUCH_FILE"; then die "dry run created $TOUCH_FILE"; fi
pass "dry run left the host unchanged"
expect_refused "real apply of a write recipe without acknowledgement" 409 \
  "${DC[@]}" exec -T pi-stone pi-stonectl --token-file "$SERVER_TOKEN_FILE" job create --recipe touch-file --host "$HOST_ID" --phase apply
J=$(create_job touch-file apply --yes)
wait_job "$J" succeeded
"${DC[@]}" exec -T pi-stone-agent test -e "$TOUCH_FILE" || die "apply did not create $TOUCH_FILE"
pass "apply created $TOUCH_FILE"
