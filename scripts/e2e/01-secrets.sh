#!/usr/bin/env bash
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null || die "docker compose not found"

step "secrets (gitignored, local only)"
umask 077
mkdir -p secrets
[ -s secrets/pg_password ] || { od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > secrets/pg_password; }
# containers run as non-root users and must read these through the bind mount
chmod 644 secrets/pg_password
: > secrets/enroll_token
chmod 644 secrets/enroll_token
