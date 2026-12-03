# Contributing

Thanks for helping. Bug reports, docs fixes, recipes and code are all welcome.

## Before you start
- **Security problems:** do not open an issue. Follow [SECURITY.md](SECURITY.md).
- **Bigger changes:** open an issue first and say what you want to change and why, so you do not build something we cannot merge.
- Be kind. See the [Code of Conduct](CODE_OF_CONDUCT.md).

## Build and test
You need Go 1.26 or newer. Docker is needed only for `make docker` and `make e2e`.

```sh
make build          # bin/pi-stone, bin/pi-stone-agent, bin/pi-stonectl
make fmt vet test   # format, vet, unit tests
make e2e            # compose smoke test (Docker)
```

Run `make fmt vet test` before every pull request. The CI runs the same checks.

## Pull requests
1. Fork, then branch from `main`: `fix/short-description`, `feat/short-description` or `docs/short-description`.
2. Keep one logical change per pull request and match the style of the surrounding code.
3. Add or update tests for behaviour you change. Update the docs in `docs/` in the same pull request when a command, setting or behaviour changes.
4. Write commit messages in the imperative mood, with a subject under 72 characters and a body that says why.
5. **Sign off every commit** (`git commit -s`). That adds `Signed-off-by: Your Name <you@example.com>` and means you agree to the [Developer Certificate of Origin](https://developercertificate.org/): you wrote the change or have the right to submit it under the project license.
6. In the pull request description, say what changed and what you ran to test it. Say what you did not test.

## Security-sensitive code
Changes to signing, mutual TLS, enrollment, approvals, the audit log, recipe checks or the AI limits get extra review. Explain the threat you considered. Never add a code path that runs something on a host without a valid signature.

## Recipes
New built-in recipes live in `internal/server/builtin/` and are named `<os>.<area>.<action>`. A recipe that changes a host needs `risk: write` (or higher), a `rollback` entry, and a dry-run behaviour. See [docs/05-recipes.md](docs/05-recipes.md).

## License
By contributing you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
