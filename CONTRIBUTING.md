# Contributing

This repository follows the [EUDIPLO contribution rules](https://github.com/EUDIPLO/eudiplo/blob/main/CONTRIBUTING.MD). In short:

- Every commit carries a DCO sign-off (`git commit -s`) and is cryptographically signed.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/); a breaking change has `!` in the header and a `BREAKING CHANGE:` footer.
- `pnpm lint`, `pnpm typecheck` and `pnpm test` pass before you open a pull request, and every changed behavior has a test.
- Changes to the request or answer formats keep to EUDIPLO's [attribute provider API](https://docs.eudiplo.dev/reference/attribute-provider-api).

Report security issues as described in EUDIPLO's [security policy](https://github.com/EUDIPLO/eudiplo/security/policy), not in public issues.
