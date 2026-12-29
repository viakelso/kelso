## What and why

<!-- What changes for a user or an operator, and why. Link the issue, if there is one ("Fixes #123"). -->

## How tested

<!-- The commands you ran and what they showed. -->

## AI use

<!-- Which AI tools you used and to what extent, or "None". -->

## Security review

<!-- A short review by you or an agent: what changes in access, tokens, approvals and screening?
     "None, because ..." is a fine answer. -->

## Checklist

- [ ] Self-reviewed for correctness, security, and performance
- [ ] `make check` passes (`make check-changed` while iterating)
- [ ] New behaviour has tests, and a fixed bug has a test that failed before
- [ ] Generated files come from `make generate`
- [ ] Documentation is updated in this pull request, and `CHANGELOG.md` when users notice the change
- [ ] If it touches a trust boundary, a protocol message, a default or a broker dependency, the threat model
      (`docs/design/04-threat-model.md`) is updated
- [ ] Copied third-party code is listed in `THIRD_PARTY_NOTICES.md`
- [ ] Every commit is signed off (`git commit -s`)
- [ ] No secrets, tokens or private names in the code, tests, logs or this description

<!-- Security problem? Don't open a pull request: see SECURITY.md. -->
