# kelso

An open-source gateway between AI agents and the services they use. It holds other people's credentials.

## Before you start
- Larger than a small fix (a connector, an API, a protocol, a default, a trust boundary)? Find or open an issue first.
  If there is none, stop and tell the user.
- Security problem? No public issue or pull request: follow SECURITY.md.
- `docs/design/` is the spec. If the code disagrees with it, report that; don't pick one silently.
- One pull request, one purpose.

## Commands
- `make tools`: once, before anything else.
- `make check-changed`: while you work. `PLAN=1` prints what it would run.
- `make check`: the full gate, before a merge. It is slow and needs Docker or rootless Podman.
- `make generate`: after changing proto, OpenAPI, SQL or manifests.

## Rules
- Never edit generated files; change the source (list: CONTRIBUTING.md, "Generated code").
- Never edit an existing migration, comments included: its checksum is verified. Add a new one.
- Contracts (`docs/design/36-contracts.md`): before the first release they may change where it helps, everywhere at once
  and without compatibility code; name each break and its reason in the pull request. After it, only by addition.
- Tests use no real service and no real-looking secret: use `conformance/fakes` and `conformance/testkit/canary`.
- Errors and logs never contain secrets or message content.
- A new dependency needs a reason: CONTRIBUTING.md, "Dependencies and copied code".

## Tests and comments (CONTRIBUTING.md has the full rules)
- Name the regression a test would catch, or don't add it. Every bug fix has a test that fails without the fix.
- Test refusals as well as success. Security defaults and "nothing was sent" are behaviour, not trivia.
- Never weaken, skip or delete a test, a check or an allowlist to get a pass. Explain the failure instead.
- Comment only what the code can't show: the constraint and what breaks without it. No history, no private references.

## Pull requests
- The human author must understand the change and answer review.
- Fill in the template. Under "AI use", say which tools were used and to what extent.
- Sign-off (`git commit -s`) is the human's statement; use their identity, never an agent's.
- Say what you ran and what you did not.
- Don't commit plans, agent notes or agent settings.
