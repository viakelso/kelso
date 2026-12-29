# Security policy

kelso holds the keys to other people's accounts, so we treat security reports as the most important issues we get.

## Status

kelso is **not released yet** (see the [README](README.md#status)). There are no supported versions, no
published artefacts and no security bulletins. Don't put credentials you can't afford to rotate behind it.

## Reporting a vulnerability

Report it privately, not in a public issue, pull request or discussion.

1. Open the repository's **Security** tab on GitHub.
2. Choose **Report a vulnerability** and fill in the form. It opens a private
   [security advisory](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
   that only you and the maintainers can read.

This is the only reporting channel for now. If the button is missing, open a bug report that says only that you
need a private contact, and nothing about the problem.

Include what you can of:

- the component (gateway, broker, CLI, SDK, web admin, installer) and the commit or version;
- what an attacker needs (network position, a token, a compromised gateway or broker) and what they gain;
- steps to reproduce, or a proof of concept against your own installation.

Test only against installations you run yourself. Don't access other people's data, and don't degrade a service
other people use.

## What happens next

- We acknowledge a report within 7 days and keep you informed while we work on it.
- We fix it, then publish an advisory that credits you unless you prefer otherwise.
- The default disclosure deadline is 90 days from the report, shorter when the issue is exploited in the wild and
  longer only by agreement with you.

## Scope

In scope: everything in this repository, including the design. The [threat model](docs/design/04-threat-model.md)
says what each component must protect and against whom; a way around one of its controls is a vulnerability even
when the code works as written. That includes what a compromised gateway can and can't make a broker do.

Out of scope: findings that need the attacker to control the host the component runs on as root, and reports from
automated scanners without a demonstrated impact.
