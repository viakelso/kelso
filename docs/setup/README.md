# Connecting a service

Do you develop a product whose customers should connect their accounts? Begin with
[Build a product on kelso](product.md). This page is about connecting your own.

Start in **Connections → New connection**. Each service's page gives its current setup guide, callback address, scopes,
and what to do when the service refuses a sign-in. Choose the token or OAuth route that the page offers for the account.

The same OAuth app guides are embedded in the CLI and can be read before signing in to kelso:

```sh
kelso oauth-app setup github
kelso oauth-app setup gitlab
kelso oauth-app setup notion
kelso oauth-app setup linear
kelso oauth-app setup microsoft
```

Without a kelso login these guides use a placeholder callback address. After signing in, give `--connection` followed by the
connection’s `con_…` id from `kelso connections list` to get its address and commands.
An OAuth app guide is for that route; a token connection does not need an OAuth app.

For a website without an API, choose **Connections → Website**. [Website accounts](browser.md) explains the worker,
live sign-in and agent use.

More about particular services:

- [Google: Gmail, Calendar and Drive](google.md)
- [Microsoft: Outlook.com and Microsoft 365 mail](microsoft.md)
- [Slack as you and as a bot](slack.md)
- [Mattermost](mattermost.md)
- [Approval notifications](notifications.md)

For automation that has to go on when people leave, make [an agent of the workspace](workspace-agents.md).

[Permission settings](../design/30-agent-permissions.md) explains Full access, Ask for changes and the narrower choices.
For developing against fake services, [kelso-dev](../../conformance/cmd/kelso-dev/README.md) is a test-only stack with a
scripted owner and prepared accounts. It is not an installation and does not connect real service accounts.
