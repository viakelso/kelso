# Outlook.com and Microsoft 365 mail

Agents can list, search and read mail, and download attachments. They can't change or send anything yet: the sign-in asks
Microsoft for reading only, so Microsoft refuses the rest too.

## Before you begin

- **AI agents that you allow will read the mail of the account**, through kelso. Sign-in codes and sign-in mail are held
  back by default.
- **In a company or school an administrator may have to approve.** With Microsoft's default setting nobody there can use a
  new app that reads mail before an administrator has approved it. Ask first: Microsoft's page "Need admin approval"
  doesn't always lead back to kelso. A private Outlook.com account needs no approval.
- **You register an app at Microsoft, once for the installation.** That needs a directory at Microsoft in which you may
  register apps. Companies with Microsoft 365 have one. A private account alone has none.

## Set it up

`kelso oauth-app setup microsoft` prints the steps, with your callback address once you are signed in to kelso. The
connection's page shows the same. In short:

1. In the [Microsoft Entra admin center](https://entra.microsoft.com) register an app for accounts in any organization and
   personal accounts, with kelso's callback address as a **Web** redirect.
2. Add the delegated Microsoft Graph permissions `Mail.Read`, `User.Read` and `offline_access`.
3. Create a client secret, and give kelso its value and the app's client ID.
4. Sign in with the account.

The client secret lasts 24 months at most. When it ends, kelso can't renew any sign-in made with the app until you enter a
new one, so note the day.

## For the administrator

The app has delegated permissions only: it reaches the mailbox of a person who signed in with it, and no other. Approve it
in the Entra admin center under **Enterprise applications**, for everybody or for the people who need it. Each person still
signs in themself.

## Good to know

- kelso knows the account by Microsoft's id, not by its address. Signing in again with another account is refused.
- Shared mailboxes can't be reached, and neither can calendars, contacts or files.
- Microsoft ends a sign-in that wasn't used for 90 days.
- To end the access at Microsoft: a private account at
  [account.live.com/consent/Manage](https://account.live.com/consent/Manage), a work or school account at
  [myapps.microsoft.com](https://myapps.microsoft.com).
