# Website accounts

A browser profile keeps website sign-ins on a browser worker. An agent with access can act as whoever is signed in there.
The worker needs a Linux machine with Docker; the gateway and agent can stay on other computers that can reach it.
Setup checks Docker and explains failures before changing anything. It does not install Docker or use sudo.

Worker images are not published yet. Setup currently builds from a checkout of kelso: run it there, or add
`--source DIR` naming the checkout. Release image delivery is separate.

## From setup to an agent

1. Install the gateway and CLI and complete the ordinary owner onboarding. Sign in to the admin page.
2. Open **Connections → Website**. If no worker is available, copy its one setup command onto the Linux machine with
   Docker. It carries the gateway address and public identity, signs you in, shows what it will make and enrols the
   worker. On a machine that isn't signed in to kelso yet, the browser asks for two confirmations: one for the machine,
   then one for the admin sign-in that making a worker needs. Over SSH the second one shows a code to paste into the
   terminal. While the images are built, setup names each one and the time passed; if a build fails, it says at which
   step and how to see Docker's own messages. Your passkey is asked for once more when the images are built; each
   request waits two minutes, and on a terminal setup then asks whether to ask again. Docker access gives the worker
   control of that machine; choose a machine you trust with your sign-ins. When accepted, the command opens the account
   page with that worker selected. With `--no-browser`, it prints the page.
3. Give the account a name and choose **Connect website**. The page shows the name it makes from yours: `my-shop` for
   "my shop". A single worker is selected automatically; a worker carried by setup stays selected among several. All
   public sites is the default. The profile page can narrow sites later. An owner or admin can choose a shared profile
   when a shared worker exists. A shared machine's recorded operator is shown before you sign in.
4. Choose the session length and, once a browser has run on the profile, whether to keep its sign-ins. Choose **Start
   sign-in** and open the live browser. Use **Address** to go to the website and sign in. Paste directly on the picture
   with Ctrl+V or Cmd+V; **Keyboard** also supports typing and pasting, including on a phone. Choose **Finish it** on
   the profile page and wait for the worker to confirm that the sign-ins are saved. That includes sites that forget you
   when an ordinary browser is closed. A site can still end a sign-in itself; then sign in again. Closing or losing the
   live view keeps the session running until the time shown; **Go on with it** opens it again. Agents cannot enter while
   you are signing in.
5. Give your agent access through the existing connection permissions and ask it to open this profile. For a Playwright
   MCP client, for example:

   ```sh
   kelso browser open shop --purpose "use the website" -- npx @playwright/mcp
   ```

   Use your profile's name instead of `shop`. The wrapper gives the client its browser address through the environment
   and closes the session when the client ends. Other browser clients can run behind `--` and use `KELSO_BROWSER_URL`.
   Existing connection permissions apply, including approval where those settings require it.

### A gateway with a local certificate

The CLI checks the gateway's certificate itself, but the client behind `--` makes its own connection and checks it
again. Node clients such as the Playwright MCP server read extra certificates from `NODE_EXTRA_CA_CERTS`.

- **The gateway's certificate is self-signed and says `CA:FALSE`:** `kelso browser open` sets the variable for the client
  it starts, with the certificate that the CLI has accepted for this gateway. It does so only for that command.
- **The certificate is self-signed and may sign others** (`CA:TRUE`, or it doesn't say). `openssl req -x509` makes them so
  unless told otherwise. kelso doesn't hand it over: the client would take the holder of the gateway's key as an authority
  for every site it visits. The command says so and still runs. Better make the certificate anew with
  `-addext basicConstraints=critical,CA:FALSE`, and check with `openssl x509 -noout -text -in FILE` that it says
  `CA:FALSE` once; or accept this and set the variable yourself to a copy of the gateway's certificate file.
- **The certificate is signed by a local authority,** as the installer makes it: the CLI accepts the gateway by its
  identity and never sees the authority, so it can't hand it on; it says so. Copy `ca/kelso-ca.pem` from the installer's
  folder to the machine where the client runs and name it yourself:

  ```sh
  NODE_EXTRA_CA_CERTS=/path/to/kelso-ca.pem kelso browser open shop --purpose "use the website" -- npx @playwright/mcp
  ```

  For a certificate from an authority of your own, name that authority's certificate instead.

A variable that is already set stays as it is. kelso turns no certificate check off and changes no system store. Node
knows no way to trust a certificate for one address only: while the command runs, it and the programs it starts (with
`npx` also the download) accept what the named file vouches for, for any address. Whoever holds the key of an authority
that you name there, or of a self-signed certificate that may sign others, can pose as any site towards them. The
certificate that kelso hands over by itself vouches only for the names in it.

No website password or browser address needs copying into kelso's settings. Pictures and typed input are not stored or
logged at the gateway or worker; the browser's saved profile remains on the worker.

## Pause a profile or a whole worker

**Pause** on a profile's page stops that profile only. **Pause worker** on **Browser profiles** stops every profile on
that worker, on a shared one also other people's, until somebody resumes it there. Both keep the profiles and their
sign-ins. An agent that asks for a profile hears which of the two is paused. Pausing a worker asks for your passkey; an
owner or admin can do it for every worker they see, a member for their own.

## Recover an existing worker

Website names visible paused workers; somebody allowed to manage one can resume it with its ordinary passkey review.
Others are directed to its operator or a workspace owner or administrator. Withdrawn workers appear only when no usable
worker remains, in one recovery block. For a single withdrawn worker, setup carries its name; with several it asks for
the name as usual. Another person's personal worker is not shown in this flow.

A selected worker that has never connected says so. Beside sign-in, a short hint points to Docker and network access on
that worker's machine if sign-in waits. A historical connection number is not presented as a live connectivity check.

## Update or remove

Update the CLI and the source checkout, then rerun setup from that checkout, or with `--source DIR`. It warns that active browsers end and waits for
someone signing in to finish and for saving to complete. `--yes` does not bypass that wait. `--interrupt-sign-in` explicitly
ends it instead. If the gateway cannot report sign-ins, update the gateway first or explicitly choose that override.
A page opened during the update may need reopening. An unclean worker stop warns that some profiles may not have been
saved; check their profile pages before relying on them.

A rebuild installs the Chromium and Debian packages of the dates that the checkout names, not those of today. For newer
security updates before kelso moves those dates, run `scripts/browser-image-snapshot.sh` in the checkout, on Linux or
macOS, and then setup. If Debian's archive has not finished its newest import, give the script an earlier date
([Building browser images](../../browser/image/README.md)).

`kelso browser remove` stops and removes the local worker, keeping saved profiles and its state by default.
`--delete-profiles` explicitly chooses destruction of that data and the worker's key. Local removal leaves the worker's
record in the gateway; withdrawal or marking that it will not return is separate. The profile page supports pausing,
resuming and deleting individual profiles, and reports when the worker has not confirmed deletion.

### Text in the live picture

Paste, Keyboard and keys pressed on the picture take any text: accents, Cyrillic, €, emoji and other scripts, also in
password fields, in the address bar and on pages that forbid pasting. It arrives as keys, in order, and nothing of it goes
through the browser's clipboard. At most 2,000 characters are taken at a time; a long text with many different letters
takes a few seconds to appear.

Letters that take several keys to write, such as some accents, Japanese or a phone's suggestions, work in **Keyboard**: they
are sent when the word is finished.

A few rare characters can't be typed, among them the wide ＠ (U+FF20). Pasted text that has one is refused whole, and the
notice names it. Typed text arrives without it, and the notice goes on naming what was left out until you choose Keyboard
or Address again.

If Chromium itself hangs, such letters are left out instead of coming out wrong, and the notice names them. Type them again
when the picture moves.

Pages get the text as from any keyboard, but not the names of these keys: in a page's `keydown` event, `key` is the
character U+0000 for a letter that a US keyboard doesn't have. A page that reads letters only from there doesn't get them.

Pages of other sites don't see such letters on the keyboard, with one exception: a page that replaces the one you typed into, or
takes the focus from it, without a click or a key such as Enter and within a second of your last letter. It could learn
which of its own letters you had typed just before, and about how many different ones.

If the notice says that the worker is an older one, only plain English letters, digits and common symbols work. Run
`kelso browser setup` on the worker's machine to update it.

The rendered input regression is opt-in because it builds and runs the shipped Chromium and Neko containers plus
an outer Chromium viewer. After `make web-install` and `cd web/apps/admin && pnpm exec playwright install chromium`,
run from the repository root:

```sh
go test -tags kelso_container,kelso_viewer_text -count=1 -timeout 8m \
  -run '^TestViewerPrintableTextWithChromiumAndNeko$' ./browser/internal/containers
```

It serves an isolated local echo page, sends all printable ASCII through paste and Keyboard both immediately and with
100 ms between characters, compares the actual field and visible echo, sends keys as Caps Lock, German and AltGr layouts
give them, types other scripts, emoji and 200 different letters in all three ways into a text field and a password field,
and checks that Shift is released after typing and closing a view with Shift down. Typed values are excluded from
diagnostics. The ordinary web check tests what the page sends and refuses; it does not replace the rendered regression.

`TestSpareKeysTellOtherPagesNothing` in the same package, with `-tags kelso_container`, types into the shipped browser and
checks that other pages learn nothing of it from the keyboard, and that a browser that hangs gets no wrong letter.
