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

A self-signed certificate, or one from a local authority as the installer makes it, needs nothing from you here. Playwright,
Puppeteer and other clients don't know such a certificate and would refuse the gateway. So `kelso browser open` gives the
client behind `--` an address on your own computer, checks the gateway for it, and passes everything on. The client trusts
nothing more than before. The address works for this one browser and ends with the client.

Only without a client behind `--`, when the command prints the address for you, does your tool connect to the gateway itself
and may refuse its certificate.

No website password or browser address needs copying into kelso's settings. Pictures and typed input are not stored or
logged at the gateway or worker; the browser's saved profile remains on the worker.

## A website in your own network

A browser doesn't reach private addresses unless you allow the host, so that no website and no agent gets at your devices
by accident. To use a page in your own network, such as a NAS, allow it in two places:

1. On the worker's machine: `kelso browser setup --name WORKER --private-hosts nas.home.example`, with several hosts
   or addresses separated by commas. The profile's page shows the command with the name of its worker. The browsers
   there can then reach these devices and pages, and so can whoever drives them, an agent too. Running setup ends the
   browsers that are open. A later setup keeps the hosts, and one that names another adds it; `--private-hosts ""`
   takes them all back.
2. On the profile's page: choose **Only named hosts** and name the host there, with its port if it isn't 80 or 443.

On a shared worker this is open to every member of the workspace, who can name the host in a profile of their own. A
profile can also name it with a pattern such as `*.home.example`. A name leads to whatever address your network's DNS
gives for it, so whoever controls that entry chooses the device; an address instead of a name avoids this.

The worker's own machine stays out of reach, also by name.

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
