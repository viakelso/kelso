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
   worker. Docker access gives the worker control of that machine; choose a machine you trust with your sign-ins.
   When accepted, the command opens the account page with that worker selected. With `--no-browser`, it prints the page.
3. Give the account a name and choose **Connect website**. A single worker is selected automatically; a worker carried
   by setup stays selected among several. All public sites is the default. The profile page can narrow sites later.
   An owner or admin can choose a shared profile when a shared worker exists. A shared machine's recorded operator is
   shown before you sign in.
4. Choose **Start sign-in**, review keeping or clearing existing sign-ins and the session length, then open the live
   browser. Use **Address** to go to the website and sign in. Paste directly on the picture with Ctrl+V or Cmd+V;
   **Keyboard** also supports typing and pasting, including on a phone. Choose **Finish it** on the profile page and wait
   for the worker to confirm that the sign-ins are saved. Closing or losing the live view keeps the session running
   until the time shown; **Go on with it** opens it again. Agents cannot enter while you are signing in.
5. Give your agent access through the existing connection permissions and ask it to open this profile. For a Playwright
   MCP client, for example:

   ```sh
   kelso browser open shop --purpose "use the website" -- npx @playwright/mcp
   ```

   Use your profile's name instead of `shop`. The wrapper gives the client its browser address through the environment
   and closes the session when the client ends. Other browser clients can run behind `--` and use `KELSO_BROWSER_URL`.
   Existing connection permissions apply, including approval where those settings require it.

No website password or browser address needs copying into kelso's settings. Pictures and typed input are not stored or
logged at the gateway or worker; the browser's saved profile remains on the worker.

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
