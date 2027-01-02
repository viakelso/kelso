# Building browser images

The worker and browser targets build from the pinned base digests in `Dockerfile`. Debian and Debian-security package
indexes come from its two dated snapshots. Builds keep Debian's archive-signature and package-hash checks; only the
historical indexes' expiry is ignored. A build on a later day does not silently fetch newer packages. These images
have traceable inputs, inventories and output digests; they do not promise byte-identical rebuilds. The gateway's and
broker's release reproducibility is unchanged.

On Linux or macOS, advance both package sources after reviewing Debian's Chromium security update:

```sh
scripts/browser-image-snapshot.sh                         # snapshots as of now, UTC
scripts/browser-image-snapshot.sh 20270101T000000Z         # an explicit snapshot
make browser-image
make browser-sign-in
make browser-worker
```

Rebuilding with unchanged dates installs the same Chromium and security packages again, whatever the day.

The refresh script needs Bash and curl. It checks both archive locations before replacing either default. The archive can
refuse a date whose import isn't complete yet; nothing changes then, and an earlier time works.
Base-image and Neko source pins are reviewed separately. `neko-keys.patch` changes how Neko's server types characters that
a US keyboard has no key for; its head says why. A new Neko commit that it doesn't fit fails the build. Images remain
local; these commands publish nothing.
Independent browser revision delivery is separate work. There is no automatic browser update here.

## Inventory

Both runtime targets contain `/usr/share/kelso-image`. Export the same records without starting a worker:

```sh
inventory_dir=$(mktemp -d)
docker build -f browser/image/Dockerfile --target inventory --output "type=local,dest=$inventory_dir" .
```

The output has `browser/` and `worker/` directories, each with:

- The build Dockerfile and dated APT source configuration.
- `debian/packages.tsv`: installed binary package/version/architecture, exact source package/version, the copyright
  record's License aliases, and a snapshot source link. `debian/copyright/` and `debian/common-licenses/` retain complete
  records and shared texts, including those whose licenses cannot be reduced to one identifier. Aliases are not
  normalized SPDX expressions.
- `go/`: the existing release collector's package-level notices, module versions/checksums and Go version. The worker
  and browser programs have separate dependency inventories; Neko has its own notices and license.
- The browser also includes its managed Chromium policy.
- In the browser, `copied-plugins/` records the source packages and complete copyrights of the four copied JPEG
  plugins, plus their file hashes. It lists these as copied components, not installed full plugin bundles.

A missing package copyright or Go dependency license fails the build. Inventories and source links support review;
they do not establish blanket codec redistribution clearance or replace corresponding-source obligations before
publication.

## JPEG runtime

The current picture path needs GStreamer's app, videoconvertscale, jpeg and ximagesrc plugins, plus its core elements.
The runtime copies these plugins from the pinned Debian packages instead of installing the audio/video plugin bundles.
The JPEG view does not forward audio; its unused PulseAudio server is removed. Chromium retains its own package
requirements. Whether a codec can be removed from Chromium depends on that binary's actual linkage, independently of
what the JPEG view needs. Run the isolated real sign-in/save/agent-reuse case after changing this set; metadata and
cross-compilation checks alone do not prove native arm64 browser startup.

## Browser prompts

The image's managed Chromium policy disables new password saving and blocks address/card autofill and saving prompts
on every site. This keeps browser dialogs from covering the person's sign-in picture. Previously saved passwords,
website cookies and site storage are retained. The worker operator can change the image's policy; a page or agent
cannot change this machine policy inside a session. The isolated `TestBrowserSavingPrompts` submits a refused sign-in,
checks cookies and local storage, and reads only the effective managed preferences from Chromium's settings. The
pinned Chromium enforces these three policies without experimental feature flags.

The image sets the mode of every file it takes from the checkout, so a checkout made with a strict umask works: Chromium
runs as its own user and ignores a policy it can't read without saying so.

The settings follow Chromium's [password policy](https://chromeenterprise.google/policies/#PasswordManagerEnabled)
and its [address](https://chromeenterprise.google/policies/#AutofillAddressEnabled) and
[card](https://chromeenterprise.google/policies/#AutofillCreditCardEnabled) policies.

## Cookies without an end date

Many sites keep people signed in with a cookie that has no end date, and Chromium drops those when it closes. The policy
[`RestoreOnStartup: 1`](https://chromeenterprise.google/policies/#RestoreOnStartup) makes it keep them. Alone it also opens
the last session's tabs again, more of them each time, so `start-browser` removes Chromium's list of tabs before it starts.
Cookies and site storage stay. `TestProfileKeepsSessionCookies` checks both with the real browser. A site can still end a
sign-in itself. After a browser that was killed, Chromium asks "Restore pages?" as before.
