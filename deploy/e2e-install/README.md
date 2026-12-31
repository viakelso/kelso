# e2e-install: a real install, as root, on fresh hosts

`make e2e-install` installs `make dist`'s release with `deploy/install.sh --mode binary --systemd system` on a fresh
Ubuntu LTS and a fresh Debian stable host, as root, and runs the first run against it. It exists because the bugs a
first real server install found (no `useradd` on a `systemd-run` PATH, host commands failing as root, the host not
resolving its own origin name, an install log with the recovery key left 0644) all passed tests that ran the
installer without root or with fakes.

```
make e2e-install                  # both distributions (about 5 minutes each)
make e2e-install DISTROS=debian   # one
KELSO_E2E_INSTALL_KEEP=1 make e2e-install DISTROS=ubuntu   # keep the container after a failure, to look around
```

It needs Docker (rootful; cgroup v2) and what `make dist` needs (Go, pnpm). Not part of `make check`: CI
(`.github/workflows/e2e-install.yml`) runs it on every change to the installer, the host commands and the hints
that name them, and nightly.

## What runs

`scripts/e2e-install.sh` builds the release (`make dist` for this machine's architecture) and a newer build of the
same tree, builds the host image (this directory's `Dockerfile`: the distribution, its systemd, its Postgres, curl,
openssl, sudo; nothing of kelso), starts one container per distribution with systemd as PID 1, copies the installer
and the releases in, and runs the Playwright suite `web/apps/admin/e2e-install`. In order:

1. Postgres roles made the way `deploy/README.md` says: the release's `10-kelso-roles.sh`, as `postgres`.
2. An origin whose name the host can't resolve is refused before anything is installed (no users, binaries or
   state), with the `/etc/hosts` line to add.
3. The install as root: from an interactive root login shell on a terminal, or as a `systemd-run` unit with
   `PATH=/usr/bin:/bin`, its output to a file systemd creates 0644 (the installer must make it 0600). Ubuntu
   installs from the shell and upgrades as a unit; Debian the other way round. Only the terminal is asked whether new
   connections may change things; it gives no answer, so on both the connection of step 6 starts read-only.
4. The owner opens the URL the installer printed and enrols a passkey (Chromium with a CDP virtual authenticator); the
   installer then approves the broker it started. A second broker is approved by its SAS in the admin.
5. Every secret's mode and owner (the service state, each file private to its service user; the configuration;
   the local CA; the installer's record), and the recovery key in no log or file but the installer's own output.
6. The CLI signs in with the line the installer printed, approved in the admin; the operator lists api.github.com in
   the broker's `outbound_allow_private`; a connection made in the admin gets its credential with the command its
   page shows (the broker checks the account at the service); an agent call makes its declared read, waits for
   approval, is approved, and the write reaches the service.
7. Every host command a hint names, verbatim, as root (see below). `serve` and `run` as root with the units
   stopped must drop to the service's user; afterwards the files are still the services'.
8. `docker restart` (systemd shuts down and boots): the services, the CLI's session and the resolution come back.
9. An upgrade to the newer build, run as an operator upgrades: without `--origin`, with lines added by hand to
   `gateway.env` and `broker.env` (`KELSO_ADMIN_SESSION_MAX`, `KELSO_BROKER_LOG_LEVEL`), from a release directory
   that lacks another platform's CLI build. The installer keeps the origin, the listen address, the certificate and
   those lines (both services start with them), and warns about the missing CLI; `kelso-broker version` names the new
   release. Then the older build is refused as a downgrade; finally `identity rotate`.

## Host commands

`conformance/e2e` `TestEveryHostCommandHintRunsInInstallE2E` (part of `make check`) finds every `kelso-gateway` and
`kelso-broker` command the operator is told to run: string literals in the Go sources (errors, hints, the admin
API's `local_*_command` fields), the web admin's pages, the installer's output and the operator docs. Each must be
in the suite's `HOST_COMMANDS`, and the suite fails if one of those never ran. A new hint without an e2e step fails
`make check`; a new subcommand must be added to the test's grammar (`TestHostGrammarMatchesDispatchers`).

## The container

No `--privileged`: the container gets `CAP_SYS_ADMIN`, seccomp and AppArmor unconfined and a private cgroup
namespace, and remounts its own cgroup tree read-write before starting systemd. `/run` and `/tmp` are tmpfs, `/tmp`
`noexec` as on hardened servers.

Why `CAP_SYS_ADMIN`, which Docker's default set leaves out: every step that needs it is systemd doing what it does on
a real server, and the test is about the units as shipped.

- `mount`: `boot.sh` remounts `/sys/fs/cgroup` read-write (Docker mounts it read-only) and unmounts Docker's
  `/etc/hosts` and `/etc/resolv.conf` bind mounts; systemd, as PID 1, then mounts its own API filesystems.
- cgroups: systemd creates and delegates a cgroup per unit in that tree, and moves processes between them.
- The kelso units' sandboxing (`ProtectSystem`, `ProtectHome`, `PrivateTmp`, `InaccessiblePaths`, …): systemd builds
  a mount namespace for each service with `unshare` and `mount`, and can't start the service without this
  capability.
- seccomp and AppArmor are unconfined because Docker's default seccomp profile refuses `mount`, `unshare` and
  installing a seccomp filter of one's own (`SystemCallFilter`) whatever the capabilities, and its AppArmor profile
  refuses mounts.

Taking the sandboxing out of the units under test, or faking systemd, would test a different install. The cost:
the container runs as real root (no user namespace) with a wide kernel surface, close to `--privileged` in effect
although devices and the host's cgroups stay out of reach. What runs inside is this tree's own build, so this is
fine on CI's throwaway runners and on a developer machine of your own; don't run it on a shared host whose other
workloads you don't want exposed to the code under test. Rootless Docker or Sysbox would contain it better where
they are available; the script doesn't need either.

Loopback only: each container is on an internal Docker network of its own (no route out, nothing published on the
host). The origin is `https://kelso.e2e.test:8443`; the browser maps that name to the container's address, which is
fixed so it survives the reboot. The host's resolver is its own dnsmasq on 127.0.0.1 (`dnsmasq.conf`; Docker's, on
an internal network, can only fail a lookup, never say a name doesn't exist): on Ubuntu it answers the origin's name
with the container's address, as MagicDNS does on a tailnet; on Debian it answers NXDOMAIN until the test adds the
`/etc/hosts` line the installer printed, which points the name at 127.0.0.1. `boot.sh` makes `/etc/hosts` and
`/etc/resolv.conf` ordinary files of the container, so the operator's line survives the reboot as on a real host.

No real services: the connection is GitHub's with a canary token, and GitHub is a fake
(`conformance/testkit/fakegithub`, the one `make e2e-real` uses) in a second container on the test network. The
release broker has no test hook, so the fake is reached the way a service on the broker's network is: the host's
DNS (dnsmasq) answers api.github.com with the fake's address, the fake's certificate is in the host's system roots
(`update-ca-certificates`), and the broker's `outbound_allow_private` names the host. The suite reads the fake's
request log to check that the declared read runs before the hold and the write only after the approval.

The test network's subnet is a random 10.x.y.0/24 that this machine doesn't already route (a VPN's, say), so it
can't shadow such a route while it runs.

Out of scope: release signatures. `make dist` builds an unsigned release, so the test installs it from `file://` with
`--insecure-skip-verify`; the installer's verification (ssh-keygen's window test, the pinned `kelso-verify`, both
signatures) runs in `conformance/e2e` (`TestInstallerVerifiesBothSignatures`) and in `make release-dry`.

Every container and network the script starts carries the label `kelso-e2e-install=<run>` and is removed when it
exits, pass or fail (unless `KELSO_E2E_INSTALL_KEEP=1`).
