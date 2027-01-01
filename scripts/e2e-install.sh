#!/usr/bin/env bash
# e2e-install.sh [DISTRO…]: install make dist's release for real, as root, on fresh distribution hosts, and run the
# first-run flows against it (make e2e-install; deploy/e2e-install/README.md).
#
# DISTRO is ubuntu (Ubuntu 24.04 LTS) or debian (Debian 13), default both. For each, a disposable container runs the
# distribution's systemd as PID 1 and its own Postgres; the Playwright suite web/apps/admin/e2e-install installs the
# release with deploy/install.sh --mode binary --systemd system (from an interactive root shell and under
# systemd-run with a minimal PATH), enrols a passkey, approves the broker, signs in the CLI, runs every host command
# the hints name, reboots the container, upgrades to a newer build (without --origin, with lines added to the env
# files, from a release directory without another platform's CLI) and checks a downgrade is refused.
#
# The containers sit on an internal Docker network of their own: no route out, nothing published on the host; the
# browser reaches the gateway at the container's address. A second container on that network plays api.github.com
# (conformance/testkit/fakegithub), as a service on the broker's network: the host's DNS names it, its certificate is
# in the host's system roots, and the suite lists the host in the broker's outbound_allow_private. So the installed
# release broker, with no test hook, makes a GitHub write's declared read and, once approved, the write itself. They get CAP_SYS_ADMIN, seccomp and AppArmor unconfined and
# a private cgroup namespace (not --privileged): systemd needs to manage its cgroup tree, and the kelso units'
# sandboxing (ProtectSystem, PrivateTmp, InaccessiblePaths, SystemCallFilter…) makes mount namespaces and seccomp
# filters, which Docker's default profiles refuse. Every container and network made here is removed on exit.
#
# On CI (CI set), the ubuntu run also sets up kelso's browser worker for real on the machine that runs this, with
# kelso browser setup and that machine's own Docker, against the installed gateway (the suite's browserWorker). For
# that it adds a line for the origin's name to the machine's /etc/hosts with sudo, and takes it out again on exit
# with what the worker left in Docker. With CI unset, no browser worker or /etc/hosts change is made; the existing
# install test still builds and runs its disposable containers in Docker.
#
# Environment:
#   KELSO_E2E_INSTALL_KEEP=1   leave the containers running after a failure, to look around (remove them with
#                              docker rm -f $(docker ps -aq --filter label=kelso-e2e-install))
set -euo pipefail

if [[ -n ${CI:-} && -z ${KELSO_E2E_DEADLINE:-} ]]; then
	echo 'e2e-install: deadline is 30 minutes; a timeout terminates the run and its cleanup.'
	exec timeout --verbose --signal=TERM --kill-after=90s 30m env KELSO_E2E_DEADLINE=1 "$0" "$@"
fi

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
distros=("$@")
[[ ${#distros[@]} -gt 0 ]] || distros=(ubuntu debian)

# Digest-pinned bases: the current Ubuntu LTS and Debian stable.
declare -A base=(
	[ubuntu]=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
	[debian]=debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
)
# How the origin's name resolves on the host: ubuntu through DNS (the host's resolver answers it, as MagicDNS does
# on a tailnet); debian not at all (NXDOMAIN) until the operator adds the /etc/hosts line the installer prints.
declare -A resolve=([ubuntu]=dns [debian]=hosts)
for d in "${distros[@]}"; do
	[[ -n ${base[$d]:-} ]] || { echo "e2e-install: unknown distro $d (ubuntu, debian)" >&2; exit 2; }
done

command -v docker >/dev/null || { echo "e2e-install: needs docker" >&2; exit 1; }
if [[ -n ${CI:-} && " ${distros[*]} " == *' ubuntu '* ]]; then
	echo "e2e-install: this machine's Docker for the browser worker, before the build:"
	timeout 30s docker version --format '  docker {{.Server.Version}}, API {{.Server.APIVersion}}'
	timeout 30s docker info --format '  storage driver {{.Driver}}, {{.NCPU}} CPUs, {{.MemTotal}} bytes of memory'
	df -B1 / "$(timeout 30s docker info --format '{{.DockerRootDir}}')" | sed 's/^/  /'
fi
arch=$(go env GOARCH)
run=e2e-$(date +%s)-$$
label=kelso-e2e-install=$run
work=$(mktemp -d "${TMPDIR:-/tmp}/kelso-e2e-install.XXXXXX")
status=1
worker=test-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
hosts_line=

cleanup() {
	if [[ -n $hosts_line ]]; then
		sudo -n sed -i "\|^$hosts_line\$|d" /etc/hosts || true
		local w
		mapfile -t w < <(docker ps -aq --filter "label=com.viakelso.browser.host=$worker")
		[[ ${#w[@]} -eq 0 ]] || docker rm -f "${w[@]}" >/dev/null || true
		mapfile -t w < <(docker volume ls -q --filter "label=com.viakelso.browser.host=$worker")
		docker rm -f "$worker-holder" >/dev/null 2>&1 || true
		[[ ${#w[@]} -eq 0 ]] || docker volume rm "${w[@]}" >/dev/null || true
	fi
	if [[ $status != 0 && ${KELSO_E2E_INSTALL_KEEP:-} == 1 ]]; then
		echo "e2e-install: failed; containers kept (KELSO_E2E_INSTALL_KEEP=1): docker ps --filter label=$label" >&2
		return
	fi
	local ids nets
	mapfile -t ids < <(docker ps -aq --filter "label=$label")
	[[ ${#ids[@]} -eq 0 ]] || docker rm -f "${ids[@]}" >/dev/null
	mapfile -t nets < <(docker network ls -q --filter "label=$label")
	[[ ${#nets[@]} -eq 0 ]] || docker network rm "${nets[@]}" >/dev/null
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# 1. The release, as make dist builds it, and a newer build of the same tree for the upgrade.
make --no-print-directory dist KELSO_DIST_PLATFORMS="linux/$arch"
current=$(awk '$1 == "version" { print $2 }' dist/release/kelso-release.txt)
next=v0.0.1-${current#v0.0.0-}
mkdir -p "$work/release"
cp -R dist/release "$work/release/current"
# The newer build is made for a second platform too, whose directory is then left out, as an operator who copies
# only this host's platform does: its manifest lists that platform's CLI, which the release directory lacks (the
# upgrade installs with a warning; the first real upgrade stopped there).
other=arm64
[[ $arch != arm64 ]] || other=amd64
KELSO_DIST_PLATFORMS="linux/$arch linux/$other" scripts/dist.sh "$work/release/next" "$next" >/dev/null
rm -rf "$work/release/next/linux_$other"
echo "e2e-install: release $current, upgrade $next"

# The fake GitHub API: a static binary for the container, and its certificate (also the CA the host trusts).
mkdir -p "$work/github"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -C conformance -o "$work/github/fake-github" ./testkit/fakegithub/cmd/fake-github
go run -C conformance ./testkit/fakegithub/cmd/fake-github cert "$work/github"

# 2. The browser and the suite's dependencies.
# pnpm runs from inside the package directory, never with -C (see web-install in the Makefile).
(cd web && pnpm install --frozen-lockfile --prefer-offline) >/dev/null
(cd web/apps/admin && pnpm e2e:install) >/dev/null

# routed SUBNET: this host has a route (other than the default one) into SUBNET or covering it. Without ip(8)
# (macOS), nothing is known to be routed.
routed() {
	command -v ip >/dev/null 2>&1 || return 1
	local r
	while read -r r; do
		[[ -z $r || $r == default* ]] || return 0
	done < <({ ip -4 route show match "$1"; ip -4 route show root "$1"; } 2>/dev/null)
	return 1
}

for d in "${distros[@]}"; do
	image=kelso-e2e-install:$d
	KELSO_CONTAINER_ENGINE=docker scripts/pull-image.sh "${base[$d]}"
	docker build -q --build-arg BASE="${base[$d]}" -t "$image" deploy/e2e-install >/dev/null

	# An internal network with a subnet of its own, so the container keeps its address across the reboot. Docker
	# checks an explicit subnet against its own networks only: one this host already routes (a VPN in 10/8) is
	# skipped, so the test network doesn't shadow it while it runs.
	net=kelso-$run-$d
	for _ in $(seq 1 20); do
		subnet=10.$((RANDOM % 200 + 20)).$((RANDOM % 250)).0/24
		if routed "$subnet"; then subnet=; continue; fi
		docker network create --internal --subnet "$subnet" --label "$label" "$net" >/dev/null 2>&1 && break
		subnet=
	done
	[[ -n $subnet ]] || { echo "e2e-install: no free subnet for the test network" >&2; exit 1; }
	ip=${subnet%.0/24}.10
	name=kelso-$run-$d
	docker run -d --name "$name" --hostname kelso-host --label "$label" --network "$net" --ip "$ip" \
		--cgroupns=private --cap-add SYS_ADMIN --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
		--tmpfs /run --tmpfs /run/lock --tmpfs /tmp "$image" >/dev/null
	timeout 90s docker exec "$name" systemctl is-system-running --wait >/dev/null || true
	# The operator copies the installer and the release onto the host.
	docker cp deploy/install.sh "$name:/root/install.sh" >/dev/null
	docker cp "$work/release/." "$name:/root/kelso-release" >/dev/null
	docker exec "$name" chown -R root:root /root/install.sh /root/kelso-release
	if [[ ${resolve[$d]} == dns ]]; then
		docker exec "$name" sh -c "echo 'address=/kelso.e2e.test/$ip' >/etc/dnsmasq.d/kelso-origin.conf && systemctl restart dnsmasq"
	fi

	# The fake GitHub API next to it; the host's DNS answers api.github.com with its address (on both distributions:
	# the network's DNS, not the operator's /etc/hosts) and the host trusts its certificate.
	github_ip=${subnet%.0/24}.20
	github=kelso-$run-$d-github
	docker create --name "$github" --label "$label" --network "$net" --ip "$github_ip" \
		--entrypoint /usr/local/bin/fake-github "$image" serve /srv/cert.pem /srv/key.pem /srv/requests.log >/dev/null
	docker cp "$work/github/fake-github" "$github:/usr/local/bin/fake-github" >/dev/null
	docker cp "$work/github/cert.pem" "$github:/srv/cert.pem" >/dev/null
	docker cp "$work/github/key.pem" "$github:/srv/key.pem" >/dev/null
	docker start "$github" >/dev/null
	docker exec "$name" sh -c "echo 'address=/api.github.com/$github_ip' >/etc/dnsmasq.d/kelso-github.conf && systemctl restart dnsmasq"
	docker cp "$work/github/cert.pem" "$name:/usr/local/share/ca-certificates/kelso-e2e-github.crt" >/dev/null
	docker exec "$name" update-ca-certificates >/dev/null

	# kelso's browser worker on this machine's Docker: on CI only, once (above).
	browser=()
	if [[ -n ${CI:-} && $d == ubuntu ]]; then
		hosts_line="$ip kelso.e2e.test # $run"
		echo "$hosts_line" | sudo -n tee -a /etc/hosts >/dev/null
		browser=(KELSO_E2E_BROWSER_WORKER="$root/dist/release/linux_$arch/kelso" KELSO_E2E_SOURCE="$root" KELSO_E2E_WORKER_NAME="$worker")
	fi

	echo "e2e-install: $d ($name, $ip, origin name by ${resolve[$d]})"
	(cd web/apps/admin && env "${browser[@]}" KELSO_E2E_REAL=1 KELSO_E2E_INSTALL=1 KELSO_E2E_DISTRO="$d" KELSO_E2E_CONTAINER="$name" KELSO_E2E_HOST_IP="$ip" \
		KELSO_E2E_GITHUB_CONTAINER="$github" \
		KELSO_E2E_RESOLVE="${resolve[$d]}" KELSO_E2E_CURRENT="$current" KELSO_E2E_NEXT="$next" \
		KELSO_E2E_WORK="$work/$d" KELSO_E2E_ORIGIN=https://kelso.e2e.test:8443 \
		pnpm exec playwright test -c playwright.install.config.ts)
	if [[ ${KELSO_E2E_INSTALL_KEEP:-} != 1 ]]; then
		docker rm -f "$name" "$github" >/dev/null
		docker network rm "$net" >/dev/null
	fi
done
status=0
echo "e2e-install: OK (${distros[*]})"
