#!/bin/sh
# PID 1 of the e2e-install container: make the container's own cgroup tree writable (docker mounts it read-only
# without --privileged; the container runs with --cgroupns=private and CAP_SYS_ADMIN) and hand over to systemd.
set -e
mount -o remount,rw /sys/fs/cgroup
# Docker bind-mounts /etc/hosts and writes it afresh on every start, so an operator's line would be gone after the
# reboot. Make it an ordinary file of the container, as on a real host: Docker's content on the first boot, kept since.
# The resolver is the host's own (dnsmasq on 127.0.0.1), not Docker's, which can't say NXDOMAIN on an internal network.
if mountpoint -q /etc/hosts; then
	cp /etc/hosts /run/hosts.docker
	umount /etc/hosts
	if [ ! -e /var/lib/e2e-hosts-kept ]; then
		cp /run/hosts.docker /etc/hosts
		touch /var/lib/e2e-hosts-kept
	fi
fi
if mountpoint -q /etc/resolv.conf; then
	umount /etc/resolv.conf
fi
echo 'nameserver 127.0.0.1' >/etc/resolv.conf
exec /sbin/init
