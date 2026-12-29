# A disposable host for make e2e-install: a distribution's own systemd as PID 1, its own Postgres, and the tools the
# installer expects on a fresh server (curl, openssl). Nothing kelso is in the image: the test installs make dist's
# release into it with deploy/install.sh, as an operator would. BASE is a digest-pinned Ubuntu LTS or Debian stable.
ARG BASE
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus postgresql openssl curl ca-certificates \
      procps iproute2 util-linux sudo dnsmasq \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 && systemctl mask systemd-logind.service getty.target console-getty.service systemd-firstboot.service \
 && systemctl enable postgresql.service dnsmasq.service
COPY dnsmasq.conf /etc/dnsmasq.d/e2e.conf
COPY boot.sh /usr/local/sbin/e2e-boot
# systemd stops on SIGRTMIN+3, so `docker restart` is a clean reboot.
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/usr/local/sbin/e2e-boot"]
