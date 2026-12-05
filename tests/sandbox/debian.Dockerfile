ARG VERSION=12
FROM debian:${VERSION}
ENV container=docker DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv openssh-server sudo curl ca-certificates iproute2 tmux \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash -G sudo debian \
 && echo 'debian ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/debian \
 && mkdir -p /home/debian/.ssh /run/sshd \
 && chown -R debian:debian /home/debian/.ssh && chmod 700 /home/debian/.ssh \
 && systemctl enable ssh \
 && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
      systemd-modules-load.service sys-kernel-config.mount sys-kernel-debug.mount sys-fs-fuse-connections.mount \
      getty@tty1.service console-getty.service

COPY entrypoint.sh /entrypoint.sh
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
