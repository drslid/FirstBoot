ARG VERSION=24.04
FROM ubuntu:${VERSION}
ENV container=docker DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv openssh-server sudo curl ca-certificates iproute2 tmux \
 && rm -rf /var/lib/apt/lists/* \
 && (id ubuntu >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu) \
 && usermod -aG sudo ubuntu \
 && echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ubuntu \
 && mkdir -p /home/ubuntu/.ssh /run/sshd \
 && chown -R ubuntu:ubuntu /home/ubuntu/.ssh && chmod 700 /home/ubuntu/.ssh \
 && systemctl enable ssh \
 && systemctl mask systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
      systemd-modules-load.service sys-kernel-config.mount sys-kernel-debug.mount sys-fs-fuse-connections.mount \
      getty@tty1.service console-getty.service

COPY entrypoint.sh /entrypoint.sh
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
