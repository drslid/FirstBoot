# BusyBox sh, no systemd: only proves that install.sh is POSIX and refuses cleanly (exit 4)
FROM alpine:3.20
RUN apk add --no-cache openssh sudo curl iproute2 bash \
 && adduser -D -s /bin/sh alpine && addgroup alpine wheel \
 && echo 'alpine ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/alpine \
 && ssh-keygen -A \
 && mkdir -p /home/alpine/.ssh && chown -R alpine:alpine /home/alpine/.ssh && chmod 700 /home/alpine/.ssh \
 && sed -i 's/^alpine:[^:]*:/alpine:*:/' /etc/shadow
CMD ["/usr/sbin/sshd", "-D", "-e"]
