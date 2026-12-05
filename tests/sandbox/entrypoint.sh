#!/bin/sh
# Sandbox entrypoint. On a Docker daemon that remaps user namespaces, an image built there stores its files with
# shifted owners (root is 1000000...). Run with --userns=host those owners are wrong (sudo and ssh refuse to work),
# so shift them back once, then hand over to systemd. On a normal Docker host root owns /etc/passwd: nothing to do.
set -eu
off=$(stat -c %u /etc/passwd)
if [ "$off" != "0" ]; then
  find / -xdev -not -type l \( -uid +999 -o -gid +999 \) -printf '%U %G %m %p\0' 2>/dev/null | OFF="$off" perl -0ne '
    my ($u,$g,$m,$p) = /^(\d+) (\d+) (\d+) (.*)$/s or next;
    $u -= $ENV{OFF} if $u >= $ENV{OFF}; $g -= $ENV{OFF} if $g >= $ENV{OFF};
    chown $u, $g, $p; chmod oct($m), $p;'
fi
exec /sbin/init
