#!/bin/sh
# cgroup v2: a cgroup with processes cannot delegate controllers, so move ourselves to a leaf first.
set -e
mkdir -p /sys/fs/cgroup/init
xargs -rn1 < /sys/fs/cgroup/cgroup.procs > /sys/fs/cgroup/init/cgroup.procs || :
sed -e 's/ / +/g' -e 's/^/+/' < /sys/fs/cgroup/cgroup.controllers > /sys/fs/cgroup/cgroup.subtree_control
runsc install
rm -f /var/run/docker.pid
exec dockerd
