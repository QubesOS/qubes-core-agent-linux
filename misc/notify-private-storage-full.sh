#!/bin/sh

# Tell the user if there is no space or no inodes left on /rw. Dom0 can only
# see the used space, so it doesn't notice when a VM runs out of inodes.

command -v notify-send > /dev/null 2>&1 || exit 0
mountpoint -q /rw || exit 0

available_kib=$(df --output=avail /rw | tail -n 1)
inodes=$(df --output=itotal /rw | tail -n 1)
available_inodes=$(df --output=iavail /rw | tail -n 1)

if [ "$available_kib" -lt 1024 ]; then
    reason="There is no free space left."
# Some filesystems, like btrfs, have no fixed number of inodes and report 0.
elif [ "$inodes" -gt 0 ] && [ "$available_inodes" -lt 16 ]; then
    reason="It contains too many files."
else
    exit 0
fi

# The notification daemon may still be starting.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    notify-send --urgency=critical --icon=drive-harddisk \
        "Private storage is full" \
        "$reason Some files or settings may be missing. Delete files or increase the private storage size in the qube settings, then restart this qube." \
        && exit 0
    sleep 1
done
exit 1
