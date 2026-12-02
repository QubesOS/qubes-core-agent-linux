#!/bin/bash

# Source Qubes library.
# shellcheck source=init/functions
. /usr/lib/qubes/init/functions

set -e

/usr/lib/qubes/init/setup-rwdev.sh
if has_ephemeral_storage; then
  mount -o nosuid,nodev "$(private_device)" /rw
elif [ -e /dev/xvdb ] ; then
  mount /rw
fi
/usr/lib/qubes/init/setup-rw.sh

if is_fully_persistent; then
  if is_custom_persist_enabled; then
    echo "custom-persist does not support fully persistent VMs (TemplateVMs/StandaloneVMs), ignoring" >&2
  fi
  mount_home=true
  mount_usr_local=true
elif is_custom_persist_enabled; then
  mount_home=false
  mount_usr_local=false

  while read -r qubes_persist_entry; do
    [[ "$qubes_persist_entry" =~ \=\ /home$ ]] && mount_home=true
    [[ "$qubes_persist_entry" =~ \=\ /usr/local$ ]] && mount_usr_local=true
  done <<< "$(qubesdb-multiread /persist/)"
else
  mount_home=true
  mount_usr_local=true
fi

if $mount_home; then
  setup_default_user "/rw/home"
else
  setup_default_user "/home"
fi

if $mount_home; then
  initialize_home "/rw/home" ifneeded
  under_systemd || mount -o noauto,bind,defaults,nosuid,nodev /rw/home /home
else
  under_systemd && disable_persistent_home
  initialize_home "/home" unconditionally
fi

if $mount_usr_local; then
  under_systemd || mount -o noauto,bind,defaults /rw/usrlocal /usr/local
else
  under_systemd && disable_persistent_usrlocal
fi

under_systemd && systemctl daemon-reload || exit 0
