#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ "$(id -u)" -ne 0 ]; then
    echo "Usage as root: $0 /path/to/aumn-hub" >&2
    exit 2
fi
binary=$1
test -x "$binary"
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
checksum=$(sha256sum "$binary")
release="/usr/local/lib/aumn-hub/releases/${checksum%% *}"

getent group aumn-hub >/dev/null || groupadd --system aumn-hub
id -u aumn-hub >/dev/null 2>&1 || useradd --system --gid aumn-hub \
    --home-dir /var/lib/aumn-hub --shell /usr/sbin/nologin aumn-hub
install -d -m 0750 -o root -g aumn-hub /etc/aumn-hub
install -d -m 0700 -o aumn-hub -g aumn-hub /var/lib/aumn-hub /var/lib/aumn-hub/backups
install -d -m 0755 "$release" /usr/local/libexec
if [ ! -f "$release/aumn-hub" ]; then
    install -m 0755 "$binary" "$release/aumn-hub.new"
    mv -f "$release/aumn-hub.new" "$release/aumn-hub"
fi
# Prepare the release link on the same filesystem so replacement is atomic.
link_dir=$(mktemp -d /usr/local/bin/.aumn-hub.XXXXXXXX)
trap 'rm -f "$link_dir/aumn-hub" && rmdir "$link_dir"' EXIT
ln -s "$release/aumn-hub" "$link_dir/aumn-hub"
mv -Tf "$link_dir/aumn-hub" /usr/local/bin/aumn-hub

if [ ! -e /etc/aumn-hub/hub.toml ]; then
    install -m 0640 -o root -g aumn-hub "$root/config/hub.example.toml" /etc/aumn-hub/hub.toml
fi
install -m 0755 "$root/deploy/backup.py" /usr/local/libexec/aumn-hub-backup
install -m 0644 "$root/deploy/aumn-hub.service" "$root/deploy/aumn-hub-backup.service" \
    "$root/deploy/aumn-hub-backup.timer" /etc/systemd/system/
printf 'Installed release %s\n' "$release"
