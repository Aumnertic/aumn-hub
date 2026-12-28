#!/usr/bin/env bash
set -euo pipefail
umask 077

if [ "$#" -lt 2 ] || [ "$(id -u)" -ne 0 ]; then
    echo "Usage as root: $0 /path/to/aumn-hub <profile> [profile...]" >&2
    exit 2
fi

binary=$1
shift
profiles=("$@")
profiles_root=/var/lib/aumn-hub/profiles

test -x "$binary"
for profile in "${profiles[@]}"; do
    if [[ ! "$profile" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ ]]; then
        echo "Invalid profile name: $profile" >&2
        exit 2
    fi
done

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
checksum=$(sha256sum "$binary")
release="/usr/local/lib/aumn-hub/releases/${checksum%% *}"

getent group aumn-hub >/dev/null || groupadd --system aumn-hub
id -u aumn-hub >/dev/null 2>&1 || useradd --system --gid aumn-hub \
    --home-dir /var/lib/aumn-hub --shell /usr/sbin/nologin aumn-hub

# Group traverse (0710) allows authorized supplementary-group callers (e.g. aumn-agent)
# to connect to <profile>/hubd.sock (0660) without listing directories or reading 0600 files.
install -d -m 0710 -o aumn-hub -g aumn-hub /var/lib/aumn-hub "$profiles_root"

for profile in "${profiles[@]}"; do
    pdir="$profiles_root/$profile"
    if [ ! -f "$pdir/hub.toml" ] || [ ! -f "$pdir/secrets.env" ]; then
        echo "Profile '$profile' is not initialized at $pdir (expected hub.toml and secrets.env)." >&2
        echo "Initialize it first with: sudo -u aumn-hub /usr/local/bin/aumn-hub --profiles-dir $profiles_root --profile $profile init --listen 127.0.0.1:<port>" >&2
        exit 1
    fi
    chmod 0710 "$pdir"
    chown aumn-hub:aumn-hub "$pdir"
    test "$(stat -c '%U:%a' "$pdir/secrets.env")" = aumn-hub:600
done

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

install -m 0755 "$root/deploy/backup.py" /usr/local/libexec/aumn-hub-backup
install -m 0644 \
    "$root/deploy/aumn-hub@.service" \
    "$root/deploy/aumn-hub-backup@.service" \
    "$root/deploy/aumn-hub-backup@.timer" \
    /etc/systemd/system/

printf 'Installed release %s for profiles: %s\n' "$release" "${profiles[*]}"
