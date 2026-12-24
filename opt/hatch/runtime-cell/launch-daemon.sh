#!/bin/sh
set -eu

machine=htch-runtime
bootstrap_watcher_pid=

queue_runtime_cell_bootstrap_phase() {
    "/opt/hatch/bin/spawnd" queue-runtime-cell-bootstrap \
        --jarvis-home "/home/hatch" \
        --phase "$1" \
        --status "$2" \
        --started-at-ms "$3" \
        --completed-at-ms "$4" || true
}

start_runtime_cell_bootstrap_watcher() {
    "/opt/hatch/bin/spawnd" watch-runtime-cell-bootstrap \
        --jarvis-home "/home/hatch" >/dev/null 2>&1 &
    bootstrap_watcher_pid=$!
}

stop_launch_watchers() {
    if [ -n "$bootstrap_watcher_pid" ]; then
        kill "$bootstrap_watcher_pid" >/dev/null 2>&1 || true
        wait "$bootstrap_watcher_pid" >/dev/null 2>&1 || true
        bootstrap_watcher_pid=
    fi
}

trap 'stop_launch_watchers' EXIT INT TERM

start_runtime_cell_bootstrap_watcher

rootfs=$("/opt/hatch/runtime-cell/resolve-rootfs-path.sh" "/var/lib/hatch-runtime/rootfs")
echo "runtime-cell launch: using rootfs at $rootfs" >&2

# Image support is independent of the product gate. A generic bundle build
# has no HBI rootfs, so stage on the host at every launch. Only ENOENT means
# legacy no-policy Chrome; inaccessible/malformed sources abort before nspawn.
#
# The image's own policy path is NOT the bind source. Every directory below
# the HBI rootfs is owned by the browser cell's in-cell root, and nspawn
# follows a symlinked bind source, so naming that path here would resolve it
# a second time as host root and let the cell swap a verified file for a
# symlink to any host file. `fsop stage-file` instead copies the bytes out of
# the very descriptor it verified, into this root-owned per-boot directory,
# and the staged copy is what gets bound. `absent` also clears any copy an
# earlier boot staged, so a vanished source can never bind stale bytes.
policy_presence="$("/opt/hatch/bin/spawnd" fsop stage-file \
    --root "/var/lib/hatch-browser/rootfs-base" --path "usr/share/hatch/chromium/webgl-allowed-domains.txt" \
    --staged-root "/run/hatch/runtime-cell" \
    --staged-path "browser-webgl-allowed-domains.txt")"
case "$policy_presence" in
    staged|absent) ;;
    *) echo "runtime-cell launch: invalid Chromium policy staging result" >&2; exit 1 ;;
esac
launch_trees="$(
if [ -f /run/hatch/runtime-cell/browser-webgl-allowed-domains.txt ] && [ ! -L /run/hatch/runtime-cell/browser-webgl-allowed-domains.txt ]; then echo 'BindReadOnly=/run/hatch/runtime-cell/browser-webgl-allowed-domains.txt:/var/lib/hatch-browser/rootfs-base/usr/share/hatch/chromium/webgl-allowed-domains.txt'; fi
if [ -e /opt/hatch-image/bin/reboot-as-poweroff ] || [ -L /opt/hatch-image/bin/reboot-as-poweroff ]; then echo 'Inaccessible=/opt/hatch-image/bin/reboot-as-poweroff'; fi
)"
# The Muse Games SDK, which the daemon reads and sends to GPU jobs, is host
# image content on images that install it on the host's read-only root. The
# cell sees it only through this read-only bind, so code in the cell can't
# rewrite what the daemon runs. Images without it (cvm) bind nothing.
muse_games_sdk=/opt/muse-games/sdk
# --settings=override would discard a command-line --bind-ro addition. Extend
# the existing upload-store overlay instead; its private mount namespace keeps
# the installed config unchanged, and each new launch starts from that config.
if [ -n "$launch_trees" ] || [ -e /usr/lib/hatch/upload-store-home.tmpfiles ] \
    || { [ -d "$muse_games_sdk" ] && [ ! -L "$muse_games_sdk" ]; }; then
    (
        image_bind_config="$(mktemp /run/hatch/runtime-cell/image-binds-nspawn.XXXXXX)"
        trap 'rm -f "$image_bind_config"' EXIT
        nspawn_config="/etc/systemd/nspawn/$machine.nspawn"
        cat "$nspawn_config" > "$image_bind_config"
        printf '\n[Files]\n' >> "$image_bind_config"
        if [ -e /usr/lib/hatch/upload-store-home.tmpfiles ]; then
            printf 'BindReadOnly=/run/hatch/upload-store\n' >> "$image_bind_config"
        fi
        if [ -n "$launch_trees" ]; then
            printf '%s\n' "$launch_trees" >> "$image_bind_config"
        fi
        if [ -d "$muse_games_sdk" ] && [ ! -L "$muse_games_sdk" ]; then
            printf 'BindReadOnly=%s\n' "$muse_games_sdk" >> "$image_bind_config"
        fi
        mount --bind "$image_bind_config" "$nspawn_config"
    )
fi

set -- \
    /usr/bin/systemd-nspawn \
    --quiet \
    --boot \
    --keep-unit \
    --settings=override \
    --directory="$rootfs" \
    --machine=htch-runtime

if /usr/bin/systemd-nspawn --help 2>&1 | grep -q -- '--private-users-ownership'; then
    # Use 'map' (ID-mapped mount) instead of 'auto' (recursive chown).
    # 'auto' recursively chowns the rootfs tree. The runtime cell instead keeps
    # a fixed PrivateUsers range and heals rootfs ownership explicitly before
    # boot, so 'map' preserves the guest view without mutating the on-disk tree
    # during every start. Requires systemd >= 252.
    set -- "$@" --private-users-ownership=map
else
    echo "systemd-nspawn lacks --private-users-ownership support; runtime cell rootfs ownership would be broken" >&2
    exit 1
fi

# Migration hygiene: earlier revisions copied the revealed binaries into an overlay upper in
# /run tmpfs, briefly under /var/lib/hatch/bin-scoped, and then on the RV at
# /hatch/runtime-cell/bin-scoped. Clear all three (safe: this launcher's private mount
# namespace is fresh, so no live overlay references them; pre-RV the RV path is simply
# absent). Removable after one release cycle.
rm -rf /run/hatch/bin-scoped-upper /run/hatch/bin-scoped-work \
    /var/lib/hatch/bin-scoped /hatch/runtime-cell/bin-scoped 2>/dev/null || true

reveal_label=runtime-cell
scratch_prefix=/run/hatch/
. "/opt/hatch/runtime-cell/reveal-scoped.sh"

exec "$@"
