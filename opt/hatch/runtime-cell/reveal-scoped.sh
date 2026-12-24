#!/bin/sh
# --- Per-channel scoped workflow and connector-doc visibility ---------------
# Workflow and connector sources stay host-only until their independent channel
# manifests reveal them. Overlay the bind SOURCE before nspawn exposes it at
# /opt/hatch and binds its workflow tree at /opt/muse/skills: the cell's whole
# /opt/hatch is one bind of runtime-cell-exposed, so a mount under it would be
# shadowed. The unit's private mount namespace discards overlays at shutdown;
# only /run needs reset. JARVIS_CD_CHANNEL and the manifests are root-owned,
# outside the runtime cell.
_reveal_scoped_content() (
    content_kind=$1
    scope_manifest=$2
    scoped_src_dir="/opt/hatch/$content_kind-scoped"
    base_content_dir="/opt/hatch/runtime-cell-exposed/$content_kind"
    scoped_upper="$scratch_prefix$content_kind-scoped-upper"
    scoped_work="$scratch_prefix$content_kind-scoped-work"
    base_lower="$scratch_prefix$content_kind-base-lower"
    extras=""
    if [ -s "$scope_manifest" ]; then
        while read -r channel rest; do
            case "$channel" in ''|'#'*) continue ;; esac
            if [ "$channel" = "${JARVIS_CD_CHANNEL:-}" ]; then
                extras="$extras ${rest%%#*}"
            fi
        done < "$scope_manifest"
    fi
    [ -n "$extras" ] || return 0

    # Every mutation is guarded. A failed reveal must leave base content intact
    # and allow boot, including when /run fills while copying the selected dirs.
    _assemble_content_overlay() {
        rm -rf "$scoped_upper" "$scoped_work" || return 1
        mkdir -p "$scoped_upper" "$scoped_work" || return 1
        for entry in $extras; do
            case "$entry" in
                .*|*[!a-zA-Z0-9_-]*) return 1 ;;
            esac
            if [ ! -d "$scoped_src_dir/$entry" ]; then
                echo "$reveal_label launch: unknown scoped $content_kind '$entry'; ignoring" >&2
                continue
            fi
            # A scope may add content, never replace a base directory.
            [ ! -e "$base_content_dir/$entry" ] || return 1
            [ ! -L "$scoped_src_dir/$entry" ] || return 1
            [ -d "$scoped_upper/$entry" ] || cp -a "$scoped_src_dir/$entry" "$scoped_upper/$entry" || return 1
        done
        chmod 0755 "$scoped_upper" || return 1
        [ -n "$(ls -A "$scoped_upper" 2>/dev/null)" ] || return 1
        [ -d "$base_content_dir" ] || return 1
        mkdir -p "$base_lower" || return 1
        mount --bind "$base_content_dir" "$base_lower" || return 1
        lower_mounted=1
        mount -t overlay overlay \
            -o "lowerdir=$base_lower,upperdir=$scoped_upper,workdir=$scoped_work" \
            "$base_content_dir" || return 1
    }
    lower_mounted=0
    if ! _assemble_content_overlay; then
        echo "$reveal_label launch: scoped $content_kind reveal failed; serving base content" >&2
        if [ "$lower_mounted" = 1 ]; then
            umount "$base_lower" 2>/dev/null || true
        fi
        rm -rf "$scoped_upper" "$scoped_work" 2>/dev/null || true
    fi
    return 0
)
_reveal_scoped_content workflow-skills "/opt/hatch/runtime-cell/workflow-skill-scopes.conf"
_reveal_scoped_content connectors "/opt/hatch/runtime-cell/connector-scopes.conf"
# ----------------------------------------------------------------------------

# --- Per-channel scoped-BINARY visibility (merged into /opt/hatch/bin via overlay) --
# INDEPENDENT of skills: bin-scopes.conf lists, per channel, which extension-CLI binaries to
# reveal (this does NOT read the workflow or connector scope confs and is not tied to any
# skill's visibility).
# Gated binaries ship host-only, FLAT, at /opt/hatch/bin-scoped/<binary> (bound nowhere into
# the cell). For the VM's JARVIS_CD_CHANNEL, overlay an empty placeholder per listed binary
# onto the cell bin bind SOURCE (runtime-cell-exposed/bin), then bind-mount each real binary
# read-only over its placeholder; the recursive /opt/hatch bind then serves one merged
# /opt/hatch/bin = core + revealed. Merged into the SINGLE bin (not a second PATH dir) so the
# daemon's hardcoded /opt/hatch/bin/<name> resolution and a bare-name exec both keep working.
# Nothing is copied: the placeholders are empty files and each bind serves the read-only
# source in place, so a revealed binary costs only evictable page cache, never tmpfs (locked
# RAM on a swapless guest).
#
# Fail CLOSED: nothing revealed, no bin-scoped tree, or an overlay/bind failure all leave the
# core bin untouched. Add-only (no whiteout). The build guard (_bin_scoped_plan.py) only checks
# that a gated name is a real staged extension CLI -- that is what keeps a core binary
# (hatch/spawnd/hatch-execd) from being gated and shadowed here. It deliberately does NOT
# cross-check whether a skill or jarvis-core path still uses the binary; carving one removes it
# on every non-revealing channel, so only newly-introduced CLIs should be gated.
#
# SCOPE: reveals binaries to the CELL for exec/PATH invocation. Privsep host-slice workers
# resolve their binary on the HOST via their systemd ExecStart and are provisioned separately.
scoped_bin_src_dir="/opt/hatch/bin-scoped"             # host-only, flat sources
base_bin_dir="/opt/hatch/runtime-cell-exposed/bin"     # bind source + overlay target
# /run/hatch is root-owned 0755, so no non-root principal can pre-create or rename the
# placeholder tree between our mkdir and the mount.
scoped_bin_names="$scratch_prefix"bin-scoped-names
base_bin_lower="$scratch_prefix"bin-base-lower
# NOTE: braced ${...} is reserved for spawnd template placeholders in this
# file; shell expansions here must stay brace-free.

# No stale-overlay cleanup is needed, for the same reason as the skill reveal above:
# this unit gets a PRIVATE mount namespace per Exec* invocation, so a previous launch's
# overlay and binds died with its namespace and are not visible here. Only the placeholder
# dir can survive a previous launch in the same boot (it is on /run tmpfs), and it is
# recreated from scratch below.

# _bin_extras = this channel's revealed binaries (empty by default), from bin-scopes.conf.
# ACCUMULATE across every matching line (union) -- mirroring the build planner
# (_bin_scoped_plan.py), which unions a channel's lines.
_bin_extras=""
if [ -s "/opt/hatch/runtime-cell/bin-scopes.conf" ]; then
    while read -r _chan _rest; do
        case "$_chan" in
            ''|'#'*) continue ;;
        esac
        if [ "$_chan" = "${JARVIS_CD_CHANNEL:-}" ]; then
            _bin_extras="$_bin_extras ${_rest%%#*}"
        fi
    done < "/opt/hatch/runtime-cell/bin-scopes.conf"
fi
# No globbing from here through the reveal teardown below: channel names expand
# unquoted (intentional word-splitting), and a '*' token must not expand against
# the working directory. Restored after the teardown block.
set -f
_bin_extras="$(echo $_bin_extras)"   # collapse whitespace; a channel with no entries => empty

# Assemble the placeholder layer, overlay it onto the core cell bin, and bind each revealed
# binary over its placeholder. Same `set -eu` boot-safety concern as the skill reveal above:
# an unguarded mutation failure (rm/mkdir/touch on /run -- ENOSPC or EIO -- or a mount) would
# abort this launcher before `exec "$@"`, and since that exit status is not
# RestartPreventExitStatus, Restart=always would crash-loop the cell agent-less. Run the
# reveal in a helper whose every mutation is `|| return 1` guarded (invoked in the `if` below,
# which also disables `set -e` inside it): on ANY failure abandon the reveal, tear down
# partial state, and boot on the untouched core bin.
_reveal_scoped_binaries() {
    rm -rf "$scoped_bin_names" || return 1
    # Mode is load-bearing: with no upper, the merged /opt/hatch/bin root takes
    # its mode from this leftmost lower. Fix it explicitly instead of relying on
    # umask (a 0700 here would make every core binary unreachable in-cell while
    # every mount still succeeds).
    mkdir -m 0755 "$scoped_bin_names" || return 1
    _revealed=""
    # Intentional word-splitting; globbing is off (set -f above).
    # shellcheck disable=SC2086
    for _bin in $_bin_extras; do
        # Flat names only: anything with a '/' could escape the placeholder dir and
        # the bind target (the build planner enforces this too; belt and braces for
        # hand-edited confs on dev VMs).
        case "$_bin" in ''|.|..|*/*|*[*?[]*)
            echo "$reveal_label launch: channel lists invalid scoped binary name '$_bin'; ignoring" >&2
            continue
            ;;
        esac
        # Regular files only: a bind follows a symlink, which could surface an arbitrary
        # host path in the cell. TOCTOU note: check-then-bind races only against writers
        # of /opt/hatch/bin-scoped, which is root-only (dm-verity squashfs on image
        # boots) -- same shape as the old cp -a.
        if [ ! -e "$scoped_bin_src_dir/$_bin" ]; then
            echo "$reveal_label launch: channel lists unknown scoped binary '$_bin'; ignoring" >&2
        elif [ ! -f "$scoped_bin_src_dir/$_bin" ] || [ -L "$scoped_bin_src_dir/$_bin" ]; then
            echo "$reveal_label launch: scoped binary '$_bin' is not a regular file; ignoring" >&2
        else
            if [ ! -e "$scoped_bin_names/$_bin" ]; then
                : > "$scoped_bin_names/$_bin" || return 1
                _revealed="$_revealed $_bin"
            fi
            echo "$reveal_label launch: channel '${JARVIS_CD_CHANNEL:-<unset>}' reveals scoped binary '$_bin'" >&2
        fi
    done
    # Nothing to reveal (e.g. every listed binary was unknown), or no core bin to overlay:
    # serve the core bin rather than mount an empty overlay.
    [ -n "$_revealed" ] || return 1
    [ -d "$base_bin_dir" ] || return 1
    mkdir -p "$base_bin_lower" || return 1
    mount --bind "$base_bin_dir" "$base_bin_lower" || return 1
    # Read-only overlay (no upper): the leftmost layer wins, so a placeholder shadows a
    # same-named core binary exactly as the old upper copy did.
    mount -t overlay overlay \
        -o "ro,lowerdir=$scoped_bin_names:$base_bin_lower" \
        "$base_bin_dir" || return 1
    _bin_overlay_up=1
    # Per-file binds are made here, in the launcher's private namespace, BEFORE the cell
    # exists -- so bind-then-remount semantics are safe (unlike the post-propagation
    # grafts in rv_graft/cell_bridges.rs, which must be born read-only). util-linux
    # applies -o ro or fails the mount, which fails this reveal closed.
    # Intentional word-splitting; names are validated flat above.
    # shellcheck disable=SC2086
    for _bin in $_revealed; do
        mount --bind -o ro "$scoped_bin_src_dir/$_bin" "$base_bin_dir/$_bin" || return 1
    done
    echo "$reveal_label launch: merged $(ls -1 "$scoped_bin_names" | wc -l) scoped binary(ies) into /opt/hatch/bin for channel '${JARVIS_CD_CHANNEL:-<unset>}'" >&2
    return 0
}

_bin_overlay_up=""
if [ -z "$_bin_extras" ]; then
    echo "$reveal_label launch: no scoped binaries revealed for channel '${JARVIS_CD_CHANNEL:-<unset>}'" >&2
    rm -rf "$scoped_bin_names" 2>/dev/null || true
elif ! _reveal_scoped_binaries; then
    echo "$reveal_label launch: scoped bin reveal failed; core bin unchanged (fail-closed)" >&2
    # Tear down any partial binds/overlay so the core bin is served clean, then boot on core.
    # -R takes the per-binary binds with the overlay. Only unmount what this launch
    # mounted, and prove it: exit 78 (RestartPreventExitStatus -- parks the unit failed
    # instead of crash-looping) if the overlay is still up, so we never boot on an
    # unverified partial view.
    if [ -n "$_bin_overlay_up" ]; then
        umount -R "$base_bin_dir" 2>/dev/null || true
    fi
    umount "$base_bin_lower" 2>/dev/null || true
    if mountpoint -q "$base_bin_dir"; then
        echo "$reveal_label launch: scoped bin teardown FAILED, overlay still mounted; parking failed" >&2
        exit 78
    fi
    rm -rf "$scoped_bin_names" 2>/dev/null || true
fi
set +f  # restore globbing (was off for the reveal above).
# ----------------------------------------------------------------------------
