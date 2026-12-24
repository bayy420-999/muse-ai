#!/usr/bin/env python3
"""os-intent ledger helpers for hatch-preflight-opportunistic.

The preflight runs each subcommand as host root over files the runtime cell
can write. Its shell callers dispatch on these exit statuses:

    snapshot SOURCE DEST           1 I/O error, 3 symlink, 4 not a regular
                                   file, 5 over 64 MiB, 6 vanished
    fold SNAPSHOT                  2 refused input
    residue REQUESTED              reads the cell's dpkg-query lines on stdin
    land-conversion STAGING DEST

A usage error exits 64, never one of the statuses above.
"""

import errno
import hashlib
import json
import os
import re
import stat
import sys

MAX_LEDGER_BYTES = 64 * 1024 * 1024
VALID = re.compile(r"[a-z0-9][a-z0-9.+:~-]*\Z")
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_PACKAGE_NAMES = 200_000
MAX_RECOVERY_STARTS = 8


def write_all(fd, payload, what):
    remaining = memoryview(payload)
    while remaining:
        written = os.write(fd, remaining)
        if written == 0:
            raise OSError(f"zero-length {what} write")
        remaining = remaining[written:]


def refuse_size(fd):
    print(
        f"preflight-opportunistic: os-intent ledger observed size {os.fstat(fd).st_size} bytes "
        f"exceeds limit {MAX_LEDGER_BYTES}; snapshot unavailable",
        file=sys.stderr,
    )
    sys.exit(5)


def copy_snapshot(src, dst):
    try:
        fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno == errno.ELOOP:
            sys.exit(3)
        if error.errno == errno.ENOENT:
            sys.exit(6)
        # open(2) refuses sockets with ENXIO, so there is no fd to fstat.
        if not stat.S_ISREG(os.lstat(src).st_mode):
            sys.exit(4)
        raise
    try:
        observed = os.fstat(fd)
        if not stat.S_ISREG(observed.st_mode):
            sys.exit(4)
        if observed.st_size > MAX_LEDGER_BYTES:
            refuse_size(fd)
        hasher = hashlib.sha256()
        copied = 0
        out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            while True:
                chunk = os.read(fd, min(1 << 20, MAX_LEDGER_BYTES - copied + 1))
                if not chunk:
                    break
                copied += len(chunk)
                if copied > MAX_LEDGER_BYTES:
                    refuse_size(fd)
                write_all(out, chunk, "snapshot")
                hasher.update(chunk)
        finally:
            os.close(out)
        with open(dst + ".sha256", "w") as sidecar:
            sidecar.write(hasher.hexdigest() + "\n")
    finally:
        os.close(fd)


def snapshot(src, dst):
    try:
        copy_snapshot(src, dst)
    except OSError as error:
        print(f"preflight-opportunistic: os-intent snapshot IO failed: {error}", file=sys.stderr)
        sys.exit(1)


def warn(msg):
    print("preflight-opportunistic: " + msg, file=sys.stderr)


def bounded_int(value):
    digits = value[1:] if value.startswith("-") else value
    return int(value) if len(digits) <= 18 else None


def decode(raw):
    return json.loads(raw.decode("utf-8"), parse_int=bounded_int)


def choices(record):
    if not isinstance(record, dict):
        return "damaged", [], [], 0
    if "v" in record and (type(record["v"]) is not int or record["v"] != 1):
        return "unknown", [], [], 0
    if record.get("baseline") is True:
        return "supported", [], [], 0
    if record.get("event") == "dpkg-post-invoke":
        added, removed = record.get("added", []), record.get("removed", [])
    elif record.get("event") == "converted" or record.get("op") == "apt-install":
        added, removed = record.get("pkgs", []), []
    else:
        return "unsupported", [], [], 0
    if not isinstance(added, list) or not isinstance(removed, list):
        return "damaged", [], [], 0
    ts = record.get("ts")
    if type(ts) is not int or ts < 0:
        ts = 0
    return "supported", added, removed, ts


def fold(path):
    install, remove = {}, {}
    newest_ts = 0
    compactable = True
    damaged = unterminated = recovered = unknown = unsupported = invalid_names = 0
    line_no = 0
    with open(path, "rb") as fh:
        while True:
            raw = fh.readline(MAX_RECORD_BYTES + 1)
            if not raw:
                break
            line_no += 1
            if len(raw) > MAX_RECORD_BYTES:
                warn(f"os-intent ledger refused: physical record exceeds {MAX_RECORD_BYTES} bytes")
                sys.exit(2)
            terminated = raw.endswith(b"\n")
            if not terminated:
                unterminated += 1
                compactable = False
            if not raw.strip(b" \t\n\v\f\r"):
                continue
            try:
                result = choices(decode(raw))
            except (ValueError, RecursionError):
                compactable = False
                damaged += int(terminated)
                result = None
                end = len(raw)
                for _ in range(MAX_RECOVERY_STARTS):
                    start = raw.rfind(b'{"v":', 1, end)
                    if start < 0:
                        break
                    end = start
                    try:
                        suffix = choices(decode(raw[start:]))
                    except (ValueError, RecursionError):
                        continue
                    if suffix[0] == "supported":
                        result = suffix
                        recovered += 1
                        break
                if result is None:
                    continue
            kind, added, removed, ts = result
            if kind != "supported":
                compactable = False
                damaged += int(kind == "damaged" and terminated)
                unknown += int(kind == "unknown")
                unsupported += int(kind == "unsupported")
                continue
            newest_ts = max(newest_ts, ts)
            for names, selected, other in ((added, install, remove), (removed, remove, install)):
                for pkg in names:
                    if not isinstance(pkg, str) or not VALID.match(pkg):
                        invalid_names += 1
                        continue
                    if pkg not in install and pkg not in remove:
                        if len(install) + len(remove) >= MAX_PACKAGE_NAMES:
                            warn(f"os-intent ledger refused: distinct package names exceed {MAX_PACKAGE_NAMES}")
                            sys.exit(2)
                    other.pop(pkg, None)
                    selected.setdefault(pkg, None)

    if damaged or unterminated or recovered or unknown or unsupported:
        warn(
            f"os-intent ledger: damaged-lines={damaged}, unterminated-final-lines={unterminated}, "
            f"recovered-suffixes={recovered}, unknown-versions={unknown}, unsupported-records={unsupported}; "
            "replay considers supported records only; damaged or unknown input is not compacted"
        )
    if invalid_names:
        warn(f"os-intent ledger: rejecting invalid package tokens ({invalid_names})")
    if compactable and line_no:
        candidate = (json.dumps(
            {"v": 1, "ts": newest_ts, "event": "dpkg-post-invoke", "compacted": True,
             "added": list(install), "removed": list(remove)},
            separators=(",", ":"),
        ) + "\n").encode("utf-8")
        if len(candidate) > MAX_RECORD_BYTES:
            warn(f"os-intent maintenance output exceeds {MAX_RECORD_BYTES} bytes; leaving source unchanged")
        else:
            try:
                with open(path + ".compacted", "wb") as out:
                    out.write(candidate)
            except OSError as error:
                try:
                    os.unlink(path + ".compacted")
                except FileNotFoundError:
                    pass
                warn(f"os-intent maintenance candidate write failed: {error}; leaving source unchanged")
    print("install " + " ".join(install))
    print("remove " + " ".join(remove))


def residue(requested_path):
    want_install, want_remove = {}, {}
    with open(requested_path) as requested:
        for line in requested:
            verb, pkg = line.split()
            if VALID.match(pkg):
                (want_install if verb == "install" else want_remove)[pkg] = None
    installed = set()
    for line in sys.stdin:
        fields = line.split()
        if len(fields) == 2 and fields[1] == "installed" and VALID.match(fields[0]):
            for pkg in (fields[0], fields[0].split(":", 1)[0]):
                if pkg in want_install or pkg in want_remove:
                    installed.add(pkg)
    for pkg in want_install:
        if pkg not in installed:
            print("install " + pkg)
    for pkg in want_remove:
        if pkg in installed:
            print("remove " + pkg)


def safe_fd(path, flags, mode=0o640):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise SystemExit(f"refusing {path}: not a regular file")
    return fd


def land_conversion(staging, dst):
    led = os.path.join(staging, "ledger.jsonl")
    if os.path.exists(led) and os.path.getsize(led) > 0:
        payload = open(led, "rb").read()
        fd = safe_fd(os.path.join(dst, "ledger.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT)
        if os.write(fd, payload) != len(payload):
            raise OSError("short conversion ledger append")
        os.close(fd)
    snap = os.path.join(staging, "dpkg-state.txt")
    if os.path.exists(snap) and not os.path.exists(os.path.join(dst, "dpkg-state.txt")):
        payload = open(snap, "rb").read()
        tmp = os.path.join(dst, ".dpkg-state.convert")
        fd = safe_fd(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        write_all(fd, payload, "conversion")
        os.close(fd)
        os.rename(tmp, os.path.join(dst, "dpkg-state.txt"))
    done = os.path.join(staging, "converted.done")
    if os.path.exists(done):
        payload = open(done, "rb").read()
        tmp = os.path.join(dst, ".converted.done.tmp")
        fd = safe_fd(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        write_all(fd, payload, "conversion")
        os.close(fd)
        os.rename(tmp, os.path.join(dst, "converted.done"))


COMMANDS = {
    "snapshot": (snapshot, 2),
    "fold": (fold, 1),
    "residue": (residue, 1),
    "land-conversion": (land_conversion, 2),
}


def main(argv):
    if not argv or argv[0] not in COMMANDS or len(argv) - 1 != COMMANDS[argv[0]][1]:
        print(
            "usage: os-intent-ledger.py snapshot SOURCE DEST | fold SNAPSHOT"
            " | residue REQUESTED | land-conversion STAGING DEST",
            file=sys.stderr,
        )
        return 64
    command, _ = COMMANDS[argv[0]]
    command(*argv[1:])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
