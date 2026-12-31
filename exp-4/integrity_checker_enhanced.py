"""Enhanced SHA-256 Data Integrity Checker (implements all 4 student challenges).

Challenges implemented:
  1. Report renamed files as RENAMED (same SHA-256 digest, different path).
  2. Append every FAIL / ALERT event to audit.log (configurable with --log) with a timestamp.
  3. Skip files matching ignore glob patterns such as *.tmp (repeatable --ignore / -x).
  4. Reject unsigned baselines or unkeyed verification so removing INTEGRITY_KEY cannot bypass HMAC.
"""
import argparse
import fnmatch
import hashlib
import hmac
import json
import os
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path


def sha256_file(path, chunk_size=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def is_ignored(rel_path, name, patterns):
    return any(
        fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(name, pat)
        for pat in patterns
    )


def scan(folder, ignore_patterns=()):
    """Return {relative_path: sha256} for every non-ignored file under folder."""
    root = Path(folder)
    if not root.is_dir():
        sys.exit(f"ERROR: folder not found: {folder}")
    result = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if is_ignored(rel, p.name, ignore_patterns):
            continue
        result[rel] = sha256_file(p)
    return result


def sign(files):
    """HMAC-SHA256 of the file list, if the INTEGRITY_KEY variable is set."""
    key = os.environ.get("INTEGRITY_KEY")
    if not key:
        return None
    data = json.dumps(files, sort_keys=True).encode()
    return hmac.new(key.encode(), data, hashlib.sha256).hexdigest()


def log_failure(log_path, folder, reason, details=()):
    ts = datetime.now().isoformat(timespec="seconds")
    lines = [f"[{ts}] FAIL folder={folder} reason={reason}"]
    for d in details:
        lines.append(f"  {d}")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def detect_changes(old, new):
    """Return dict of MODIFIED, RENAMED, DELETED, ADDED entries."""
    modified = [n for n in old if n in new and old[n] != new[n]]
    deleted_raw = [n for n in old if n not in new]
    added_raw = [n for n in new if n not in old]

    added_by_hash = defaultdict(list)
    for n in added_raw:
        added_by_hash[new[n]].append(n)

    renamed = []
    deleted = []
    matched_added = set()
    for old_name in deleted_raw:
        digest = old[old_name]
        candidates = added_by_hash.get(digest)
        if candidates:
            new_name = candidates.pop(0)
            renamed.append(f"{old_name} -> {new_name}")
            matched_added.add(new_name)
        else:
            deleted.append(old_name)

    added = [n for n in added_raw if n not in matched_added]
    return {
        "MODIFIED": modified,
        "RENAMED": renamed,
        "DELETED": deleted,
        "ADDED": added,
    }


def create_baseline(folder, manifest, ignore_patterns=()):
    files = scan(folder, ignore_patterns)
    record = {
        "created": datetime.now().isoformat(timespec="seconds"),
        "files": files,
        "signature": sign(files),
    }
    Path(manifest).write_text(json.dumps(record, indent=2), encoding="utf-8")
    signed = "signed" if record["signature"] else "unsigned"
    print(f"Baseline saved: {len(files)} files -> {manifest} ({signed})")
    if ignore_patterns:
        print(f"Ignored patterns: {', '.join(ignore_patterns)}")


def verify(folder, manifest, ignore_patterns=(), log_path="audit.log"):
    """Verify HMAC signature (required) and compare folder with baseline."""
    record = json.loads(Path(manifest).read_text(encoding="utf-8"))
    old = record["files"]

    # Challenge 4: refuse unsigned baselines or unkeyed verification.
    if not record.get("signature"):
        msg = "ALERT: baseline is UNSIGNED (verification rejected)"
        print(msg)
        log_failure(log_path, folder, "unsigned_baseline", [msg])
        return False

    key = os.environ.get("INTEGRITY_KEY")
    if not key:
        msg = "ALERT: INTEGRITY_KEY not set (unkeyed verification rejected)"
        print(msg)
        log_failure(log_path, folder, "missing_key", [msg])
        return False

    expected_sig = sign(old)
    if not hmac.compare_digest(expected_sig, record["signature"]):
        msg = "ALERT: baseline signature INVALID (manifest altered or wrong key)"
        print(msg)
        log_failure(log_path, folder, "invalid_signature", [msg])
        return False

    new = scan(folder, ignore_patterns)
    report = detect_changes(old, new)

    details = []
    for status, entries in report.items():
        for entry in entries:
            line = f"{status:<9}{entry}"
            print(f"  {line}")
            details.append(line)

    ok = not any(report.values())
    if ok:
        print("RESULT: PASS - integrity intact")
    else:
        print("RESULT: FAIL - integrity violated")
        log_failure(log_path, folder, "integrity_violated", details)
    return ok


def watch(folder, manifest, interval, ignore_patterns=(), log_path="audit.log"):
    print(f"Watching {folder} every {interval}s. Press Ctrl+C to stop.")
    try:
        while True:
            print(f"[{datetime.now():%H:%M:%S}]")
            verify(folder, manifest, ignore_patterns, log_path)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    ap = argparse.ArgumentParser(
        description="Enhanced SHA-256 Data Integrity Checker (with student challenges)"
    )
    ap.add_argument("command", choices=["baseline", "verify", "watch"])
    ap.add_argument("folder")
    ap.add_argument(
        "-m",
        "--manifest",
        default="baseline.json",
        help="baseline file; keep it OUTSIDE the checked folder",
    )
    ap.add_argument("-i", "--interval", type=int, default=5)
    ap.add_argument(
        "-x",
        "--ignore",
        action="append",
        default=[],
        help="glob pattern of files to skip (e.g. *.tmp); can be repeated",
    )
    ap.add_argument(
        "--log",
        default="audit.log",
        help="audit log file for FAIL / ALERT events (default: audit.log)",
    )
    args = ap.parse_args()
    if args.command == "baseline":
        create_baseline(args.folder, args.manifest, args.ignore)
    elif args.command == "verify":
        sys.exit(0 if verify(args.folder, args.manifest, args.ignore, args.log) else 1)
    else:
        watch(args.folder, args.manifest, args.interval, args.ignore, args.log)


if __name__ == "__main__":
    main()
