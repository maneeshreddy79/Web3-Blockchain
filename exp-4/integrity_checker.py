"""SHA-256 Data Integrity Checker (Python 3.8+, standard library only)."""
import argparse
import hashlib
import hmac
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path


def sha256_file(path, chunk_size=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def scan(folder):
    """Return {relative_path: sha256} for every file under folder."""
    root = Path(folder)
    if not root.is_dir():
        sys.exit(f"ERROR: folder not found: {folder}")
    return {
        p.relative_to(root).as_posix(): sha256_file(p)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def sign(files):
    """HMAC-SHA256 of the file list, if the INTEGRITY_KEY variable is set."""
    key = os.environ.get("INTEGRITY_KEY")
    if not key:
        return None
    data = json.dumps(files, sort_keys=True).encode()
    return hmac.new(key.encode(), data, hashlib.sha256).hexdigest()


def create_baseline(folder, manifest):
    files = scan(folder)
    record = {
        "created": datetime.now().isoformat(timespec="seconds"),
        "files": files,
        "signature": sign(files),
    }
    Path(manifest).write_text(json.dumps(record, indent=2))
    signed = "signed" if record["signature"] else "unsigned"
    print(f"Baseline saved: {len(files)} files -> {manifest} ({signed})")


def verify(folder, manifest):
    """Compare folder with baseline. Return True if nothing changed."""
    record = json.loads(Path(manifest).read_text())
    old = record["files"]
    if os.environ.get("INTEGRITY_KEY"):
        if not hmac.compare_digest(sign(old), record["signature"] or ""):
            print("ALERT: baseline signature INVALID (manifest altered or wrong key)")
            return False
    new = scan(folder)
    report = {
        "MODIFIED": [n for n in old if n in new and old[n] != new[n]],
        "DELETED": [n for n in old if n not in new],
        "ADDED": [n for n in new if n not in old],
    }
    for status, names in report.items():
        for name in names:
            print(f"  {status:<9}{name}")
    ok = not any(report.values())
    print(
        "RESULT: PASS - integrity intact"
        if ok
        else "RESULT: FAIL - integrity violated"
    )
    return ok


def watch(folder, manifest, interval):
    print(f"Watching {folder} every {interval}s. Press Ctrl+C to stop.")
    try:
        while True:
            print(f"[{datetime.now():%H:%M:%S}]")
            verify(folder, manifest)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped.")


def main():
    ap = argparse.ArgumentParser(description="SHA-256 Data Integrity Checker")
    ap.add_argument("command", choices=["baseline", "verify", "watch"])
    ap.add_argument("folder")
    ap.add_argument(
        "-m",
        "--manifest",
        default="baseline.json",
        help="baseline file; keep it OUTSIDE the checked folder",
    )
    ap.add_argument("-i", "--interval", type=int, default=5)
    args = ap.parse_args()
    if args.command == "baseline":
        create_baseline(args.folder, args.manifest)
    elif args.command == "verify":
        sys.exit(0 if verify(args.folder, args.manifest) else 1)
    else:
        watch(args.folder, args.manifest, args.interval)


if __name__ == "__main__":
    main()
