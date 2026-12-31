# SHA-256 Data Integrity Checker — Lab Report

## Aim
To design and build a Python tool (standard library only) that uses **SHA-256** (and **HMAC-SHA256** for keyed baseline protection) to detect whether files in a folder have been modified, deleted, added, or renamed.

## Environment
- **OS:** Windows (PowerShell)
- **Python:** 3.12.4 (`tkinter` verified available)
- **Dependencies:** Standard library only (`argparse`, `fnmatch`, `hashlib`, `hmac`, `json`, `os`, `pathlib`, `struct`, `sys`, `time`, `tkinter`)

---

## Project Files

| File | Purpose |
|---|---|
| `ex1_hash_text.py` | Exercise 1 — SHA-256 hashing of text strings |
| `ex2_avalanche.py` | Exercise 2 — Avalanche effect bit-difference measurement |
| `setup_demo.py` | Creates `bank_data/` (`payments.csv`, `config.ini`, `readme.txt`) |
| `ex3_hash_file.py` | Exercise 3 — Chunked (64 KB) binary file hashing |
| `tamper.py` | Simulates attack: modifies `payments.csv`, deletes `readme.txt`, adds `backdoor.sh` |
| `forge.py` | Simulates baseline forgery (rewrites `files` hashes, leaves old `signature`) |
| `integrity_checker.py` | Complete CLI tool (`baseline`, `verify`, `watch`) matching the lab manual |
| `sha256_gui.py` | 4-tab Tkinter GUI lab (Learn, Hash Text, File Integrity, Skill Check) |
| `integrity_checker_enhanced.py` | Enhanced CLI implementing all 4 student challenges |

---

## Executed Results

### Exercise 1: Hash Some Text (`ex1_hash_text.py`)
```text
'abc'
  ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  (64 hex chars)
'Pay Rs 1000 to Ravi'
  85de2e9c2f6cf60d29821b405cf68a5e50d34161d9bd88e8915834025b809a95  (64 hex chars)
'Pay Rs 9000 to Ravi'
  da7b37a15871bcaff6797b01f278f4d92b675cca2f2c1f750639ab1e80ceea45  (64 hex chars)
```
**Observation:** Changing one digit (`1000` → `9000`) produces a completely different 64-character (256-bit) digest.

### Exercise 2: Avalanche Effect (`ex2_avalanche.py`)
```text
Bits changed: 142 of 256 (55.5%)
```
**Observation:** Roughly half of the 256 output bits flipped from a single-character change.

### Exercise 3: File Hash & OS Cross-Check (`ex3_hash_file.py`)
```text
Created 3 files in bank_data
9bcfd347aaec7710d5b14a32501d3ae805dd44ebaac68005fd2e5ab54dd67f79
```
Cross-check with PowerShell `Get-FileHash bank_data\payments.csv -Algorithm SHA256`:
```text
SHA256  9BCFD347AAEC7710D5B14A32501D3AE805DD44EBAAC68005FD2E5AB54DD67F79
```
**Observation:** Exact match (case-insensitive hex). Reading in binary mode (`"rb"`) and 64 KB chunks works for arbitrarily large files without newline translation.

### Exercise 4: Detect Tampering (`integrity_checker.py`)
```text
Baseline saved: 3 files -> baseline.json (unsigned)
RESULT: PASS - integrity intact          (exit code: 0)

Tampering done: 1 modified, 1 deleted, 1 added
  MODIFIED payments.csv
  DELETED  readme.txt
  ADDED    backdoor.sh
RESULT: FAIL - integrity violated        (exit code: 1)
```

### Exercise 5: Forgery Attack & HMAC-SHA256 Defense
With `$env:INTEGRITY_KEY="lab-demo-key"`:
```text
Baseline saved: 3 files -> baseline.json (signed)
# baseline.json signature: 4a2e9f2b3e732c2c11ceb0a02c07ba0b911f47e89b7b52c730490886ad61eb15

Tampering done: 1 modified, 1 deleted, 1 added
Baseline forged to match the tampered files
ALERT: baseline signature INVALID (manifest altered or wrong key)   (exit code: 1)
```
After removing `INTEGRITY_KEY` (`Remove-Item Env:INTEGRITY_KEY`):
```text
RESULT: PASS - integrity intact          (exit code: 0)
```
**Observation:** With the secret key set, HMAC catches the forged baseline immediately. Removing the key lets the unkeyed check skip signature verification — motivating Student Challenge #4.

### Exercise 6: Real-Time Monitoring (`watch` mode)
Tested with `python -u integrity_checker.py watch bank_data -i 1` while running `tamper.py` mid-run:
```text
Watching bank_data every 1s. Press Ctrl+C to stop.
[10:48:03]
RESULT: PASS - integrity intact
[10:48:04]
RESULT: PASS - integrity intact
[10:48:05]
  MODIFIED payments.csv
  DELETED  readme.txt
  ADDED    backdoor.sh
RESULT: FAIL - integrity violated
```

### GUI Verification (`sha256_gui.py`)
Module imported cleanly; internal SHA-256 from-scratch round assertion passed:
```text
GUI module OK! DIGEST = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad tkinter OK = True
```
To launch interactively:
```powershell
python sha256_gui.py
```

---

## Student Challenges (`integrity_checker_enhanced.py`)

All four challenges are implemented and verified:
1. **Rename detection (`RENAMED`):** Pairs deleted and added files with identical SHA-256 digests (`RENAMED  a.txt -> a_renamed.txt`).
2. **Audit logging (`audit.log`):** Appends timestamped `FAIL` / `ALERT` entries (path configurable with `--log`).
3. **Ignore patterns (`-x` / `--ignore`):** Repeatable glob filters (e.g., `-x "*.tmp"`).
4. **Enforced keyed verification:** Rejects unsigned baselines and missing `INTEGRITY_KEY` with exit code `1`.

### Verified Challenge Output
```text
# 1. Unsigned baseline rejected (exit code: 1)
ALERT: baseline is UNSIGNED (verification rejected)

# 2. Signed baseline with -x "*.tmp", new extra.tmp added (exit code: 0)
RESULT: PASS - integrity intact

# 3. Signed baseline verified without INTEGRITY_KEY (exit code: 1)
ALERT: INTEGRITY_KEY not set (unkeyed verification rejected)

# 4. File a.txt renamed to a_renamed.txt (exit code: 1)
  RENAMED  a.txt -> a_renamed.txt
RESULT: FAIL - integrity violated
```

Sample `audit.log`:
```text
[2026-12-31T10:48:47] FAIL folder=test_challenges reason=unsigned_baseline
  ALERT: baseline is UNSIGNED (verification rejected)
[2026-12-31T10:48:48] FAIL folder=test_challenges reason=missing_key
  ALERT: INTEGRITY_KEY not set (unkeyed verification rejected)
[2026-12-31T10:48:48] FAIL folder=test_challenges reason=integrity_violated
  RENAMED  a.txt -> a_renamed.txt
```

---

## Result
A SHA-256 data integrity checker was built, cross-checked against the OS hashing utility, and tested against file modification, deletion, addition, renaming, and baseline forgery. Adding HMAC-SHA256 exposed forged baselines, and the enhanced checker enforced keyed verification, ignore patterns, rename tracking, and audit logging.
