"""Attacker's view: rewrite the baseline so tampered files look genuine."""
import json
from integrity_checker import scan

record = json.load(open("baseline.json"))
record["files"] = scan("bank_data")  # old signature is left in place
json.dump(record, open("baseline.json", "w"), indent=2)
print("Baseline forged to match the tampered files")
