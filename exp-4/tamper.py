from pathlib import Path

demo = Path("bank_data")
p = demo / "payments.csv"
p.write_bytes(p.read_bytes().replace(b"Ravi,1000", b"Ravi,9000"))  # modify
(demo / "readme.txt").unlink()  # delete
(demo / "backdoor.sh").write_bytes(b"echo hacked\n")  # add
print("Tampering done: 1 modified, 1 deleted, 1 added")
