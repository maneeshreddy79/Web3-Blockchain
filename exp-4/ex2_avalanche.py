import hashlib

a = hashlib.sha256(b"Pay Rs 1000 to Ravi").digest()
b = hashlib.sha256(b"Pay Rs 9000 to Ravi").digest()
changed = sum(bin(x ^ y).count("1") for x, y in zip(a, b))
print(f"Bits changed: {changed} of 256 ({changed / 256:.1%})")
