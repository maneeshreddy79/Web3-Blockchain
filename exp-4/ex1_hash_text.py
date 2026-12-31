import hashlib


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


for message in ["abc", "Pay Rs 1000 to Ravi", "Pay Rs 9000 to Ravi"]:
    digest = sha256_text(message)
    print(f"{message!r}\n  {digest}  ({len(digest)} hex chars)")
