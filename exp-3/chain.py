
import hashlib
import json

DIFFICULTY = 3  # Block hash must start with 3 zeros

def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()

def block_hash(b):
    body = {k: b[k] for k in ("index", "transactions", "prev_hash", "nonce")}
    return sha(json.dumps(body, sort_keys=True))

def mine(index, transactions, prev_hash, difficulty=DIFFICULTY):
    b = {
        "index": index,
        "transactions": transactions,
        "prev_hash": prev_hash,
        "nonce": 0
    }

    while True:
        b["hash"] = block_hash(b)
        if b["hash"].startswith("0" * difficulty):
            return b
        b["nonce"] += 1

def tx(sender, receiver, amount):
    return {"from": sender, "to": receiver, "amount": amount}


def validate(chain):
    bal = {}

    for i, b in enumerate(chain):
        if b["hash"] != block_hash(b):
            return f"Block {i} INVALID: contents do not match hash"

        if not b["hash"].startswith("0" * DIFFICULTY):
            return f"Block {i} INVALID: no proof of work"

        if i > 0 and b["prev_hash"] != chain[i-1]["hash"]:
            return f"Block {i} INVALID: broken link to block {i-1}"

        for t in b["transactions"]:
            sender = t["from"]
            receiver = t["to"]
            amount = t["amount"]

            if sender != "SYSTEM":
                if bal.get(sender, 0) < amount:
                    return f"Block {i} INVALID: insufficient funds"

                bal[sender] = bal.get(sender, 0) - amount

            bal[receiver] = bal.get(receiver, 0) + amount

    return "Chain is VALID"


def show(chain):
    for b in chain:
        print(b["index"], "nonce", b["nonce"], "|", b["prev_hash"][:12], "->", b["hash"][:12])

def balances(chain):
    bal = {}
    for b in chain:
        for t in b["transactions"]:
            if t["from"] != "SYSTEM":
                bal[t["from"]] = bal.get(t["from"], 0) - t["amount"]
            bal[t["to"]] = bal.get(t["to"], 0) + t["amount"]
    return bal

chain = [mine(0, [tx("SYSTEM", "Asha", 100)], "0" * 64)]
chain.append(mine(1, [tx("Asha", "Ravi", 50)], chain[-1]["hash"]))
chain.append(mine(2, [tx("Ravi", "Meena", 20)], chain[-1]["hash"]))
