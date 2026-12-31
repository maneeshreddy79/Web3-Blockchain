
from chain import *

# Step A: Edit the amount
chain[1]["transactions"][0]["amount"] = 500
print("A:", validate(chain))

# Step B: Recalculate the hash without mining
chain[1]["hash"] = block_hash(chain[1])
print("B:", validate(chain))

# Step C: Mine block 1 again
chain[1] = mine(1, chain[1]["transactions"], chain[0]["hash"])
print("C:", validate(chain))

# Step D: Mine block 2 again
chain[2] = mine(2, chain[2]["transactions"], chain[1]["hash"])
print("D:", validate(chain))

print(balances(chain))
