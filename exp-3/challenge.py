
from chain import *

block3 = mine(
    3,
    [tx("Meena", "Asha", 10), tx("Asha", "Ravi", 5)],
    chain[-1]["hash"]
)

chain.append(block3)

show(chain)
print(validate(chain))
print(balances(chain))

del chain[1]

print(validate(chain))
