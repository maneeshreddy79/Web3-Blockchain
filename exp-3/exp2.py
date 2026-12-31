
from chain import *

for t in [tx("Asha", "Ravi", 50), tx("Asha", "Ravi", 51)]:
    print(sha(json.dumps(t, sort_keys=True))[:16])

print(balances(chain))
