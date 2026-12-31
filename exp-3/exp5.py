
import time
from chain import *

for d in range(1, 6):
    start = time.time()
    b = mine(9, [], "0" * 64, d)
    print(d, b["nonce"] + 1, round(time.time() - start, 3))
