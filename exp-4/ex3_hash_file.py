import hashlib
import sys


def sha256_file(path, chunk_size=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:  # binary mode: hash exact bytes
        while chunk := f.read(chunk_size):  # works for very large files
            h.update(chunk)
    return h.hexdigest()


print(sha256_file(sys.argv[1]))
