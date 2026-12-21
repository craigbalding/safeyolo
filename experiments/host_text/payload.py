"""Fixed byte-oriented Python reference for the benchmark."""

import sys

op, path = sys.argv[1:]
write = sys.stdout.buffer.write
with open(path, "rb") as stream:
    for line in stream:
        if op == "grep":
            if line.startswith(b"timeout="):
                write(line)
        elif line == b"timeout=30\n":
            write(b"timeout=120\n")
        elif op == "batch" and line == b"retries=2\n":
            write(b"retries=5\n")
        else:
            write(line)
