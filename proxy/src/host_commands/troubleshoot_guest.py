"""Read live operational state from the host troubleshooting session."""
import argparse
import fcntl
import json
import os
import time
import uuid
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
commands = parser.add_subparsers(dest="action", required=True)
commands.add_parser("list", help="list available references")
commands.add_parser("read", help="read a fresh value").add_argument("reference")
args = parser.parse_args()
query = "list" if args.action == "list" else "read " + args.reference
request_id = str(uuid.uuid4())
session = Path(__file__).parent
try:
    with open("/safeyolo-status/@INBOX@", "r+b", buffering=0) as inbox:
        # Keep concurrent shells from replacing an outstanding request.
        fcntl.flock(inbox, fcntl.LOCK_EX)
        os.pwrite(inbox.fileno(), f"{request_id} {query}\n".encode(), 0)
        deadline = time.monotonic() + 10
        while session.is_dir():
            try:
                reply = json.loads((session / "reply.json").read_bytes())
            except FileNotFoundError:
                reply = {}
            if reply.get("id") == request_id:
                print(json.dumps(reply["result"], indent=2))
                raise SystemExit(int("error" in reply["result"]))
            if time.monotonic() >= deadline:
                raise SystemExit("The host did not answer. Check whether the session is still open.")
            time.sleep(0.1)
except FileNotFoundError:
    pass
raise SystemExit("The troubleshooting session has ended.")
