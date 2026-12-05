"""Inspect this SafeYOLO instance using the troubleshooting session opened for this sandbox."""
import argparse
import fcntl
import json
import os
import stat
import time
import uuid
from contextlib import ExitStack
from pathlib import Path


def sessions_for_run(share, generation):
    sessions = []
    for marker in share.glob(".safeyolo-troubleshoot-*/.recipient-generation"):
        try:
            if marker.read_text() == generation:
                sessions.append(marker.parent)
        except (FileNotFoundError, PermissionError):
            continue
    return sessions


def open_inbox(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("The troubleshooting inbox is not a regular file.")
    return fd


def exchange(sessions, query):
    """Probe multiple sessions only for list. All subsequent reads use the responder."""
    waiting = list(sessions)
    pending = {}
    deadline = time.monotonic() + 10
    with ExitStack() as locks:
        while waiting or pending:
            for session in waiting.copy():
                try:
                    inbox = open(Path("/safeyolo-status") / session.name, "r+b", buffering=0, opener=open_inbox)
                except (FileNotFoundError, PermissionError):
                    waiting.remove(session)
                    continue
                try:
                    fcntl.flock(inbox, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    inbox.close()
                    continue
                locks.enter_context(inbox)
                request_id = str(uuid.uuid4())
                os.pwrite(inbox.fileno(), f"{request_id} {query}\n".encode(), 0)
                pending[session] = request_id
                waiting.remove(session)
            for session, request_id in list(pending.items()):
                if not session.is_dir():
                    del pending[session]
                    continue
                try:
                    reply = json.loads((session / "reply.json").read_bytes())
                except FileNotFoundError:
                    continue
                if reply.get("id") == request_id:
                    return session, reply["result"]
            if time.monotonic() >= deadline:
                raise SystemExit("The host did not answer this troubleshooting read.")
            if waiting or pending:
                time.sleep(0.1)
    raise FileNotFoundError


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog="With no arguments, show a fresh proxy and investigator observation and the available references.")
    commands = parser.add_subparsers(dest="action")
    commands.add_parser("list", help="discover readable references")
    commands.add_parser("read", help="read a fresh value").add_argument("reference")
    args = parser.parse_args()
    helper = Path(__file__)
    pinned = helper.parent if helper.name == "query" else None
    share = pinned.parent if pinned else helper.parent
    try:
        context = json.loads((share / "host-launch-context.json").read_bytes())
        generation = context["generation"]
        sessions = sessions_for_run(share, generation)
        if pinned:
            sessions = [pinned] if pinned in sessions else []
        if args.action == "read" and len(sessions) == 1:
            session = sessions[0]
        else:
            session, result = exchange(sessions, "list")
        if args.action == "read":
            _, result = exchange([session], "read " + args.reference)
        elif args.action is None and "references" in result:
            observations = []
            if "proxy/process" in result["references"]:
                observations.append(exchange([session], "read proxy/process")[1])
            if "agents" in result["references"]:
                observations.append(exchange([session], "read agents/" + context["agent_id"])[1])
            result["observations"] = observations
    except FileNotFoundError:
        raise SystemExit("No troubleshooting session is open for this sandbox.") from None
    except OSError:
        raise SystemExit("The guest could not access its troubleshooting channel.") from None
    except (KeyError, ValueError):
        raise SystemExit("The troubleshooting session identity or reply could not be read.") from None
    print(json.dumps(result, indent=2))
    return int("error" in result)


if __name__ == "__main__":
    raise SystemExit(main())
