"""Interactive terminal chat with the Veldra Incident Response Agent.

Usage:
    python chat.py --user E1071
"""
from __future__ import annotations

import argparse
import sys
import uuid

from agent.core import respond


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Chat with the Veldra Incident Response Agent.")
    parser.add_argument("--user", required=True, help="Your Veldra employee ID (e.g. E1071)")
    parser.add_argument("--session", default=None, help="Optional session ID (default: random)")
    args = parser.parse_args(argv)

    session_id = args.session or f"chat-{uuid.uuid4().hex[:8]}"
    user_id = args.user.strip().upper()
    print(f"Veldra Incident Response Agent | user={user_id} | session={session_id}")
    print("Type 'exit' or 'quit' to stop.\n")

    while True:
        try:
            text = input(f"{user_id}> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not text:
            continue
        if text.lower() in ("exit", "quit", ":q"):
            break
        reply = respond(session_id, user_id, text)
        print(f"\nAgent> {reply}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
