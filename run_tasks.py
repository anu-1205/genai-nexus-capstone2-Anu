"""Batch task runner required by data/score.py.

Usage:
    python run_tasks.py <tasks.json> <results.json>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from agent.core import respond


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        print("usage: python run_tasks.py <tasks.json> <results.json>", file=sys.stderr)
        return 2

    tasks_path, results_path = Path(args[0]), Path(args[1])
    tasks = json.loads(tasks_path.read_text(encoding="utf-8"))
    results = []
    for task in tasks:
        sid = str(task["id"])
        replies = [respond(sid, m["user"], m["text"]) for m in task["messages"]]
        results.append({"id": sid, "replies": replies})

    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(
        json.dumps(results, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
