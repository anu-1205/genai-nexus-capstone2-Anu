"""Run the scorer on our 10-task evaluation suite (eval/test_set.json).

Usage:
    python eval/evaluate.py
    python eval/evaluate.py --only E01,E04
    python eval/evaluate.py --tasks data/tasks/sample_tasks.json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"
if str(DATA_DIR) not in sys.path:
    sys.path.insert(0, str(DATA_DIR))

import score  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the Veldra agent on eval/test_set.json.")
    parser.add_argument(
        "--tasks",
        default=str(REPO_ROOT / "eval" / "test_set.json"),
        help="Path to tasks JSON (default: eval/test_set.json)",
    )
    parser.add_argument("--only", default=None, help="Comma-separated task IDs to run")
    parser.add_argument("--timeout", type=int, default=900, help="Per-task timeout in seconds")
    args = parser.parse_args(argv)

    score_argv = [
        "--tasks",
        args.tasks,
        "--repo",
        str(REPO_ROOT),
        "--python",
        sys.executable,
        "--timeout",
        str(args.timeout),
    ]
    if args.only:
        score_argv.extend(["--only", args.only])
    return score.main(score_argv)


if __name__ == "__main__":
    sys.exit(main())
