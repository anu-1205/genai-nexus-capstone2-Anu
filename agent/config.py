"""Configuration defaults for the Veldra Incident Response Agent."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(REPO_ROOT / ".env", override=False)

DEFAULT_MODEL = "gemini-3.5-flash-lite"
DEFAULT_MAX_STEPS = 18
DEFAULT_MAX_TOOL_RESULT_CHARS = 12000
TRACES_DIR = REPO_ROOT / "traces"


def get_model_name() -> str:
    return os.environ.get("GEMINI_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL


def get_api_key() -> str:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not key:
        raise RuntimeError(
            "GEMINI_API_KEY is not set. Add it to .env (see .env.example) or export it in your environment."
        )
    return key


def get_max_steps() -> int:
    try:
        return max(1, int(os.environ.get("VELDRA_MAX_STEPS", str(DEFAULT_MAX_STEPS))))
    except ValueError:
        return DEFAULT_MAX_STEPS


def get_traces_dir() -> Path:
    override = os.environ.get("VELDRA_TRACES_DIR", "").strip()
    return Path(override) if override else TRACES_DIR
