"""Approval-gated tool pipeline CLI: search -> validate -> onboard.

Defaults are plan-only: no clone, no command execution, no plugin writes, no
index mutation. See agent_layer/tool_pipeline.py for approval flags.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_layer import tool_pipeline  # noqa: E402


if __name__ == '__main__':
    raise SystemExit(tool_pipeline.main())
