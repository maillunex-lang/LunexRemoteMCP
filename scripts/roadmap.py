#!/usr/bin/env python3
"""Command-line entrypoint. Does not import the MCP server or its credentials."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from roadmap_engine import main

if __name__ == "__main__":
    raise SystemExit(main())
