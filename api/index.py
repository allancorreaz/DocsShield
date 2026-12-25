"""Vercel entrypoint: exposes the DocsShield FastAPI app."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "api" / "src"))

from docshield_api.main import app  # noqa: E402,F401
