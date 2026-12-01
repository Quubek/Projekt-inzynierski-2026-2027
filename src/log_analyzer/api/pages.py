"""Adres dashboardu używany przez samodzielne strony API."""

import json
import os
from pathlib import Path


def dashboard_page(filename: str) -> str:
    dashboard = os.getenv("DASHBOARD_PUBLIC_URL", "http://localhost:8501").rstrip("/") + "/"
    value = json.dumps(dashboard).replace("<", "\\u003c")
    return Path(__file__).with_name(filename).read_text(encoding="utf-8").replace("__DASHBOARD_URL_JSON__", value)
