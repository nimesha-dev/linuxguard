"""Minimal HTTP client for the dashboard: every page talks to the API only."""

from __future__ import annotations

import os
from typing import Any

import requests

API_URL = os.environ.get("DASHBOARD_API_URL", "http://localhost:8000").rstrip("/")
TOKEN = os.environ.get("API_TOKEN", "")
TIMEOUT_SECONDS = 5


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}


def get(path: str, params: dict[str, Any] | None = None) -> Any:
    """GET a JSON resource from the API (raises on connection failure)."""
    resp = requests.get(
        f"{API_URL}{path}", params=params, headers=_headers(), timeout=TIMEOUT_SECONDS
    )
    resp.raise_for_status()
    return resp.json()


def post(path: str, body: dict[str, Any]) -> Any:
    """POST a JSON body to the API (raises on connection failure)."""
    resp = requests.post(f"{API_URL}{path}", json=body, headers=_headers(), timeout=TIMEOUT_SECONDS)
    resp.raise_for_status()
    return resp.json()


def patch(path: str, body: dict[str, Any]) -> Any:
    """PATCH a JSON body to the API (raises on connection failure)."""
    resp = requests.patch(
        f"{API_URL}{path}", json=body, headers=_headers(), timeout=TIMEOUT_SECONDS
    )
    resp.raise_for_status()
    return resp.json()
