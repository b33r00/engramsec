"""Minimal async client for the HackTheBox v4 API.

CAVEAT: HTB does not publish official API documentation. The endpoint paths
below are best-effort, commonly-cited ones and may drift or break without
notice. `request()` is the reliable primitive — use it directly (and update
the paths here) if a convenience method stops working. Every response is
returned as raw JSON so a broken assumption fails loudly instead of silently.

Auth: create an "App Token" at https://app.hackthebox.com/profile/settings
and set it as HTB_TOKEN (see .env.example).
"""
from __future__ import annotations

import os
from typing import Any, Optional

import httpx

DEFAULT_BASE = "https://labs.hackthebox.com/api/v4"


class HTBAuthError(RuntimeError):
    pass


class HTBClient:
    def __init__(self, token: Optional[str] = None, base_url: Optional[str] = None):
        self.token = token or os.environ.get("HTB_TOKEN")
        self.base_url = (base_url or os.environ.get("HTB_API_BASE") or DEFAULT_BASE).rstrip("/")
        if not self.token:
            raise HTBAuthError(
                "HTB_TOKEN is not set. Create an App Token at "
                "https://app.hackthebox.com/profile/settings and put it in .env."
            )

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "User-Agent": "pentest-mcp/0.1",
            },
            timeout=30.0,
        )

    async def request(self, method: str, path: str, **kwargs: Any) -> dict:
        """Escape hatch: call any HTB API path directly. path is relative, e.g. 'machine/list'."""
        async with self._client() as client:
            resp = await client.request(method, "/" + path.lstrip("/"), **kwargs)
        if resp.status_code == 401:
            raise HTBAuthError("HTB rejected the token (401). It may be expired or revoked.")
        resp.raise_for_status()
        try:
            return resp.json()
        except ValueError:
            return {"raw_text": resp.text, "status_code": resp.status_code}

    # -- best-effort convenience wrappers; verify against your own account first --

    async def get_profile(self) -> dict:
        return await self.request("GET", "user/info")

    async def list_machines(self, page: int = 1) -> dict:
        return await self.request("GET", "machine/paginated", params={"page": page})

    async def get_active_machine(self) -> dict:
        return await self.request("GET", "machine/active")

    async def get_machine_profile(self, machine_id_or_name: str) -> dict:
        return await self.request("GET", f"machine/profile/{machine_id_or_name}")

    async def submit_flag(self, machine_id: int, flag: str, difficulty: int = 50) -> dict:
        return await self.request(
            "POST",
            "machine/own",
            json={"machine_id": machine_id, "flag": flag, "difficulty": difficulty},
        )
