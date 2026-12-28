"""Who may create the first account.

Whoever comes first owns the workspace. So the setup page asks for a code that only the terminal shows, unless the
request provably comes from a browser on this computer. "From 127.0.0.1" alone proves nothing: a proxy on the same
machine comes from there too, and some send 127.0.0.1 as the host name.
"""
from __future__ import annotations

import hmac
import os
import re
import secrets
import threading
import time
from typing import Any

from .security import is_loopback_host

_FORWARDING = ("forwarded", "via", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-server", "x-real-ip", "x-client-ip", "cf-connecting-ip", "true-client-ip")
listening_on: str | None = None  # set by "volk serve"; unknown counts as open to others


def is_local(request: Any) -> bool:
    """A browser on this computer that talks to Volk directly. Every condition has to hold."""
    headers = request.headers
    if not is_loopback_host(listening_on) or os.environ.get("VOLK_ALLOWED_HOSTS", "").strip() or any(h in headers for h in _FORWARDING):
        return False
    if not is_loopback_host(request.client.host if request.client else "") or not is_loopback_host(headers.get("host")):
        return False
    if request.method in ("GET", "HEAD"):
        return True  # only decides whether the page shows the field for the code
    # The same scheme, host and port: a page of another program on this computer has another port.
    return (headers.get("origin") or "").lower() == f"{request.url.scheme}://{headers.get('host')}".lower()


class SetupCode:
    """128 bits, only in memory, new after every start."""

    def __init__(self) -> None:
        raw = secrets.token_hex(16)
        self.text = "-".join(raw[i:i + 4] for i in range(0, 32, 4))
        self._wrong: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def wait(self, address: str) -> int:
        """Seconds until this address may try again. Others are never held up, so nobody can lock the owner out."""
        with self._lock:
            count, last = self._wrong.get(address, (0, 0.0))
        pause = 0 if count < 5 else min(60, 2 ** (count - 4))
        return max(0, int(last + pause - time.monotonic() + 0.999)) if pause else 0

    def matches(self, address: str, typed: str) -> bool:
        right = hmac.compare_digest(re.sub(r"[^0-9a-f]", "", typed.lower()).encode(), self.text.replace("-", "").encode())
        with self._lock:
            if right:
                self._wrong.pop(address, None)
            else:
                if len(self._wrong) >= 10_000:
                    self._wrong.clear()
                self._wrong[address] = (self._wrong.get(address, (0, 0.0))[0] + 1, time.monotonic())
        return right
