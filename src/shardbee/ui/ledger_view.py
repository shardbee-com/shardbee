"""Pure read-only SQLite payment ledger reader and secret redaction for Local Web UI (D3/D7)."""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

_NSEC_RE = re.compile(r"nsec1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{20,}", re.IGNORECASE)
_HF_TOK_RE = re.compile(r"\bhf_[A-Za-z0-9]{10,}\b")
_BEARER_RE = re.compile(r"(Bearer)\s+\S+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"""(api[_-]?key|apikey|secret|token|authorization|password)(['"]?\s*[:=]\s*['"]?)([^\s,;'"\}&]+)""",
    re.IGNORECASE,
)


def redact_text(text: str, *, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub secret/token patterns and explicit runtime secrets from UI-visible text."""
    out = str(text)
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    out = _NSEC_RE.sub("[REDACTED]", out)
    out = _HF_TOK_RE.sub("[REDACTED]", out)
    out = _BEARER_RE.sub(r"\1 [REDACTED]", out)
    out = _KV_SECRET_RE.sub(r"\1\2[REDACTED]", out)
    return out


def _empty_snapshot(reason: str) -> dict[str, Any]:
    return {
        "available": False,
        "reason": reason,
        "unpaid_balances": [],
        "held_awards": [],
        "intents": [],
        "chains": [],
    }


def read_ledger_snapshot(
    ledger_path: Path | str, *, extra_secrets: Iterable[str] = ()
) -> dict[str, Any]:
    """Read payment ledger strictly read-only via SQLite URI ?mode=ro + PRAGMA query_only=ON.

    Never creates ledger.sqlite3 or WAL sidecars on fresh homes; maps sqlite3.Error gracefully.
    """
    path = Path(ledger_path)
    if not path.is_file():
        return _empty_snapshot("no local payment ledger yet")

    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        return _empty_snapshot(redact_text(str(exc), extra_secrets=extra_secrets))

    for sfx in ("-wal", "-shm"):
        sidecar = Path(f"{resolved}{sfx}")
        if sidecar.exists():
            with contextlib.suppress(OSError):
                os.chmod(sidecar, 0o600)

    uri = f"{resolved.as_uri()}?mode=ro"
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0, check_same_thread=False)
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=1000")
        conn.execute("PRAGMA schema_version").fetchone()
        return _empty_snapshot(
            "on-chain escrow settlement active; inspect vouchers and status via CLI"
        )
    except (sqlite3.Error, ValueError, OSError) as exc:
        return _empty_snapshot(redact_text(str(exc), extra_secrets=extra_secrets))
    finally:
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.close()
