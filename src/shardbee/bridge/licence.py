"""Access gate (gated/private/disabled) and display license extraction for HF bridging."""

from __future__ import annotations

from typing import Any

from shardbee.licenses import extract_hf_license


class LicenseError(ValueError):
    """Raised when a repository is gated, private, or disabled and cannot be bridged."""


def check_hf_license(model_meta: dict[str, Any]) -> str:
    """Enforce HF access rules (gated/private/disabled) and return display license string."""
    repo = model_meta.get("id") or model_meta.get("modelId") or "<unknown>"
    for flag in ("gated", "private", "disabled"):
        if model_meta.get(flag):
            raise LicenseError(f"{repo}: {flag} repository cannot be bridged")
    return extract_hf_license(model_meta)
