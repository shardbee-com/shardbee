"""Access gate (gated/private/disabled) and display license extraction for HF bridging."""

from __future__ import annotations

from typing import Any

from shardbee.licenses import dataset_license_from_hf, extract_hf_license


class LicenseError(ValueError):
    """Raised when a repository is gated, private, or disabled and cannot be bridged."""


def check_hf_license(model_meta: dict[str, Any]) -> str:
    """Enforce HF access rules (gated/private/disabled) and return display license string."""
    repo = model_meta.get("id") or model_meta.get("modelId") or "<unknown>"
    for flag in ("gated", "private", "disabled"):
        if model_meta.get(flag):
            raise LicenseError(f"{repo}: {flag} repository cannot be bridged")
    return extract_hf_license(model_meta)


def check_hf_dataset_license(
    dataset_meta: dict[str, Any], *, repo: str | None = None
) -> tuple[str, bool]:
    """Enforce HF dataset access rules and return (signed_license, is_open)."""
    eff_repo = repo or dataset_meta.get("id") or "<unknown>"
    for flag in ("private", "disabled", "gated"):
        if dataset_meta.get(flag):
            raise LicenseError(f"{eff_repo} is {flag}")
    return dataset_license_from_hf(dataset_meta)
