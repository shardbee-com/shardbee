"""Libtorrent-free Nostr relay URL validation, config persistence, and default pool resolution."""

from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from shardbee import safety
from shardbee.constants import DEFAULT_NOSTR_RELAYS, PRIMARY_NOSTR_RELAY, ShardBeePaths

MAX_RELAYS = 8
ENV_RELAYS = "SHARDBEE_RELAYS"
ENV_NO_DEFAULT_RELAYS = "SHARDBEE_NO_DEFAULT_RELAYS"


@dataclass(frozen=True)
class ResolvedRelays:
    """Resolved relay URLs along with the precedence source that produced them."""

    relays: tuple[str, ...]
    source: str  # "disabled" | "offline" | "cli" | "env_disabled" | "env" | "config" | "default"


def _has_ctrl_or_space(s: str) -> bool:
    return any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in s)


def _is_literal_loopback_host(host: str) -> bool:
    low = host.lower().rstrip(".")
    if low == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(low)
    except ValueError:
        return False
    return (
        ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    ).is_loopback


def is_primary_relay(url: str) -> bool:
    """Return True if *url* refers to PRIMARY_NOSTR_RELAY (normalizing default wss/ws ports)."""
    if not isinstance(url, str):
        return False
    try:
        p1 = urlsplit(url.strip())
        p2 = urlsplit(PRIMARY_NOSTR_RELAY)
        port1 = p1.port
        port2 = p2.port
    except ValueError:
        return False
    s1, s2 = p1.scheme.lower(), p2.scheme.lower()
    if s1 != s2:
        return False
    default_port = 443 if s1 == "wss" else (80 if s1 == "ws" else None)
    return (
        (p1.hostname or "").lower().rstrip(".") == (p2.hostname or "").lower().rstrip(".")
        and (port1 if port1 is not None else default_port)
        == (port2 if port2 is not None else default_port)
        and (p1.path or "/") == (p2.path or "/")
    )


def validate_relay_url(url: str, *, allow_loopback: bool = False) -> str:
    """Validate relay URL: wss:// by default; ws:// ONLY for literal loopback with --allow-loopback."""
    if not isinstance(url, str) or not (s := url.strip()) or len(s) > 512 or _has_ctrl_or_space(s):
        raise ValueError(f"invalid relay URL: {url!r}")
    if "#" in s:
        raise ValueError(f"relay URL must not contain a fragment: {url!r}")
    if safety.is_openface_url(s):
        raise ValueError(f"disallowed relay host: {url!r}")
    try:
        p = urlsplit(s)
        _ = p.port
    except ValueError as exc:
        raise ValueError(f"malformed relay URL: {url!r}") from exc
    scheme, host = p.scheme.lower(), p.hostname or ""
    if p.username is not None or p.password is not None or p.fragment or not host:
        raise ValueError(f"invalid relay URL credentials, fragment, or host: {url!r}")
    if scheme == "wss":
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None:
            try:
                safety.check_ip_allowed(ip, allow_loopback=allow_loopback)
            except safety.SSRFError as exc:
                raise ValueError(str(exc)) from exc
        else:
            low = host.lower().rstrip(".")
            if not allow_loopback and (
                low in ("localhost", "localhost.localdomain") or low.endswith(".localhost")
            ):
                raise ValueError(f"loopback relay requires --allow-loopback: {url!r}")
        return s
    if scheme == "ws" and allow_loopback and _is_literal_loopback_host(host):
        return s
    raise ValueError(f"disallowed relay URL or scheme: {url!r}")


def validate_relay_urls(urls: Iterable[str], *, allow_loopback: bool = False) -> tuple[str, ...]:
    out = list(dict.fromkeys(validate_relay_url(u, allow_loopback=allow_loopback) for u in urls))
    if len(out) > MAX_RELAYS:
        raise ValueError(f"too many relays ({len(out)} > max {MAX_RELAYS})")
    return tuple(out)


def load_relays_config(paths: ShardBeePaths, *, allow_loopback: bool = False) -> tuple[str, ...]:
    """Read and validate relays from config_dir/relays.json; raises ValueError on invalid file."""
    cfg_file = paths.relays_file
    try:
        raw_text = cfg_file.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"invalid relay config at {cfg_file}: {exc} (fix the file or run `shardbee relays reset`)"
        ) from exc
    if not isinstance(data, dict) or not isinstance(data.get("relays"), list):
        raise ValueError(
            f"invalid relay config at {cfg_file}: expected JSON object with 'relays' list "
            "(fix the file or run `shardbee relays reset`)"
        )
    raw_list = data["relays"]
    if not all(isinstance(u, str) for u in raw_list):
        raise ValueError(
            f"invalid relay config at {cfg_file}: all relay entries must be strings "
            "(fix the file or run `shardbee relays reset`)"
        )
    try:
        return validate_relay_urls(raw_list, allow_loopback=allow_loopback)
    except ValueError as exc:
        raise ValueError(
            f"invalid relay URL in {cfg_file}: {exc} (fix the file or run `shardbee relays reset`)"
        ) from exc


def save_relays_config(
    paths: ShardBeePaths, relays: Iterable[str], *, allow_loopback: bool = False
) -> tuple[str, ...]:
    """Validate and atomically write config_dir/relays.json."""
    validated = validate_relay_urls(relays, allow_loopback=allow_loopback)
    paths.config_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"relays": list(validated)}, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=paths.config_dir, prefix=".relays-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            fp.write(payload)
        os.replace(tmp_path, paths.relays_file)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return validated


def reset_relays_config(paths: ShardBeePaths) -> bool:
    """Delete config_dir/relays.json so built-in DEFAULT_NOSTR_RELAYS take effect."""
    existed = paths.relays_file.exists()
    paths.relays_file.unlink(missing_ok=True)
    return existed


def _env_flag_true(val: str | None) -> bool:
    return bool(val and val.strip().lower() in ("1", "true", "yes"))


def resolve_relays(
    *,
    cli_relays: Sequence[str] | None = None,
    no_relays: bool = False,
    offline: bool = False,
    allow_loopback: bool = False,
    paths: ShardBeePaths | None = None,
    env: Mapping[str, str] | None = None,
) -> ResolvedRelays:
    """Resolve effective Nostr relays using M8 precedence (never falls back from explicit config)."""
    explicit = list(cli_relays) if cli_relays else []
    if no_relays and explicit:
        raise ValueError("--no-relays cannot be combined with --relay")
    if no_relays:
        return ResolvedRelays((), "disabled")
    if offline:
        return ResolvedRelays((), "offline")
    if explicit:
        return ResolvedRelays(
            validate_relay_urls(explicit, allow_loopback=allow_loopback),
            "cli",
        )
    eff_env = os.environ if env is None else env
    if _env_flag_true(eff_env.get(ENV_NO_DEFAULT_RELAYS)):
        return ResolvedRelays((), "env_disabled")
    if ENV_RELAYS in eff_env:
        raw_env = eff_env[ENV_RELAYS].strip()
        if not raw_env:
            return ResolvedRelays((), "env")
        parts = [item.strip() for item in raw_env.split(",") if item.strip()]
        if not parts:
            return ResolvedRelays((), "env")
        return ResolvedRelays(
            validate_relay_urls(parts, allow_loopback=allow_loopback),
            "env",
        )
    if paths is not None and paths.relays_file.exists():
        return ResolvedRelays(
            load_relays_config(paths, allow_loopback=allow_loopback),
            "config",
        )
    return ResolvedRelays(DEFAULT_NOSTR_RELAYS, "default")
