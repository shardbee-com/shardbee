"""Name resolution chain: npub -> NIP-05 (TOFU, no redirects) -> alias -> NIP-51 -> trusted bridge -> HF fallback."""

from __future__ import annotations

import json
import re
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

from shardbee.net import read_http_safe
from shardbee.nostr.keys import decode_nip19
from shardbee.store import Store, TofuMismatchError

_HEX64, _HF_SEG = re.compile(r"^[0-9a-f]{64}\Z"), re.compile(r"^[A-Za-z0-9._-]+\Z")
_NIP05_USER = re.compile(r"^[a-z0-9._-]+\Z")
_NIP05_DOMAIN = re.compile(r"^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+|\[::1\]|localhost)(?::[0-9]{1,5})?\Z")


class ResolutionError(ValueError):
    """Raised when an explicit or non-fallback name cannot be resolved."""


@dataclass(frozen=True)
class ResolvedName:
    source: str
    pubkey: str | None
    repo: str
    trust: str
    explicit: bool
    hf_repo: str | None = None


def _clean_nip05_parts(raw_user: str, raw_domain: str) -> tuple[str, str]:
    user, domain = raw_user.lower(), raw_domain.lower()
    if not _NIP05_USER.match(user) or not _NIP05_DOMAIN.match(domain):
        raise ResolutionError(f"invalid NIP-05 identifier: {raw_user!r}@{raw_domain!r}")
    if (
        ":" in domain
        and not domain.endswith("]")
        and not (1 <= int(domain.rsplit(":", 1)[1]) <= 65535)
    ):
        raise ResolutionError(f"invalid NIP-05 port in {domain!r}")
    return user, domain


def _default_nip05_fetch(
    user: str, domain: str, *, allow_loopback: bool = False, timeout: float = 5.0
) -> str | None:
    user, domain = _clean_nip05_parts(user, domain)
    scheme = (
        "http"
        if allow_loopback and domain.startswith(("127.0.0.1", "[::1]", "localhost"))
        else "https"
    )
    raw = read_http_safe(
        f"{scheme}://{domain}/.well-known/nostr.json?name={urllib.parse.quote(user)}",
        headers={"Accept": "application/json"},
        timeout=timeout,
        max_redirects=0,
        max_bytes=256 * 1024,
        allow_loopback=allow_loopback,
    )
    data = json.loads(raw.decode("utf-8"))
    pk = (
        data.get("names", {}).get(user)
        if isinstance(data, dict) and isinstance(data.get("names"), dict)
        else None
    )
    return pk if isinstance(pk, str) and _HEX64.match(pk) else None


class NameResolver:
    """Resolve model names via the D6/step-6 chain; HF fallback applies ONLY to unbound names."""

    def __init__(
        self,
        store: Store,
        *,
        nip05_fetcher: Callable[[str, str], str | None] | None = None,
        allow_hf_fallback: bool = True,
        allow_loopback: bool = False,
    ) -> None:
        self.store, self._nip05_fetcher, self.allow_hf_fallback, self.allow_loopback = (
            store,
            nip05_fetcher,
            allow_hf_fallback,
            allow_loopback,
        )

    def resolve(self, name: str) -> ResolvedName:
        if (
            not name
            or not isinstance(name, str)
            or name.startswith("/")
            or name.endswith("/")
            or any(s in ("", ".", "..") for s in name.split("/"))
        ):
            raise ResolutionError(f"invalid model name: {name!r}")
        if "/" in name:
            head, tail = name.split("/", 1)
            if head.lower().startswith("npub1"):
                try:
                    hrp, pk = decode_nip19(head)
                except ValueError as exc:
                    raise ResolutionError(f"invalid npub in {name!r}: {exc}") from exc
                if hrp != "npub" or not tail:
                    raise ResolutionError(f"invalid npub target: {name!r}")
                return ResolvedName("npub", pk, tail, "explicit", True)
            if "@" in head or "." in head:
                user, domain = _clean_nip05_parts(
                    *(head.split("@", 1) if "@" in head else ("_", head))
                )
                ident = f"{user}@{domain}"
                try:
                    pk = (
                        self._nip05_fetcher(user, domain)
                        if self._nip05_fetcher
                        else _default_nip05_fetch(user, domain, allow_loopback=self.allow_loopback)
                    )
                except TofuMismatchError:
                    raise
                except Exception as exc:
                    raise ResolutionError(f"NIP-05 lookup failed for {ident}: {exc}") from exc
                if not pk or not _HEX64.match(pk):
                    raise ResolutionError(f"NIP-05 identity not found: {ident}")
                self.store.pin_or_check_nip05(ident, pk)
                return ResolvedName("nip05", pk, tail, "tofu", True)
        if alias := self.store.get_alias(name):
            return ResolvedName("alias", alias[0], alias[1], "local_alias", True)
        if nip51 := self.store.get_nip51_alias(name):
            return ResolvedName("nip51", nip51[0], nip51[1], "nip51", True)
        if bridged := self.store.find_bridged_by_hf(name):
            return ResolvedName(
                "bridge", bridged["pubkey"], bridged["repo"], "trusted_bridge", False, hf_repo=name
            )
        parts = name.split("/")
        if (
            self.allow_hf_fallback
            and 1 <= len(parts) <= 2
            and all(_HF_SEG.match(p) for p in parts)
            and not parts[0].lower().startswith("npub1")
            and "@" not in parts[0]
            and "." not in parts[0]
        ):
            return ResolvedName("hf_fallback", None, name, "hf_fallback", False, hf_repo=name)
        raise ResolutionError(f"could not resolve model name: {name!r}")
