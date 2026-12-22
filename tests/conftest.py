"""Global test isolation guard: no Sentry, no external DB URLs, loopback-only sockets, tmp HF_HOME."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
import pytest_socket

_SENTRY_ENV_PREFIXES = ("SENTRY_",)
_DB_ENV_EXACT = {
    "DATABASE_URL",
    "DB_URL",
    "SQLALCHEMY_DATABASE_URI",
    "REDIS_URL",
    "MONGODB_URI",
    "MONGO_URL",
}
_DB_ENV_PREFIXES = ("PG", "POSTGRES_", "MYSQL_", "MARIADB_", "DJANGO_DB_")


def _assert_no_sentry() -> None:
    for key, val in list(os.environ.items()):
        if key.startswith(_SENTRY_ENV_PREFIXES) and val:
            raise RuntimeError(f"Sentry env var must not be set during tests: {key}")
    sentry_sdk = sys.modules.get("sentry_sdk")
    if sentry_sdk is not None and getattr(sentry_sdk, "is_initialized", lambda: False)():
        raise RuntimeError("sentry_sdk must not be initialized during tests")


def _assert_no_db_urls() -> None:
    for key, val in os.environ.items():
        if not val:
            continue
        if key in _DB_ENV_EXACT or any(key.startswith(p) for p in _DB_ENV_PREFIXES):
            raise RuntimeError(f"External DB env var must not be set during tests: {key}")


def pytest_configure(config: pytest.Config) -> None:
    # Clear any inherited telemetry/sentry noise? No: fail hard if live Sentry or DB URLs exist.
    _assert_no_sentry()
    _assert_no_db_urls()
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["DO_NOT_TRACK"] = "1"
    os.environ["SHARDBEE_NO_DEFAULT_RELAYS"] = "1"


@pytest.fixture(scope="session", autouse=True)
def _test_isolation_guard(tmp_path_factory: pytest.TempPathFactory) -> Path:
    _assert_no_sentry()
    _assert_no_db_urls()
    pytest_socket.socket_allow_hosts(["127.0.0.1", "::1"], allow_unix_socket=True)

    hf_home = tmp_path_factory.mktemp("hf_home")
    hf_cache = hf_home / "hub"
    hf_cache.mkdir(parents=True, exist_ok=True)

    prev = {
        k: os.environ.get(k)
        for k in (
            "HF_HOME",
            "HF_HUB_CACHE",
            "HF_HUB_DISABLE_TELEMETRY",
            "DO_NOT_TRACK",
            "SHARDBEE_NO_DEFAULT_RELAYS",
        )
    }
    os.environ["HF_HOME"] = str(hf_home)
    os.environ["HF_HUB_CACHE"] = str(hf_cache)
    os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"
    os.environ["DO_NOT_TRACK"] = "1"
    os.environ["SHARDBEE_NO_DEFAULT_RELAYS"] = "1"
    try:
        yield hf_home
    finally:
        for k, v in prev.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@pytest.fixture(autouse=True)
def _per_test_isolation_check() -> None:
    _assert_no_sentry()
    _assert_no_db_urls()
