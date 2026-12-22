"""`bounty enroll` is the documented spelling; the older `enrol` spellings keep working."""

import pytest

from shardbee.cli import build_parser

_ADDR = "0x" + "1" * 40


@pytest.mark.parametrize("cmd", ["enroll", "enrol"])
def test_bounty_enroll_and_legacy_alias_dispatch_the_same(cmd: str) -> None:
    a = build_parser().parse_args(
        ["bounty", cmd, "b1", "--endpoint", "198.51.100.1:6881", "--payout-address", _ADDR]
    )
    assert a.bounty_cmd in ("enroll", "enrol")
    assert a.bounty_id == "b1"


@pytest.mark.parametrize(
    "flags",
    [["--auto-enroll", "--enroll-interval", "30"], ["--auto-enrol", "--enrol-interval", "30"]],
)
def test_serve_auto_enroll_flags_accept_both_spellings(flags: list[str]) -> None:
    a = build_parser().parse_args(["bounty", "serve", "--all", *flags])
    assert a.auto_enrol is True
    assert a.enrol_interval == 30.0


def test_bounty_help_shows_enroll_spelling(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["bounty", "serve", "--help"])
    out = capsys.readouterr().out
    assert "--auto-enroll" in out
