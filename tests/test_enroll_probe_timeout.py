"""Enrollment probes must give a busy seeder as long as a challenge would."""

from shardbee.bounty.donate_recipe import DONATION_CHALLENGE_DEADLINE_S
from shardbee.bounty.probe import ENROL_PROBE_TIMEOUT_S


def test_enroll_probe_timeout_not_shorter_than_challenge_deadline() -> None:
    assert ENROL_PROBE_TIMEOUT_S >= DONATION_CHALLENGE_DEADLINE_S
