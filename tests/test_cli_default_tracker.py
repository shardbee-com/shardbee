"""`publish` and `import hf` always announce to ShardBee's own tracker (the catalog only counts seeders there)."""

from __future__ import annotations

from shardbee.cli import _with_primary_tracker, build_parser
from shardbee.constants import PRIMARY_TRACKER_ANNOUNCE


def test_primary_tracker_always_first_and_deduplicated() -> None:
    extra = "udp://tracker.example:1337/announce"
    assert _with_primary_tracker(None) == (PRIMARY_TRACKER_ANNOUNCE,)
    assert _with_primary_tracker([extra]) == (PRIMARY_TRACKER_ANNOUNCE, extra)
    assert _with_primary_tracker([PRIMARY_TRACKER_ANNOUNCE, extra, extra]) == (
        PRIMARY_TRACKER_ANNOUNCE,
        extra,
    )
    parser = build_parser()
    for argv in (["publish", "./m", "--repo", "m"], ["import", "hf", "org/model@main"]):
        assert _with_primary_tracker(parser.parse_args(argv).tracker) == (PRIMARY_TRACKER_ANNOUNCE,)
