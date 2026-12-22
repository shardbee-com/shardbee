"""Nostr BIP-340 keys, NIP-19 encoding, NIP-01 events, and multi-relay client."""

from shardbee.nostr.event import Event, compute_event_id, get_d_tag, sign_event, verify_event
from shardbee.nostr.keys import (
    KeyPair,
    decode_nip19,
    encode_npub,
    encode_nsec,
    pubkey_from_seckey,
    schnorr_sign,
    schnorr_verify,
)
from shardbee.nostr.relay import RelayPool

__all__ = [
    "Event",
    "KeyPair",
    "RelayPool",
    "compute_event_id",
    "decode_nip19",
    "encode_npub",
    "encode_nsec",
    "get_d_tag",
    "pubkey_from_seckey",
    "schnorr_sign",
    "schnorr_verify",
    "sign_event",
    "verify_event",
]
