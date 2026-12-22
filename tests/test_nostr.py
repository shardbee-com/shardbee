"""Step 4 tests: official BIP-340, NIP-19, NIP-01 vectors + multi-relay client & FakeRelay."""

from __future__ import annotations

import asyncio
import hashlib
import json

import pytest

from shardbee.constants import KIND_MANIFEST, KIND_REFS
from shardbee.nostr import (
    Event,
    KeyPair,
    RelayPool,
    compute_event_id,
    decode_nip19,
    encode_npub,
    encode_nsec,
    pubkey_from_seckey,
    schnorr_sign,
    schnorr_verify,
    sign_event,
    verify_event,
)
from tests.fakes.relay import FakeRelay

# Official BIP-340 test vectors (indices 0, 1, 2, 3)
BIP340_SIGN_VECTORS = [
    (
        "0000000000000000000000000000000000000000000000000000000000000003",
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
    ),
    (
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
        "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
    ),
    (
        "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B"
        "AB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
    ),
    (
        "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
        "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC"
        "97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
    ),
]

# Official BIP-340 verification failure vectors
BIP340_FAIL_VECTORS = [
    # pk not on curve (vector 5)
    (
        "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769"
        "69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
    ),
    # has_even_y(R) is false (vector 6)
    (
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A1460297556"
        "3CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
    ),
    # r >= p (vector 10)
    (
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341",
    ),
    # s >= n (vector 11)
    (
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
    ),
    # pk >= p (vector 14)
    (
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341"
        "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
    ),
]


@pytest.mark.parametrize(("sk_hex", "pk_hex", "aux_hex", "msg_hex", "sig_hex"), BIP340_SIGN_VECTORS)
def test_bip340_official_sign_and_verify_vectors(
    sk_hex: str, pk_hex: str, aux_hex: str, msg_hex: str, sig_hex: str
) -> None:
    sk = bytes.fromhex(sk_hex)
    pk = bytes.fromhex(pk_hex)
    aux = bytes.fromhex(aux_hex)
    msg = bytes.fromhex(msg_hex)
    expected_sig = bytes.fromhex(sig_hex)

    assert pubkey_from_seckey(sk) == pk
    sig = schnorr_sign(sk, msg, aux_rand=aux)
    assert sig == expected_sig
    assert schnorr_verify(pk, msg, sig) is True
    # Flip 1 bit of msg -> must fail
    bad_msg = bytes([msg[0] ^ 1]) + msg[1:]
    assert schnorr_verify(pk, bad_msg, sig) is False


@pytest.mark.parametrize(("pk_hex", "msg_hex", "sig_hex"), BIP340_FAIL_VECTORS)
def test_bip340_official_fail_vectors(pk_hex: str, msg_hex: str, sig_hex: str) -> None:
    assert (
        schnorr_verify(bytes.fromhex(pk_hex), bytes.fromhex(msg_hex), bytes.fromhex(sig_hex))
        is False
    )


def test_nip19_official_vectors() -> None:
    # Official NIP-19 npub/nsec vectors
    npub_hex = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"
    npub_str = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
    assert encode_npub(npub_hex) == npub_str
    assert decode_nip19(npub_str) == ("npub", npub_hex)

    nsec_hex = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa"
    nsec_str = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
    assert encode_nsec(nsec_hex) == nsec_str
    assert decode_nip19(nsec_str) == ("nsec", nsec_hex)
    kp = KeyPair.from_nsec(nsec_str)
    assert kp.pubkey_hex == npub_hex
    assert kp.npub == npub_str

    # Corrupted checksum / mixed case rejected
    with pytest.raises(ValueError):
        decode_nip19(npub_str[:-1] + ("q" if npub_str[-1] != "q" else "p"))
    with pytest.raises(ValueError):
        decode_nip19(npub_str[:6].upper() + npub_str[6:])


def test_nip01_event_id_sign_verify() -> None:
    kp = KeyPair.from_hex("0000000000000000000000000000000000000000000000000000000000000003")
    tags = [["d", "acme/tiny@rev1"], ["t", "caf\u00e9"]]
    content = 'hello\n"world" \U0001f41d'
    ev = sign_event(kp, KIND_MANIFEST, content, tags, created_at=1700000000, aux_rand=bytes(32))

    # Independent NIP-01 canonical serialization check
    raw_serial = json.dumps(
        [0, kp.pubkey_hex, 1700000000, KIND_MANIFEST, tags, content],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    assert ev.id == hashlib.sha256(raw_serial).hexdigest()
    assert ev.id == "72bfdb8478005d5e8d6a62597e3f0aff2d3f300d4f26bffa9da9d37a051fb722"
    assert ev.id == compute_event_id(kp.pubkey_hex, 1700000000, KIND_MANIFEST, tags, content)
    assert verify_event(ev) is True

    # Lone surrogate returns False cleanly instead of raising UnicodeEncodeError (F18)
    surrogate_ev = Event.from_dict({**ev.to_dict(), "content": "\ud800"})
    assert verify_event(surrogate_ev) is False

    # Any tamper breaks verification
    tampered_content = Event.from_dict({**ev.to_dict(), "content": content + " "})
    assert verify_event(tampered_content) is False
    tampered_sig = Event.from_dict({**ev.to_dict(), "sig": ("00" * 64)})
    assert verify_event(tampered_sig) is False


@pytest.mark.timeout(20)
def test_multi_relay_publish_query_dedupe_and_addressable_replacement() -> None:
    async def _run() -> None:
        kp = KeyPair.generate()
        async with FakeRelay() as r1, FakeRelay() as r2:
            # Also include one unreachable port to verify partial-failure resilience.
            async with RelayPool(
                [r1.url, r2.url, "ws://127.0.0.1:9"], timeout=3.0, allow_loopback=True
            ) as pool:
                # 1. Publish a regular event and query with dedupe across 2 relays.
                e_note = sign_event(kp, 1, "hello swarm", [["t", "shardbee"]], created_at=100)
                res = await pool.publish(e_note)
                assert res[r1.url][0] is True
                assert res[r2.url][0] is True
                assert res["ws://127.0.0.1:9"][0] is False

                got = await pool.query([{"kinds": [1], "authors": [kp.pubkey_hex]}])
                assert [e.id for e in got] == [e_note.id]

                # 2. Addressable replacement: newer created_at replaces older; older cannot revert newer.
                v1 = sign_event(
                    kp, KIND_REFS, '{"refs":{"main":"rev1"}}', [["d", "org/m"]], created_at=200
                )
                v2 = sign_event(
                    kp, KIND_REFS, '{"refs":{"main":"rev2"}}', [["d", "org/m"]], created_at=210
                )
                await pool.publish(v1)
                await pool.publish(v2)
                await pool.publish(v1)  # stale re-publish must NOT displace v2

                got_refs = await pool.query(
                    [{"kinds": [KIND_REFS], "authors": [kp.pubkey_hex], "#d": ["org/m"]}]
                )
                assert len(got_refs) == 1
                assert got_refs[0].id == v2.id

                # 3. Equal created_at tie-breaker: lowest event id wins regardless of arrival order!
                cand_a = sign_event(
                    kp, KIND_REFS, '{"refs":{"main":"tieA"}}', [["d", "org/tie"]], created_at=300
                )
                cand_b = sign_event(
                    kp, KIND_REFS, '{"refs":{"main":"tieB"}}', [["d", "org/tie"]], created_at=300
                )
                low, high = (cand_a, cand_b) if cand_a.id < cand_b.id else (cand_b, cand_a)

                # Publish low then high to r1, and high then low to r2.
                async with (
                    RelayPool([r1.url], allow_loopback=True) as p1,
                    RelayPool([r2.url], allow_loopback=True) as p2,
                ):
                    await p1.publish(low)
                    await p1.publish(high)
                    await p2.publish(high)
                    await p2.publish(low)

                got_tie = await pool.query(
                    [{"kinds": [KIND_REFS], "authors": [kp.pubkey_hex], "#d": ["org/tie"]}]
                )
                assert len(got_tie) == 1
                assert got_tie[0].id == low.id

                # 4. Relay rejects forged event; client drops injected invalid events on query.
                forged_same_id = Event.from_dict({**e_note.to_dict(), "content": "forged"})
                forged_id = compute_event_id(kp.pubkey_hex, 101, 1, [], "forged-new-id")
                forged_new = Event.from_dict(
                    {
                        "id": forged_id,
                        "pubkey": kp.pubkey_hex,
                        "created_at": 101,
                        "kind": 1,
                        "tags": [],
                        "content": "forged-new-id",
                        "sig": "00" * 64,
                    }
                )
                r1.inject_event(forged_same_id)
                r1.inject_event(forged_new)
                got_verified = await pool.query([{"kinds": [1]}], verify=True)
                assert all(e.content not in ("forged", "forged-new-id") for e in got_verified)
                assert all(e.id != forged_id for e in got_verified)

                # 5. Ephemeral events are not stored; duplicate regular or ephemeral id isn't re-delivered (F18/G18).
                eph = sign_event(kp, 20001, "ephemeral", [], created_at=400)
                import aiohttp

                async with (
                    aiohttp.ClientSession() as raw_sess,
                    raw_sess.ws_connect(r1.url) as sub_ws,
                ):
                    await sub_ws.send_json(["REQ", "s_eph", {"kinds": [20001]}])
                    assert (await sub_ws.receive_json())[0] == "EOSE"
                    await pool.publish(eph)
                    dup_eph = await pool.publish(eph)
                    assert "duplicate:" in dup_eph[r1.url][1]
                    msg1 = await sub_ws.receive_json(timeout=2.0)
                    assert msg1[0] == "EVENT" and msg1[2]["id"] == eph.id
                    with pytest.raises(TimeoutError):
                        await asyncio.wait_for(sub_ws.receive_json(), timeout=0.15)
                assert await pool.query([{"kinds": [20001]}]) == []
                dup_res = await pool.publish(e_note)
                assert "duplicate:" in dup_res[r1.url][1]

                # G7: One relay with failing DNS (or SSRF-blocked URL) must NOT disable the rest of the pool.
                async with RelayPool(
                    [r1.url, "wss://nonexistent.invalid"], timeout=2.0, allow_loopback=True
                ) as mixed:
                    got_mixed = await mixed.query([{"kinds": [1], "authors": [kp.pubkey_hex]}])
                    assert [e.id for e in got_mixed] == [e_note.id]
                    pub_mixed = await mixed.publish(
                        sign_event(kp, 1, "still works", [], created_at=401)
                    )
                    assert pub_mixed[r1.url][0] is True
                    assert pub_mixed["wss://nonexistent.invalid"][0] is False

    asyncio.run(_run())


@pytest.mark.timeout(15)
def test_relay_blocks_redirects_and_stops_on_closed() -> None:
    from aiohttp import web

    async def _run() -> None:
        hit_secret = False

        async def redir(_req):
            raise web.HTTPFound("/secret")

        async def secret(_req):
            nonlocal hit_secret
            hit_secret = True
            return web.Response(text="SECRET")

        async def closed_ws(req):
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame[0] == "REQ":
                    # G18: keep socket open after CLOSED so query only returns early if it handles CLOSED!
                    await ws.send_json(["CLOSED", frame[1], "restricted: auth required"])
            return ws

        app = web.Application()
        app.router.add_get("/redir", redir)
        app.router.add_get("/secret", secret)
        app.router.add_get("/closed", closed_ws)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            kp = KeyPair.generate()
            ev = sign_event(kp, 1, "hi", [], created_at=10)
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/redir"], timeout=2.0, allow_loopback=True
            ) as pool:
                res = await pool.publish(ev)
                assert res[f"ws://127.0.0.1:{port}/redir"][0] is False
                assert hit_secret is False

            # CLOSED frame stops query immediately without waiting for timeout (G18: socket stays open).
            import socket
            import time

            async with RelayPool(
                [f"ws://127.0.0.1:{port}/closed"], timeout=5.0, allow_loopback=True
            ) as pool:
                t0 = time.monotonic()
                assert await pool.query([{"kinds": [1]}], timeout=5.0) == []
                assert time.monotonic() - t0 < 1.5

            # P3: per-relay validate_url runs inside asyncio.timeout so slow DNS cannot blow past pool timeout.
            orig_gai = socket.getaddrinfo

            def _slow_relay_dns(h, p, *a, **kw):
                if h == "slow-relay.test":
                    time.sleep(0.6)
                    raise OSError("slow DNS")
                return orig_gai(h, p, *a, **kw)

            socket.getaddrinfo = _slow_relay_dns
            try:
                async with FakeRelay() as healthy:
                    async with RelayPool([healthy.url], allow_loopback=True) as pub_p:
                        await pub_p.publish(ev)
                    async with RelayPool(
                        [healthy.url, "wss://slow-relay.test"], timeout=0.15, allow_loopback=True
                    ) as mp:
                        t1 = time.monotonic()
                        got = await mp.query([{"kinds": [1]}], timeout=0.15)
                        dt = time.monotonic() - t1
                        assert [e.id for e in got] == [ev.id]
                        assert dt < 0.40, f"slow relay DNS exceeded timeout ({dt:.3f}s)"
            finally:
                socket.getaddrinfo = orig_gai
        finally:
            await runner.cleanup()

    asyncio.run(_run())


@pytest.mark.timeout(15)
def test_relay_query_survives_lone_surrogate_event() -> None:
    """PR1 verify-then-fix: lone surrogate in EVENT frame must not crash _query_one via compute_event_id."""
    from aiohttp import web

    kp = KeyPair.generate()
    good_ev = sign_event(kp, 1, "valid event after surrogate", [], created_at=1_700_000_010)

    async def _run() -> None:
        async def ws_handler(req):
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame[0] == "REQ":
                    sub = frame[1]
                    bad_frame = (
                        f'["EVENT","{sub}",{{"id":"{"11" * 32}","pubkey":"{kp.pubkey_hex}",'
                        f'"created_at":1700000000,"kind":1,"tags":[],"content":"\\uD800",'
                        f'"sig":"{"22" * 64}"}}]'
                    )
                    await ws.send_str(bad_frame)
                    await ws.send_json(["EVENT", sub, good_ev.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        app = web.Application()
        app.router.add_get("/ws", ws_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/ws"], timeout=3.0, allow_loopback=True
            ) as pool:
                evs, ok_relays, trunc, _ = await pool.query_bounded([{"kinds": [1]}])
                assert ok_relays == 1
                assert trunc is False
                assert [e.id for e, _ in evs] == [good_ev.id]
        finally:
            await runner.cleanup()

    asyncio.run(_run())


def test_keypair_repr_hides_seckey() -> None:
    """PR1: KeyPair.seckey must have repr=False so private bytes never appear in repr/logs."""
    kp = KeyPair.from_hex("11" * 32)
    text = repr(kp)
    assert "seckey" not in text
    assert "\\x11\\x11" not in text
    assert "11111111" not in text
    assert "pubkey=" in text


@pytest.mark.timeout(20)
def test_pr4_relay_fair_share_pre_charge_validation_and_unsent_req_ok_false() -> None:
    """PR4 (#33): hostile relay flood (junk/bad-sig/off-filter/valid) cannot starve honest relay; unsent REQ -> ok=False."""
    from aiohttp import web

    honest_kp = KeyPair.generate()
    spam_kp = KeyPair.generate()
    now = 1_760_000_100
    honest_ev = sign_event(honest_kp, 1, "honest-curator-doc", [["d", "slot"]], created_at=now)
    off_filter_ev = sign_event(spam_kp, 9999, "wrong-kind", [], created_at=now)
    spam_valid_evs = [
        sign_event(spam_kp, 1, f"spam-{i}", [["d", "slot"]], created_at=now + i) for i in range(40)
    ]
    bad_sig_ev = {**spam_valid_evs[0].to_dict(), "sig": "00" * 64}

    async def _run() -> None:
        hostile_flooded = asyncio.Event()

        async def _ws_hostile(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    # 1) Send malformed JSON, bad-sig, off-filter, then 40 valid spam events
                    for _ in range(10):
                        await ws.send_str("{bad-json")
                        await ws.send_json(["EVENT", sub, bad_sig_ev])
                        await ws.send_json(["EVENT", sub, off_filter_ev.to_dict()])
                    for ev in spam_valid_evs:
                        await ws.send_json(["EVENT", sub, ev.to_dict()])
                    hostile_flooded.set()
                    await ws.send_json(["EOSE", sub])
            return ws

        async def _ws_honest_slow(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    await asyncio.sleep(0.05)
                    await ws.send_json(["EVENT", sub, honest_ev.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        async def _ws_fast_one(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    await ws.send_json(["EVENT", sub, spam_valid_evs[0].to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        async def _ws_slow_connect(req: web.Request) -> web.WebSocketResponse:
            # Delay HTTP upgrade until fast relay already consumed the single shared event
            await asyncio.sleep(0.08)
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    await ws.send_json(["EOSE", frame[1]])
            return ws

        app = web.Application()
        app.router.add_get("/hostile", _ws_hostile)
        app.router.add_get("/honest", _ws_honest_slow)
        app.router.add_get("/fast1", _ws_fast_one)
        app.router.add_get("/slow2", _ws_slow_connect)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            # 1) Hostile relay flooding junk + bad-sig + off-filter + 40 valid events cannot starve slow honest relay
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/hostile", f"ws://127.0.0.1:{port}/honest"],
                timeout=3.0,
                allow_loopback=True,
                max_events_per_query=10,
                max_bytes_per_query=100_000,
            ) as pool:
                evs, ok_n, trunc, rx_b = await pool.query_bounded([{"kinds": [1], "#d": ["slot"]}])
                ids = {e.id for e, _ in evs}
                assert honest_ev.id in ids
                assert off_filter_ev.id not in ids
                assert len(evs) <= 10
                assert pool.last_query_events_charged == len(evs)
                assert rx_b <= 100_000
                assert trunc is True and ok_n == 2

            # 2) Relay whose REQ was never sent (budget globally exhausted before send) MUST report ok=False!
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/fast1", f"ws://127.0.0.1:{port}/slow2"],
                timeout=3.0,
                allow_loopback=True,
                max_events_per_query=1,
            ) as pool2:
                evs2, ok_n2, trunc2, _ = await pool2.query_bounded([{"kinds": [1]}])
                assert len(evs2) == 1
                assert ok_n2 == 1
                assert trunc2 is True
        finally:
            await runner.cleanup()

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_r1_relay_budget_hung_relay_and_large_mirrored_event() -> None:
    """Fix Loop #1: hung relay cannot stall/silently-truncate healthy relay; large mirrored event fits global bytes."""
    from aiohttp import web

    kp = KeyPair.generate()
    now = 1_760_100_000
    evs_15 = [
        sign_event(kp, 1, f"ok-{i}", [["d", f"ok-{i}"]], created_at=now + i) for i in range(15)
    ]
    big_ev = sign_event(kp, 1, "B" * 150_000, [["d", "big-1"]], created_at=now + 100)

    async def _run() -> None:
        async def _ws_healthy15(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    for ev in evs_15:
                        await ws.send_json(["EVENT", sub, ev.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        async def _ws_hung(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for _ in ws:
                await asyncio.sleep(5.0)
            return ws

        async def _ws_big(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    await ws.send_json(["EVENT", sub, big_ev.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        app = web.Application()
        app.router.add_get("/healthy15", _ws_healthy15)
        app.router.add_get("/hung", _ws_hung)
        app.router.add_get("/big1", _ws_big)
        app.router.add_get("/big2", _ws_big)
        app.router.add_get("/big3", _ws_big)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            # 1) Hung relay + healthy relay (15 events < max_events=20): all 15 delivered, not truncated
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/healthy15", f"ws://127.0.0.1:{port}/hung"],
                timeout=1.0,
                allow_loopback=True,
                max_events_per_query=20,
                max_bytes_per_query=200_000,
            ) as pool:
                got, ok_n, trunc, _ = await pool.query_bounded([{"kinds": [1]}])
                assert len(got) == 15
                assert ok_n == 1
                assert trunc is False

            # 2) Single 150 KiB valid event mirrored across 3 relays under 300 KiB global cap: NOT truncated
            async with RelayPool(
                [
                    f"ws://127.0.0.1:{port}/big1",
                    f"ws://127.0.0.1:{port}/big2",
                    f"ws://127.0.0.1:{port}/big3",
                ],
                timeout=2.0,
                allow_loopback=True,
                max_events_per_query=20,
                max_bytes_per_query=300_000,
            ) as pool_big:
                got_b, ok_b, trunc_b, _ = await pool_big.query_bounded([{"kinds": [1]}])
                assert len(got_b) == 1 and got_b[0][0].id == big_ev.id
                assert ok_b == 3
                assert trunc_b is False
        finally:
            await runner.cleanup()

    asyncio.run(_run())


@pytest.mark.timeout(20)
def test_r2_relay_budget_late_stream_timeout_and_borrow_cap() -> None:
    """Fix Loop 2 (D, I): timeout inside budget wait reports truncated=True; at most 1 large-event borrow per relay."""
    from aiohttp import web

    kp = KeyPair.generate()
    now = 1_760_200_000
    stall_ev = sign_event(kp, 1, "stall-0", [["d", "stall-0"]], created_at=now)
    late_evs = [
        sign_event(kp, 1, f"late-{i}", [["d", f"late-{i}"]], created_at=now + 1 + i)
        for i in range(15)
    ]
    big_1 = sign_event(kp, 1, "X" * 147_000, [["d", "big-1"]], created_at=now + 50)
    big_2 = sign_event(kp, 1, "Y" * 147_000, [["d", "big-2"]], created_at=now + 51)
    honest_1 = sign_event(kp, 1, "H" * 5_000, [["d", "h-1"]], created_at=now + 60)
    honest_2 = sign_event(kp, 1, "K" * 5_000, [["d", "h-2"]], created_at=now + 61)

    async def _run() -> None:
        async def _ws_late_stream(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    await asyncio.sleep(0.68)
                    for ev in late_evs:
                        await ws.send_json(["EVENT", sub, ev.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        async def _ws_one_then_hang(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    await ws.send_json(["EVENT", frame[1], stall_ev.to_dict()])
                    await asyncio.sleep(5.0)
            return ws

        async def _ws_hostile_two_big(req: web.Request) -> web.WebSocketResponse:
            ws = web.WebSocketResponse()
            await ws.prepare(req)
            async for msg in ws:
                frame = json.loads(msg.data)
                if frame and frame[0] == "REQ":
                    sub = frame[1]
                    await ws.send_json(["EVENT", sub, big_1.to_dict()])
                    await ws.send_json(["EVENT", sub, big_2.to_dict()])
                    await ws.send_json(["EOSE", sub])
            return ws

        def _make_honest_ws(ev: object):
            async def _ws(req: web.Request) -> web.WebSocketResponse:
                ws = web.WebSocketResponse()
                await ws.prepare(req)
                async for msg in ws:
                    frame = json.loads(msg.data)
                    if frame and frame[0] == "REQ":
                        sub = frame[1]
                        await asyncio.sleep(0.08)
                        await ws.send_json(["EVENT", sub, ev.to_dict()])
                        await ws.send_json(["EOSE", sub])
                return ws

            return _ws

        app = web.Application()
        app.router.add_get("/late", _ws_late_stream)
        app.router.add_get("/one_hang", _ws_one_then_hang)
        app.router.add_get("/two_big", _ws_hostile_two_big)
        app.router.add_get("/h1", _make_honest_ws(honest_1))
        app.router.add_get("/h2", _make_honest_ws(honest_2))
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]  # type: ignore[union-attr]
        try:
            # D: timeout while blocked inside try_charge_valid must report truncated=True
            async with RelayPool(
                [f"ws://127.0.0.1:{port}/late", f"ws://127.0.0.1:{port}/one_hang"],
                timeout=0.8,
                allow_loopback=True,
                max_events_per_query=20,
                max_bytes_per_query=200_000,
            ) as pool_late:
                got, _ok_n, trunc, _ = await pool_late.query_bounded([{"kinds": [1]}])
                assert len(got) < 16
                assert trunc is True

            # I: hostile relay sending 2 oversized events cannot immediately borrow away honest relays' bytes
            async with RelayPool(
                [
                    f"ws://127.0.0.1:{port}/two_big",
                    f"ws://127.0.0.1:{port}/h1",
                    f"ws://127.0.0.1:{port}/h2",
                ],
                timeout=1.5,
                allow_loopback=True,
                max_events_per_query=20,
                max_bytes_per_query=300_000,
            ) as pool_borrow:
                got_b, _ok_b, _trunc_b, _ = await pool_borrow.query_bounded([{"kinds": [1]}])
                got_ids = {e.id for e, _ in got_b}
                assert honest_1.id in got_ids and honest_2.id in got_ids
        finally:
            await runner.cleanup()

    asyncio.run(_run())
