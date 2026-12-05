"""Public smoke tests for the PPP EAP negotiation chain."""

from __future__ import annotations

import hashlib

import pytest

from pppeap import (
    STAGES,
    canonical_exchange,
    check_exchange,
    choose_offer,
    digest_of,
    judge_policy,
    parse_link,
    ppp_profile,
    run_eap,
)

OFFER = ["eap-mschapv2", "eap-tls"]
FRAMES = [
    {"id": 1, "type": "request", "method": "eap-tls"},
    {"id": 2, "type": "response", "method": "eap-tls"},
    {"id": 3, "type": "success", "method": ""},
]


def exchange(mtu=1500, auth="eap", echo=10, name="client-01", offer=None, frames=None):
    return {
        "link": {"mtu": mtu, "auth": auth, "echo": echo},
        "peer": {"name": name},
        "offer": list(OFFER) if offer is None else list(offer),
        "frames": [dict(frame) for frame in (FRAMES if frames is None else frames)],
    }


def frame(ident, kind, method="eap-tls"):
    return {"id": ident, "type": kind, "method": method}


def offered(raw, policy="strict"):
    return choose_offer(parse_link(raw), policy)


def walked(raw, policy="strict"):
    return check_exchange(offered(raw, policy))


def test_profile_table_and_canonical_digest():
    front = ppp_profile()
    assert front["policy"] == "strict"
    assert front["methods"] == ["eap-md5", "eap-mschapv2", "eap-tls"]
    assert front["supported"] == ["eap-md5", "eap-tls"]
    assert front["frame_types"] == ["request", "response", "success"]
    assert front["min_mtu"] == 576 and front["strict_mtu"] == 1400
    assert front["max_frames"] == 8 and front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        ppp_profile("half")

    assert canonical_exchange({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = exchange()
    assert digest_of(raw) == hashlib.sha256(canonical_exchange(raw)).hexdigest()
    one = parse_link(raw)
    assert one["state"] == "link" and one["stages"] == ["link"]
    assert one["link"] == {"mtu": 1500, "auth": "eap", "echo": 10}
    assert one["peer"] == "client-01"


def test_link_and_offer_vocabulary():
    with pytest.raises(ValueError):
        parse_link(exchange(mtu=575))
    with pytest.raises(ValueError):
        parse_link(exchange(mtu=1501))
    with pytest.raises(ValueError):
        parse_link(exchange(auth="chap"))
    with pytest.raises(ValueError):
        parse_link(exchange(auth="pap"))
    with pytest.raises(ValueError):
        parse_link(exchange(echo=61))
    with pytest.raises(ValueError):
        parse_link(exchange(name="Client-01"))
    with pytest.raises(ValueError):
        parse_link(exchange(name="client_01"))
    with pytest.raises(ValueError):
        parse_link(dict(exchange(), extra=1))
    with pytest.raises(ValueError):
        offered(exchange(offer=["eap-tls", "eap-tls"]))
    with pytest.raises(ValueError):
        offered(exchange(offer=["eap-sim", "eap-tls"]))
    with pytest.raises(ValueError):
        offered(exchange(offer=[]))

    assert offered(exchange(offer=["eap-tls"]))["offer"] == ["eap-tls"]
    assert parse_link(exchange(mtu=576))["link"]["mtu"] == 576


def test_offer_selection_follows_policy():
    assert offered(exchange(offer=["eap-md5", "eap-tls"]))["method"] == "eap-tls"
    assert offered(exchange(offer=["eap-md5", "eap-tls"]), "relaxed")["method"] == "eap-md5"
    assert offered(exchange(offer=["eap-mschapv2", "eap-tls"]), "relaxed")["method"] == "eap-tls"
    with pytest.raises(ValueError):
        offered(exchange(offer=["eap-md5"]))
    with pytest.raises(ValueError):
        offered(exchange(offer=["eap-mschapv2"]), "relaxed")
    with pytest.raises(ValueError):
        offered(exchange(), "half")
    picked = offered(exchange(offer=["eap-md5", "eap-tls"]))
    assert picked["stages"] == list(STAGES[:2]) and picked["policy"] == "strict"


def test_exchange_sequence_and_echo():
    with pytest.raises(ValueError):
        walked(exchange(frames=[frame(1, "request"), frame(3, "response"), frame(4, "success", "")]))
    with pytest.raises(ValueError):
        walked(exchange(frames=[frame(1, "request"), frame(2, "request"), frame(3, "success", "")]))
    with pytest.raises(ValueError):
        walked(exchange(frames=[frame(1, "request"), frame(2, "response", "eap-md5"), frame(3, "success", "")]))
    with pytest.raises(ValueError):
        walked(exchange(frames=[frame(1, "request"), frame(2, "success", "")]))
    with pytest.raises(ValueError):
        walked(exchange(frames=[frame(1, "request"), frame(2, "response"), frame(3, "success", "eap-tls")]))
    with pytest.raises(ValueError):
        walked(exchange(frames=[frame(1, "request"), frame(2, "response"), frame(3, "failure", "")]))

    long = [
        frame(1, "request"),
        frame(2, "response"),
        frame(3, "request"),
        frame(4, "response"),
        frame(5, "success", ""),
    ]
    five = walked(exchange(frames=long))
    assert len(five["frames"]) == 5 and five["stages"] == list(STAGES[:3])
    assert five["method"] == "eap-tls"


def test_policy_mtu_floors_and_rollback():
    with pytest.raises(ValueError):
        judge_policy(walked(exchange(mtu=1399)), "strict")
    assert judge_policy(walked(exchange(mtu=1400)), "strict")["policy"] == "strict"
    assert judge_policy(walked(exchange(mtu=1200)), "relaxed")["stages"] == list(STAGES[:4])
    assert judge_policy(walked(exchange(mtu=600)), "relaxed")["policy"] == "relaxed"
    with pytest.raises(ValueError):
        judge_policy(walked(exchange(mtu=1200)), "strict")
    with pytest.raises(ValueError):
        judge_policy(walked(exchange()), "half")

    out = run_eap(dict(exchange(), extra=1))
    assert out["state"] == "rejected" and out["stage"] == "link"
    assert out["stages"] == ["link"]
    assert out["method"] == "" and out["frames"] == 0 and out["mtu"] == 0
    assert out["decision"] == "" and out["digest"] == ""

    out = run_eap(exchange(offer=["eap-md5"]))
    assert out["stage"] == "offer" and out["stages"] == list(STAGES[:2])
    out = run_eap(
        exchange(frames=[frame(1, "request"), frame(2, "request"), frame(3, "success", "")])
    )
    assert out["stage"] == "exchange" and out["stages"] == list(STAGES[:3])
    out = run_eap(exchange(mtu=1399))
    assert out["stage"] == "policy" and out["stages"] == list(STAGES[:4])

    done = run_eap(exchange())
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["method"] == "eap-tls" and done["frames"] == 3
    assert done["decision"] == "accept" and done["digest"] == digest_of(exchange())
    with pytest.raises(ValueError):
        run_eap(exchange(), "half")