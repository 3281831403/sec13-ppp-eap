"""PPP EAP negotiation: link check, offer selection, exchange walk and policy."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid eap negotiation"
STAGES = ("link", "offer", "exchange", "policy", "verdict")
POLICIES = ("relaxed", "strict")
DEFAULT_POLICY = "strict"
AUTH = ("chap", "eap")
METHODS = ("eap-md5", "eap-mschapv2", "eap-tls")
SUPPORTED = ("eap-md5", "eap-tls")
FRAME_TYPES = ("request", "response", "success")
MAX_OFFER = 4
MAX_FRAMES = 8
MIN_MTU = 576
MAX_MTU = 1500
STRICT_MTU = 1400
MAX_ECHO = 60
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _method(value):
    text = _text(value, 16)
    return text


def canonical_exchange(exchange):
    """Serialize a submitted negotiation into comparable canonical bytes."""
    return json.dumps(
        exchange, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(exchange):
    """Derive the lowercase hexadecimal digest of a submitted negotiation."""
    return hashlib.sha256(canonical_exchange(exchange)).hexdigest()


def ppp_profile(policy=DEFAULT_POLICY):
    """Report the method vocabulary, the mtu floors and the frame budget."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "auth": list(AUTH),
        "methods": list(METHODS),
        "supported": list(SUPPORTED),
        "frame_types": list(FRAME_TYPES),
        "min_mtu": MIN_MTU,
        "strict_mtu": STRICT_MTU,
        "max_frames": MAX_FRAMES,
        "stages": list(STAGES),
    }


def parse_link(raw):
    """Check the envelope, the link parameters and the peer name."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"link", "peer", "offer", "frames"}:
        raise ValueError(ERROR)
    link = raw["link"]
    if not isinstance(link, dict) or set(link) != {"mtu", "auth", "echo"}:
        raise ValueError(ERROR)
    auth = _text(link["auth"], 8)
    if auth not in AUTH:
        raise ValueError(ERROR)
    if auth != "eap":
        raise ValueError(ERROR)
    peer = raw["peer"]
    if not isinstance(peer, dict) or set(peer) != {"name"}:
        raise ValueError(ERROR)
    name = _text(peer["name"], 32)
    if not name[0].isalpha() or not name[0].islower():
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in name):
        raise ValueError(ERROR)
    return {
        "state": "link",
        "stage": "link",
        "stages": list(STAGES[:1]),
        "source": raw,
        "link": {
            "mtu": _count(link["mtu"], MIN_MTU, MAX_MTU),
            "auth": auth,
            "echo": _count(link["echo"], 0, MAX_ECHO),
        },
        "peer": name,
        "offer": [],
        "method": "",
        "frames": [],
        "policy": DEFAULT_POLICY,
    }


def choose_offer(state, policy=DEFAULT_POLICY):
    """Validate the offered methods and settle the first one the policy allows."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "link":
        return state
    raw = state["source"]["offer"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_OFFER:
        raise ValueError(ERROR)
    offer = []
    for item in raw:
        method = _method(item)
        if method not in METHODS:
            raise ValueError(ERROR)
        if method in offer:
            raise ValueError(ERROR)
        offer.append(method)
    allowed = ("eap-tls",) if policy == "strict" else SUPPORTED
    chosen = ""
    for method in offer:
        if method in allowed:
            chosen = method
            break
    if not chosen:
        raise ValueError(ERROR)
    out = dict(state)
    out["offer"] = offer
    out["method"] = chosen
    out["policy"] = policy
    out["state"] = "offer"
    out["stage"] = "offer"
    out["stages"] = list(STAGES[:2])
    return out


def check_exchange(state):
    """Walk the frame sequence: identifiers, alternation and echoed method."""
    if state.get("state") != "offer":
        return state
    raw = state["source"]["frames"]
    if not isinstance(raw, list) or not 3 <= len(raw) <= MAX_FRAMES:
        raise ValueError(ERROR)
    frames = []
    for index, frame in enumerate(raw):
        if not isinstance(frame, dict) or set(frame) != {"id", "type", "method"}:
            raise ValueError(ERROR)
        ident = _count(frame["id"], 1, MAX_FRAMES)
        if ident != index + 1:
            raise ValueError(ERROR)
        frame_type = _text(frame["type"], 12)
        if frame_type not in FRAME_TYPES:
            raise ValueError(ERROR)
        if not isinstance(frame["method"], str):
            raise ValueError(ERROR)
        method = frame["method"]
        frames.append({"id": ident, "type": frame_type, "method": method})
    body = frames[:-1]
    last = frames[-1]
    if last["type"] != "success" or last["method"]:
        raise ValueError(ERROR)
    if not body or body[-1]["type"] != "response":
        raise ValueError(ERROR)
    expected = "request"
    for frame in body:
        if frame["type"] != expected:
            raise ValueError(ERROR)
        if not frame["method"] or frame["method"] != state["method"]:
            raise ValueError(ERROR)
        expected = "response" if expected == "request" else "request"
    out = dict(state)
    out["frames"] = frames
    out["state"] = "exchange"
    out["stage"] = "exchange"
    out["stages"] = list(STAGES[:3])
    return out


def judge_policy(state, policy=DEFAULT_POLICY):
    """Check the mtu floor that the chosen policy demands."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "exchange":
        return state
    floor = STRICT_MTU if policy == "strict" else MIN_MTU
    if state["link"]["mtu"] < floor:
        raise ValueError(ERROR)
    out = dict(state)
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "method": "",
        "frames": 0,
        "mtu": 0,
        "decision": "",
        "digest": "",
    }


def run_eap(raw, policy=DEFAULT_POLICY):
    """Walk link, offer, exchange, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("link", "malformed_link")
    try:
        parsed = parse_link(raw)
    except ValueError:
        return _reject("link", "malformed_link")
    try:
        offered = choose_offer(parsed, policy)
    except ValueError:
        return _reject("offer", "no_acceptable_method")
    try:
        walked = check_exchange(offered)
    except ValueError:
        return _reject("exchange", "exchange_refused")
    try:
        judged = judge_policy(walked, policy)
    except ValueError:
        return _reject("policy", "mtu_denied")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "method": judged["method"],
        "frames": len(judged["frames"]),
        "mtu": judged["link"]["mtu"],
        "echo": judged["link"]["echo"],
        "peer": judged["peer"],
        "policy": policy,
        "decision": "accept",
        "digest": digest_of(raw),
    }