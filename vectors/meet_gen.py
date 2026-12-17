#!/usr/bin/env python3
"""Reference implementation of meet/1 (docs/MEET.md) and generator for
vectors/meet.json. Standard library only.

    python3 -I vectors/meet_gen.py > vectors/meet.json      # regenerate
    python3 -I vectors/meet_gen.py --check vectors/meet.json  # verify

Event ids and signatures in the vectors are placeholders: checking them is
the Nostr library's job (step 0) and is not part of meet/1.
"""
import hashlib
import json
import sys

SALT = b"fips-meet/1"
KIND = 37195
D_TAG = "fips-overlay-v1"
PICKS = 2
MAX_TRIES = 6

# --- npub (bech32, NIP-19) -------------------------------------------------
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def npub(hex_pubkey):
    data, acc, bits = [], 0, 0
    for b in bytes.fromhex(hex_pubkey):
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    hrp = "npub"
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(exp + data + [0] * 6) ^ 1
    chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in data + chk)


# --- meet/1 ----------------------------------------------------------------
_BLOCKED = [  # (first address, prefix length): never a meeting node
    ("0.0.0.0", 8), ("10.0.0.0", 8), ("100.64.0.0", 10), ("127.0.0.0", 8),
    ("169.254.0.0", 16), ("172.16.0.0", 12), ("192.0.2.0", 24),
    ("192.168.0.0", 16), ("198.51.100.0", 24), ("203.0.113.0", 24),
    ("224.0.0.0", 4), ("240.0.0.0", 4),
]


def _ipv4(text):
    parts = text.split(".")
    if len(parts) != 4:
        return None
    out = 0
    for p in parts:
        if not (1 <= len(p) <= 3 and p.isdigit() and p.isascii()):
            return None
        if len(p) > 1 and p[0] == "0":
            return None
        n = int(p)
        if n > 255:
            return None
        out = out << 8 | n
    return out


def public_udp(addr):
    """'a.b.c.d:port' with a public IPv4 and port 1-65535, else None."""
    if not isinstance(addr, str) or addr != addr.strip():
        return None
    host, sep, port = addr.rpartition(":")
    if not sep or not port.isdigit() or not port.isascii() or len(port) > 5:
        return None
    if len(port) > 1 and port[0] == "0":
        return None
    if not 1 <= int(port) <= 65535:
        return None
    ip = _ipv4(host)
    if ip is None:
        return None
    for first, plen in _BLOCKED:
        mask = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
        if ip & mask == _ipv4(first):
            return None
    return addr


def _tag(ev, name):
    """Value of the first tag called `name`, or None."""
    for t in ev.get("tags", []):
        if isinstance(t, list) and len(t) >= 2 and t[0] == name:
            return t[1]
    return None


def reject_reason(ev, now, self_pubkey):
    """Why the advert is not a candidate, or None when it is."""
    if ev.get("kind") != KIND:
        return "kind"
    if _tag(ev, "d") != D_TAG:
        return "d"
    if ev["pubkey"] == self_pubkey:
        return "self"
    exp = _tag(ev, "expiration")
    if exp is None or not exp.isdigit() or not exp.isascii() or int(exp) <= now:
        return "expiration"
    if _tag(ev, "protocol") != D_TAG:
        return "protocol"
    try:
        body = json.loads(ev["content"])
    except (ValueError, TypeError):
        return "content"
    if not isinstance(body, dict) or body.get("identifier") != D_TAG or type(body.get("version")) not in (int, float) or body["version"] != 1:
        return "content"
    eps = body.get("endpoints")
    if not isinstance(eps, list):
        return "content"
    for ep in eps:
        if isinstance(ep, dict) and ep.get("transport") == "udp" and public_udp(ep.get("addr")):
            return None
    return "no_public_udp"


def newest_per_author(events):
    best = {}
    for ev in events:
        k = ev["pubkey"]
        cur = best.get(k)
        # NIP-01 replaceable rule: newest created_at; tie -> lowest id.
        if cur is None or (ev["created_at"], _neg(ev["id"])) > (cur["created_at"], _neg(cur["id"])):
            best[k] = ev
    return best


def _neg(hex_id):
    return bytes(255 - b for b in bytes.fromhex(hex_id))


def score(hex_pubkey):
    return hashlib.sha256(SALT + bytes.fromhex(hex_pubkey)).hexdigest()


def meet(events, now, self_pubkey, skip=()):
    rejected = {}
    candidates = []
    for author, ev in newest_per_author(events).items():
        why = reject_reason(ev, now, self_pubkey)
        if why:
            rejected[author] = why
        else:
            candidates.append(author)
    order = sorted(candidates, key=score)
    tries = [a for a in order if a not in set(skip)][:MAX_TRIES]
    return order, tries, rejected


# --- vector sets -----------------------------------------------------------
NOW = 1797500000
EXP = str(NOW + 3600)


def key(label):
    return hashlib.sha256(("meet/1 vector key " + label).encode()).hexdigest()


def eid(label):
    return hashlib.sha256(("meet/1 vector event " + label).encode()).hexdigest()


def advert(label, addrs=(("udp", "203.0.114.10:2121"),), created=NOW - 60, exp=EXP,
           protocol=D_TAG, d=D_TAG, content=None, author=None, kind=KIND):
    tags = [["d", d]] if d is not None else []
    if protocol is not None:
        tags.append(["protocol", protocol])
    tags.append(["version", "1"])
    if exp is not None:
        tags.append(["expiration", exp])
    if content is None:
        content = json.dumps({"identifier": D_TAG, "version": 1,
                              "endpoints": [{"transport": t, "addr": a} for t, a in addrs]},
                             separators=(",", ":"))
    return {"id": eid(label), "pubkey": author or key(label), "created_at": created,
            "kind": kind, "tags": tags, "content": content, "sig": "00" * 64}


def ip(n):
    return f"45.{n // 256}.{n % 256}.7:2121"


def sets():
    me = key("self")
    good = [advert(f"good-{i}", addrs=(("udp", ip(i + 1)),)) for i in range(8)]
    out = []

    out.append({"name": "eight good adverts",
                "note": "all kept; order is by score alone",
                "self": me, "now": NOW, "skip": [], "adverts": good})

    out.append({"name": "same set, input reversed",
                "note": "input order never changes the result",
                "self": me, "now": NOW, "skip": [], "adverts": list(reversed(good))})

    bad = [
        advert("expired", exp=str(NOW)),
        advert("no-expiration", exp=None),
        advert("expiration-not-number", exp="soon"),
        advert("expiration-19-zeros", exp="0" * 19),
        advert("expiration-leading-zeros-past", exp="000" + str(NOW - 1)),
        advert("private-10", addrs=(("udp", "10.1.2.3:2121"),)),
        advert("private-172", addrs=(("udp", "172.20.0.5:2121"),)),
        advert("private-192", addrs=(("udp", "192.168.1.5:2121"),)),
        advert("cgnat", addrs=(("udp", "100.100.0.1:2121"),)),
        advert("loopback", addrs=(("udp", "127.0.0.1:2121"),)),
        advert("link-local", addrs=(("udp", "169.254.9.9:2121"),)),
        advert("doc-range", addrs=(("udp", "198.51.100.4:2121"),)),
        advert("multicast", addrs=(("udp", "239.1.1.1:2121"),)),
        advert("zero-net", addrs=(("udp", "0.1.2.3:2121"),)),
        advert("reserved-240", addrs=(("udp", "250.1.1.1:2121"),)),
        advert("port-zero", addrs=(("udp", "45.0.0.9:0"),)),
        advert("port-too-big", addrs=(("udp", "45.0.0.9:70000"),)),
        advert("leading-zero-octet", addrs=(("udp", "45.01.0.9:2121"),)),
        advert("hostname", addrs=(("udp", "node.example.com:2121"),)),
        advert("ipv6-only", addrs=(("udp", "[2001:db9::1]:2121"),)),
        advert("udp-nat-only", addrs=(("udp", "nat"),)),
        advert("tcp-only", addrs=(("tcp", "45.0.0.10:443"),)),
        advert("next-protocol", protocol="fips-overlay-v1-next"),
        advert("no-protocol-tag", protocol=None),
        advert("wrong-d", d="fips-overlay-v2"),
        advert("wrong-kind", kind=30078),
        advert("bad-json", content="{not json"),
        advert("content-v2", content=json.dumps({"identifier": D_TAG, "version": 2,
                                                 "endpoints": [{"transport": "udp", "addr": "45.0.0.11:2121"}]})),
        advert("content-version-float", content='{"identifier":"fips-overlay-v1","version":1.5,"endpoints":[{"transport":"udp","addr":"45.0.0.12:2121"}]}'),
        advert("content-version-string", content='{"identifier":"fips-overlay-v1","version":"1","endpoints":[{"transport":"udp","addr":"45.0.0.13:2121"}]}'),
        advert("self", author=me),
    ]
    mixed_ok = [
        advert("tcp-then-udp", addrs=(("tcp", "45.0.1.1:443"), ("udp", "45.0.1.1:2121"))),
        advert("private-then-public", addrs=(("udp", "192.168.0.2:2121"), ("udp", "45.0.1.2:2121"))),
        advert("doc-neighbour", addrs=(("udp", "203.0.114.10:2121"),)),
        advert("cgnat-edge", addrs=(("udp", "100.128.0.1:2121"),)),
        advert("expiration-25-digits", exp="9" * 25),
        advert("expiration-leading-zeros-future", exp="000" + EXP),
    ]
    out.append({"name": "filters",
                "note": "every advert in rejected is dropped for the reason given; expiration is a decimal of any length, leading zeros allowed (19 zeros = 0 = expired, 25 nines = far future); the kept ones each have one usable public udp endpoint",
                "self": me, "now": NOW, "skip": [], "adverts": bad + mixed_ok + good[:2]})

    a, b = key("dup-a"), key("dup-b")
    dup = [
        advert("dup-a-old", author=a, created=NOW - 500),
        advert("dup-a-new-private", author=a, created=NOW - 100, addrs=(("udp", "192.168.5.5:2121"),)),
        advert("dup-b-old-private", author=b, created=NOW - 500, addrs=(("udp", "10.0.0.5:2121"),)),
        advert("dup-b-new", author=b, created=NOW - 100),
    ] + good[:3]
    out.append({"name": "newest advert per author decides",
                "note": "dup-a's newest advert is private, so dup-a is out even though an older one was fine; dup-b's newest is fine",
                "self": me, "now": NOW, "skip": [], "adverts": dup})

    c = key("tie")
    tie = [advert("tie-x", author=c, created=NOW - 100, addrs=(("udp", "10.9.9.9:2121"),)),
           advert("tie-y", author=c, created=NOW - 100)] + good[:2]
    out.append({"name": "same created_at: lowest event id wins",
                "note": "NIP-01 tie rule; the advert with the lower id decides the author",
                "self": me, "now": NOW, "skip": [], "adverts": tie})

    order, _, _ = meet(good, NOW, me)
    out.append({"name": "skip list",
                "note": "the top two are skipped (failed in the last 10 min), so the next ones are tried; order itself is unchanged",
                "self": me, "now": NOW, "skip": [npub(order[0]), npub(order[1])], "adverts": good})

    many = [advert(f"many-{i}", addrs=(("udp", ip(100 + i)),)) for i in range(10)]
    out.append({"name": "try at most six",
                "note": "ten candidates; tries stops at six",
                "self": me, "now": NOW, "skip": [], "adverts": many})

    out.append({"name": "nothing usable",
                "note": "no candidate: the app says it can't find a meeting node",
                "self": me, "now": NOW, "skip": [], "adverts": bad[:5]})

    for s in out:
        skip_hex = [_hex_of(n, s["adverts"]) for n in s["skip"]]
        order, tries, rejected = meet(s["adverts"], s["now"], s["self"], skip_hex)
        s["expect"] = {
            "order": [npub(k) for k in order],
            "scores": [score(k) for k in order],
            "picks": [npub(k) for k in tries[:PICKS]],
            "tries": [npub(k) for k in tries],
            "rejected": {npub(k): v for k, v in sorted(rejected.items(), key=lambda kv: npub(kv[0]))},
        }
        s["self"] = npub(s["self"])
    return out


def _hex_of(np, events):
    for ev in events:
        if npub(ev["pubkey"]) == np:
            return ev["pubkey"]
    raise KeyError(np)


def document():
    return {
        "comment": "meet/1 (docs/MEET.md): filter and rank kind 37195 FIPS adverts so every phone picks the same meeting nodes. Each set gives the adverts as read from the relays (ids and sigs are placeholders; checking them is step 0, the Nostr library's job), the phone's own npub, now (unix s) and the skip list. expect.order = every kept author, best first; scores = sha256(salt || pubkey) hex for each; tries = order minus skip, at most 6; picks = first 2 of tries; rejected = dropped authors and why. Regenerate with python3 -I vectors/meet_gen.py.",
        "version": "meet/1",
        "salt": SALT.decode(),
        "picks": PICKS,
        "max_tries": MAX_TRIES,
        "sets": sets(),
    }


if __name__ == "__main__":
    text = json.dumps(document(), indent=1, ensure_ascii=False) + "\n"
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        with open(sys.argv[2], encoding="utf-8") as f:
            ok = f.read() == text
        print("meet.json matches" if ok else "meet.json differs: regenerate")
        sys.exit(0 if ok else 1)
    sys.stdout.write(text)
