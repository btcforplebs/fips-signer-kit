# meet/1: how two phones find the same meeting node

A phone on cellular and a phone on Wi-Fi can't reach each other directly
(carrier NAT is symmetric, home Wi-Fi filters). Both dial **out** to a public
FIPS node and meet there. `meet/1` is how each app picks that node, with no
address shipped and no coordination: every app reads the same public adverts
and ranks them with the same formula, so the same advert set gives the same
order everywhere.

Every implementation (Swift FIPS Node, Rust Amber engine, Kotlin sample) must
pass [`vectors/meet.json`](../vectors/meet.json).
[`vectors/meet_gen.py`](../vectors/meet_gen.py) is the reference code and
writes that file (`python3 -I vectors/meet_gen.py > vectors/meet.json`;
`--check vectors/meet.json` verifies it).

## 1. Read

REQ `{"kinds":[37195],"#d":["fips-overlay-v1"]}` from these relays, read only:

- `wss://relay.damus.io`
- `wss://nos.lol`
- `wss://temp.iris.to`
- `wss://relay.btcforplebs.com`

Wait up to 5 s per relay (in parallel), then go with whatever arrived. At
least one relay must answer. **Never send EVENT**: the phone advertises
nothing. Drop events whose id or signature does not check (step 0, the Nostr
library's job; the vectors carry placeholder ids and sigs and assume this is
done).

No relay answered: rank the **last good set** (cached when a read succeeded,
used for at most 24 h). No cache either: show "Can't find a meeting node" and
try again on the next network change.

## 2. Newest advert per author

Group by `pubkey`. Keep the event with the highest `created_at`; on a tie,
the lowest `id` (NIP-01 replaceable rule). Only that event counts: if it fails
step 3, the author is out, even when an older advert would pass.

## 3. Keep

Checks run in this order; the first failure is the reason (`rejected` in the
vectors):

| # | Reason | Keep only if |
|---|---|---|
| 1 | `kind` | `kind` is 37195 |
| 2 | `d` | the first `d` tag's value is `fips-overlay-v1` |
| 3 | `self` | the author is not this phone's own node key |
| 4 | `expiration` | the first `expiration` tag is all ASCII digits and its value > now (unix s). Any length, leading zeros allowed: compare the number, not the digit count (19 zeros = 0 = out). Missing = out |
| 5 | `protocol` | the first `protocol` tag's value is exactly `fips-overlay-v1` (so `-next` and missing are out) |
| 6 | `content` | `content` parses as a JSON object with `identifier` = `"fips-overlay-v1"`, `version` a JSON number equal to 1 (a string `"1"` is out), and `endpoints` an array |
| 7 | `no_public_udp` | at least one endpoint has `transport` = `"udp"` and a public `addr` (below) |

A public `addr` is exactly `a.b.c.d:port`:

- four decimal octets 0–255, no leading zeros, no spaces;
- port 1–65535, decimal, no leading zeros;
- the address is in none of: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
  `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.2.0/24`,
  `192.168.0.0/16`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`,
  `240.0.0.0/4`.

So hostnames, IPv6, `nat`, and TCP-only adverts are out: a phone has a UDP
transport only, and an IPv4 literal is what both carrier and home networks
can reach.

## 4. Rank

```text
score = SHA-256( UTF-8 "fips-meet/1" || 32-byte x-only public key )
```

Order the kept authors by `score`, lowest first (byte-wise). The salt is a
constant, not the phone's key, so every phone gets the same order from the
same set.

## 5. Dial

`tries` = the order without the authors on the skip list, at most **6**.
Dial them in order as configured peers with `via_nostr: true` (the address
comes from the advert at dial time), 5 s each, until **2** links are up
(`picks` in the vectors = the first 2 tries). A try that fails goes on the
skip list for 10 min.

Run meet/1 again on start, when both links are lost, and on a network
change. Links that are still up are kept; working links are never
reshuffled.

## 6. Why this lands both phones on the same node

Same relays, same filter, same formula → both phones' first reachable pick
is the same node, and each also holds a second. If one phone can't reach
the top node, it skips it alone; the other phone's #2 is then usually its #1.
If they still end up on different nodes, they are on one FIPS mesh as long
as those nodes share a spanning tree, and the signer is found by the normal
lookup (more hops, still inside the test's bar).

## 7. Privacy

The meeting node is someone else's. It sees which two node keys talk, when
and how much, not what. Because every phone ranks the same way, all phones
using `meet/1` concentrate on the same top node. Fine for tests (Logen
97f7ad05); a release may restrict the set to an allow-list, still found from
adverts.

## Vectors

`vectors/meet.json` sets: eight good adverts; the same reversed (input order
never matters); filters (one advert per reason above, plus four that pass on
a second endpoint or just outside a blocked range); newest advert per author;
`created_at` tie; skip list; at most six tries; nothing usable. For each set
an implementation must reproduce `order`, `scores`, `tries`, `picks` and
`rejected` exactly.
