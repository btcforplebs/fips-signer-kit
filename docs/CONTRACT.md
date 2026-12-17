# The contract both libraries keep

The Kotlin library (`kotlin/`) and the Swift library (`Sources/FipsSignerKit`)
behave the same. This file is what "the same" means. The test vectors in
`vectors/` run in both test suites.

## 1. The link

A FIPS signer link is a NIP-46 bunker link that names a FIPS node instead of
a relay:

```
bunker://<signer-hex>?fips=<node-npub>&fips_port=<port>&secret=<secret>
bunker://<signer-hex>?fips=<node-npub>&fips_addr=<ip:port>[&fips_addr=…]   (older form, port 80)
```

| Part | Rule |
|---|---|
| scheme | `bunker://` or `bunker:`; leading and trailing spaces are trimmed |
| signer | 64 hex characters, lower-cased on read |
| keys | case-insensitive and percent-decoded before they are compared (`%66ips` is `fips`) |
| `fips` | exactly one, a 63-character `npub1…` in the bech32 alphabet |
| `fips_port` | at most one; digits only, 1-65535. A port that is there but bad breaks the link. No port means 80. |
| `fips_addr` | at most 4. Each is a literal `a.b.c.d:port` in 10/8, 172.16/12, 192.168/16 or 100.64/10, or `[v6]:port` in fc00::/7, with no zone, no leading zeros and no names. One bad address breaks the link. |
| address or port | at least one of the two, or the link is broken |
| `secret` | optional, kept as written (decoded) |
| `relay` | ignored. The libraries have no relay code path. |
| bad escape | (`%zz`) breaks the link; never a crash |

Outcomes, each in `vectors/links.json`:

- **valid**: parse gives `signer`, `node`, `port`, `addrs`, `secret`.
- **broken**: the link names a FIPS key (`fips`, `fips_addr`, `fips_port`,
  after decoding) but breaks a rule above. It is refused as a whole with a
  `BrokenLink` error (audit N6). Its `relay=` is never used.
- **not_fips**: not a FIPS bunker link at all (a relay bunker link,
  `nostrconnect://`, anything else). Parse returns null / throws `NotFips`.

`fips_addr` is parsed and checked, but neither library dials it in v1: the
signer is reached by its npub. It stays in the parser so an older link is
accepted, and so a hostile address breaks the link instead of being skipped.

## 2. The five calls

```
connect(link, clientKey, …)   -> FipsSigner     (sends NIP-46 "connect")
getPublicKey()                -> 64-hex user pubkey
signEvent(unsignedJson)       -> signed event JSON
nip44Encrypt(peerHex, text)   -> NIP-44 v2 payload
nip44Decrypt(peerHex, payload)-> text
close()
```

- `clientKey` is the app's own 32-byte NIP-46 client secret key, not the
  user's key. The library never stores it.
- `connect` sends `["connect", [<signer-hex>, <secret or "">]]` and accepts
  only `"ack"` or the secret echoed back (audit N3). After a good connect,
  `signer.savedLink` is the link **without** its secret, and that is what an
  app stores (audit N7).
- `getPublicKey` must answer 64 lower-case hex (audit N5).
- `signEvent` checks the answer: the event id is recomputed (NIP-01), the
  Schnorr signature verifies, `pubkey == getPublicKey()`, and `kind`,
  `content`, `tags` and `created_at` equal what was asked (a missing
  `created_at` in the request may be filled by the signer).

## 3. The wire

One WebSocket to the signer's door. On it, in order:

1. `["REQ", <sub>, {"kinds":[24133], "#p":[<client-pubkey>], "since": <now-10>}]`
2. `["EVENT", <request event>]`, kind 24133, signed by the client key,
   `p` tag = signer hex, content = NIP-44 v2 of
   `{"id": <id>, "method": <m>, "params": [...]}`.

Replies come back on **the same** socket (the door answers only the
connection that proved the client key). A reply is used only when all hold
(audit N4):

- it arrives as `["EVENT", <sub>, ev]` for our `sub`,
- `ev.kind == 24133` and `ev.pubkey == signer hex from the link`,
- `ev.id` is the NIP-01 hash and `ev.sig` verifies,
- a `p` tag names the client pubkey,
- `content` decrypts as NIP-44 v2 (NIP-04, a `?iv=` payload, is dropped
  unread),
- the JSON `id` is one we sent. Request ids are 128-bit random, 32 hex.

Anything else (`OK`, `EOSE`, `NOTICE`, a reply that fails a check) is
skipped, never an error by itself. `{"result":"auth_url"}` style answers are
skipped too (the signer is on the user's phone; there is no URL to open).

A reply with `error` set ends that call with `Refused(<error>)`.

## 4. Sizes (Q1, decided)

NIP-44 v2 carries at most 65,535 bytes of plaintext, and Amber's door takes
frames of at most 64 KiB. So before anything is sent:

- the request plaintext over 65,535 bytes, or
- the whole outgoing frame over 65,536 bytes

ends the call with `TooLarge(bytes, limit)` and the message
"This request is too large to send over FIPS (<n> bytes; the limit is <limit>).
Long follow lists and articles need NIP-44 v3, which is not supported yet."
Inbound frames over 131,072 bytes close the connection. There is no NIP-04
fallback.

The frame check is the one that bites. NIP-44 v2 pads plaintext above 32 KiB
in 8 KiB steps, and a padded 49,152 bytes is over 65,536 once base64-encoded
and wrapped in the kind 24133 event. So the real ceiling is about 40,960
bytes of NIP-46 request plaintext, and the unsigned event is JSON-escaped a
second time inside it. Measured against the fake door: a kind 3 with 530 bare
`["p", hex]` tags fits and 531 throws `TooLarge(66056, 65536)`; with a relay
hint on every tag, 374 fit. Docs must say "about 500 follows", never ~990.

## 5. Waiting

- The first answer may take long: the signer can be a locked phone waking
  up. `connect` waits up to `wait` (default 120 s). After 4 s with no answer
  it calls `onWaking` once, so the app can say "Waking your signer…".
- Every later call waits up to 60 s.
- A timeout is `Timeout`. The socket closing is `Unreachable`.

## 6. Errors

One sealed type per language, same cases:

| Case | When |
|---|---|
| `NotFips` | not a FIPS link |
| `BrokenLink(reason)` | names FIPS but breaks a rule |
| `NoMesh(reason)` | no way onto the mesh: no FIPS VPN and no built-in engine (Android), or FIPS Node is not running (Apple: `<npub>.fips` does not resolve) |
| `NoTree` | built-in engine: no public node answered within 20 s |
| `Unreachable(reason)` | the socket could not open, or closed |
| `Timeout` | no answer in time |
| `Refused(message)` | the signer answered with an error, or a bad `connect` answer |
| `BadReply(reason)` | an answer that fails a check in section 2 |
| `TooLarge(bytes, limit)` | section 4 |

## 7. Never logged

The loopback URL (its path is a token), the secret, plaintext, keys and
ciphertext. Logs may carry an 8-character prefix of a pubkey or npub.
