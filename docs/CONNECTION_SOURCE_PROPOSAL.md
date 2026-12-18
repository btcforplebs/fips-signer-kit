# Proposal: tell a served app where a connection came from

Status: **draft for discussion.** Nothing here is built. It should fit the
node-control API that is being planned upstream; the names below are
placeholders, and we will rename them to match that API.

## The setup (the FIPS way)

- One FIPS Node per device. The node picks its own peers and talks to the
  mesh. It holds the only mesh key on the device.
- Apps are clients of that node. They never run their own mesh stack, never
  pick peers and never hand the node relays.
- An app can *serve* a port on the mesh (a signer serves NIP-46, for
  example). When another device connects to that port, the node ends the
  mesh connection and splices it to the app over a local socket.

## The problem

When the node splices a mesh connection to the app, the app sees only the
local end: `127.0.0.1:<some port>` on iOS (loopback), or a socket pair on
Android. It cannot tell which device is on the other side.

So the app can only trust what is inside the stream. For a signer that is
the NIP-46 client key. If that client key is stolen (copied off a phone, or
out of a backup), it works **from any device on the mesh**, and the signer
can't tell the difference.

The node already knows the answer: the FIPS session handshake proved the far
node's key when the connection came in. It just has no way to tell the app.

## The ask

Add one command to the node-control API:

> *Which mesh address is behind this local connection?*

The app asks with something it can see on its own side of the splice. The
node answers with the far node's npub (proven by the session handshake), its
mesh address, and whether it came from the mesh or from an app on the same
device.

With that, a served app can bind a client key to a source on first use
("this client key comes from node X"), and refuse the same key from anywhere
else. That is the app's rule to make; the node only reports the fact.

The command is the **same on every carrier** that the control API uses:
the local socket / loopback session on iOS and desktop, Binder (or the share
hub) on Android, the Unix control socket on Linux.

## Proposed command

Request (sent by the app that serves the port, over its control session):

```json
{"op": "conn_source", "port": 4846, "from": 51234}
```

| Field | Meaning |
|---|---|
| `port` | the mesh port the app serves |
| `from` | what the app sees as the other end of the local socket: the loopback source port on iOS / desktop, or the share-hub connection id on Android |

Answer:

```json
{"op": "conn_source", "ok": "conn_source",
 "kind": "mesh", "npub": "npub1…", "addr": "fd…", "run": "<node run id>"}
```

```json
{"op": "conn_source", "ok": "conn_source",
 "kind": "local", "app": "<paired app id>", "run": "<node run id>"}
```

| Field | Meaning |
|---|---|
| `kind` | `mesh`: a connection from another node. `local`: an app on this device reached the port through the node (a hairpin), no mesh involved |
| `npub` | `mesh` only. The far node's npub, as proven by the FIPS session handshake |
| `addr` | `mesh` only. The far node's mesh address |
| `app` | `local` only. The id of the paired app that opened the connection, as the node knows it (its app key) |
| `run` | the node's run id. An answer is good only for this run |

Errors, in the API's usual error shape:

| Error | When |
|---|---|
| `not_found` | no **open** spliced connection to `port` from `from` |
| `not_permitted` | the caller does not serve `port` |
| `unsupported` | the node can't tell (an older node) |

### Rules

1. **Only the app serving the port may ask**, and only about its own port.
   Any other caller gets `not_permitted`, so the command can't be used to
   watch who talks to whom.
2. **Only open connections.** The node keys the answer by (served port,
   local `from`) and answers only while that splice is open. A closed
   splice's port may be reused by the OS, so it is forgotten at close.
3. **The node never guesses.** If the far side's key was not proven by a
   session handshake, the answer is `not_found`, never a best guess.
4. **No change to the data stream.** The spliced bytes stay exactly the
   app's protocol. (A header line in the stream would also work, but it
   changes every served protocol; a lookup doesn't.)

## API shape in the client libraries

Placeholders; they would follow whatever the upstream control API names
its calls.

### Swift

```swift
public struct ConnectionSource: Sendable, Equatable {
    public enum Kind: String, Sendable { case mesh, local }
    public let kind: Kind
    /// mesh: the far node's npub, proven by the FIPS session handshake.
    public let npub: String?
    /// mesh: the far node's mesh address.
    public let address: String?
    /// local: the paired app that opened the connection on this device.
    public let app: String?
    /// The node run this answer belongs to.
    public let run: String
}

public protocol NodeControl {
    /// Who is behind the local connection the node spliced to `port`.
    /// `from` is the other end as this app sees it (the loopback source port).
    /// Throws `NodeControlError.notFound`, `.notPermitted` or `.unsupported`.
    func connectionSource(port: UInt16, from: UInt16) async throws -> ConnectionSource
}
```

### Kotlin

```kotlin
data class ConnectionSource(
    val kind: Kind,
    /** mesh: the far node's npub, proven by the FIPS session handshake. */
    val npub: String?,
    /** mesh: the far node's mesh address. */
    val address: String?,
    /** local: the paired app that opened the connection on this device. */
    val app: String?,
    /** The node run this answer belongs to. */
    val run: String,
) {
    enum class Kind { MESH, LOCAL }
}

interface NodeControl {
    /**
     * Who is behind the local connection the node spliced to [port].
     * [from] is the other end as this app sees it (the loopback source port,
     * or the share-hub connection id).
     * @throws NodeControlException NotFound, NotPermitted or Unsupported.
     */
    suspend fun connectionSource(port: Int, from: Long): ConnectionSource
}
```

## How a signer would use it

1. A connection comes in on the served port. The signer reads `from` off its
   accepted socket and calls `connectionSource(port, from)`.
2. On the first good NIP-46 `connect` from a client key, the signer stores
   the pair (client key, source): the far npub for `mesh`, the app id for
   `local`.
3. Later, the same client key from any other source gets no answer.
4. If the call fails (`unsupported`, `not_found`), the signer treats the
   connection as unbound and refuses requests that need a bound source.
   It never falls back to trusting the client key alone.

## Open questions

- Is a lookup by local port the right handle on every carrier, or should the
  node hand the app a connection id up front (in the accept itself)?
- Should `local` answers carry the app key, or only an opaque id that stays
  stable for that app?
- Should the node also push the source on accept (a `subscribe` event),
  so the app doesn't need a round trip per connection?
