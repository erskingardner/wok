# Attack surface

This page lists every way input reaches Wok: the network listener, the Unix
socket, the files and commands an operator runs, and the relays Wok dials. For
each entry point it names who can send the input, the gate that decides
whether Wok serves it, and the work Wok does before that gate decides. Code
that runs before a gate is reachable by everyone the gate would refuse.

Tests keep the inventory tables in step with the code; see
[Keeping this page current](#keeping-this-page-current). Report a
vulnerability through [SECURITY.md](../SECURITY.md), not by editing this page.

## Using this page

When you add or change an entry point, update its row and ask three
questions:

- **Default configuration.** Is the code reachable with no settings at all
  (the [`default`](#profiles) profile), or with a shipped preset (`marmot`)?
  If no default feature needs it, put it behind a setting that is off by
  default.
- **Work before the gate.** What runs before the gate decides? Parsing,
  decoding, signature verification and allocation all belong after the
  cheapest check that can refuse the request.
- **Setting combinations.** Can another setting make this gate fail open or
  be ignored, without an error at load or a warning? Refuse such a
  combination when the configuration loads, or warn about it there and in
  `wok doctor`, and add the setting to the
  [combinations test](#setting-combinations).

## Who can reach Wok

| Party | Who | Gate |
| --- | --- | --- |
| anonymous | Any client that can connect to `relay.bind` and `relay.port` | Per-address connection budget; NIP-86 IP blocks |
| authenticated | A client that completed NIP-42 AUTH on its connection, since a reload last made AUTH unusable | `relay.auth.enabled` and `relay.auth.service_url` |
| member | A client authenticated as a pubkey that is NIP-86 allowlisted, holds a role, or is in `admin.pubkeys`, and is not banned | `relay.auth.read_policy` and `write_policy` set to `members` |
| manager | A NIP-98 signer holding the NIP-86 `admin` or `moderator` [role](nip86.md#management-levels) | `admin.enabled` |
| admin | A NIP-98 signer listed in `admin.pubkeys` | `admin.enabled` |
| local peer | A process that can connect to `relay.unix.path` | `relay.unix.enabled`, the socket's file mode, `relay.unix.auth_uids` and `auth_gids` |
| metrics scraper | Whatever can reach `observability.metrics_listen` | The address the operator binds it to |
| operator | Whoever writes the config file, runs `wok` commands, or sets the write-policy plugin | Filesystem permissions |
| remote relay | A relay that `wok sync`, `router`, `upload` or `download` dials | The operator chose its URL |

Unix-socket peers have no network address, so no per-address or
per-connection budget applies to them. The per-author EVENT budget still
does. The relay at startup, and `wok doctor` in its `unix-access` check,
warn when the socket's mode lets every local user connect and
`auth_uids` and `auth_gids` are both empty.

## Deletion protection cost

NIP-D9 survivors under an author-vanish cutoff require signed-payload
verification until that author's bounded sweep pass finishes, and again after
reindex or a raised cutoff. These reads hash the stored primary bytes and, on
a miss in the 4096-entry cache, decompress, parse and verify the event's
signature. Queries exceeding that cache can repeat this cost while cleanup is
pending; query-work limits bound the number of events, not their cryptographic
cost. After the author pass finishes, reads use its persisted progress and
matching stored PackedEvent in the same snapshot instead, without touching
the payload. Recipient-vanish checks still apply independently. If a sweep
retains an unreadable record, its persisted incomplete-verification flag
prevents this shortcut; healthy records for that author continue to use the
verified-payload path until repair and reindex.

A kind-5 request checks each unique same-author `e` target for NIP-D9
`no_delete` protection. To avoid stalling the single writer or thrashing the
4096-entry verification cache, `events.max_deletion_targets` (256 by default)
caps the number of `e` and `a` target tags in one kind-5 request before parsing
or signature verification, duplicate `e` tags within a request are deduplicated,
and the parallel ingester threads pre-warm the shared verification cache on
their read snapshot before handing the event to the writer. The writer still
performs the authoritative check inside its write transaction (a fast cache hit
for pre-warmed targets, falling back to verification only for targets inserted
concurrently or evicted under contention). Operators can adjust
`events.max_deletion_targets` independently of `events.max_num_tags` without
refusing large follow or mute lists. See [NIP support](nips.md) and
[configuration](config.md).

## Network listener

Every request on the listener passes these steps before Wok looks at its path:

1. Hyper reads the request head, within `relay.handshake_timeout_secs`.
2. With `relay.real_ip_header` set, the client's address is that header's
   last entry, across all of its lines: the one the proxy in front of Wok
   wrote. An entry may carry a port. In `Forwarded`, read as RFC 7239, it
   is the last element's `for`, and that element is found from the right,
   so nothing a client sends ahead of it, an unterminated quoted string
   included, moves it. With `relay.trusted_proxies` set, a connection from
   outside its ranges keeps its own address and its header is not read; on
   one from inside them, Wok skips each entry inside them from the end and
   the first address outside them is the client's, or the first entry when
   all are inside. An entry where the client's should be that names no IP
   address leaves the connecting address and is counted in
   `wok_real_ip_header_unparsed_total`; no header leaves it too.
3. An address blocked with NIP-86 `blockip` gets 429, and so does one whose
   per-address connection budget (`relay.abuse.connection_*`) is spent. A
   `blockip` also closes the WebSocket connections already open from that
   address when it commits.

Wok does not check the method on the public paths: every method gets the same
answer, except `OPTIONS`, which gets the CORS preflight (204), and a `POST` to
`/` with `Content-Type: application/nostr+json+rpc`, which goes to the
[management API](#management-api). Any other path gets 404, and so does a
WebSocket upgrade on any path but `/`.

| Path | Party | Gate | What runs |
| --- | --- | --- | --- |
| `/` | anonymous | none | A WebSocket upgrade starts a [message](#messages) connection, unless its address already holds `relay.abuse.max_connections_per_address` connections open or total open network connections already hold `relay.abuse.max_connections`, which gets 429. A `POST` with `Content-Type: application/nostr+json+rpc` goes to the [management API](#management-api). Anything else gets the NIP-11 document when `Accept` names `application/nostr+json`, and the landing page otherwise. |
| `/metrics` | anonymous | `observability.metrics_enabled` and no `observability.metrics_listen` | Prometheus metrics, with `Access-Control-Allow-Origin: *`. With `metrics_listen` set they move to the [metrics listener](#metrics-listener). See [observability](observability.md). |
| `/.well-known/nodeinfo` | anonymous | `relay.nodeinfo_enabled` and `relay.auth.service_url` or `admin.public_url` | NodeInfo discovery. The link is `/nodeinfo/2.1` on the origin of `relay.auth.service_url`, or else `admin.public_url`, never the request's `Host` header. |
| `/nodeinfo/2.1` | anonymous | `relay.nodeinfo_enabled` | The NodeInfo document. |
| `/favicon.ico` | anonymous | none | A fixed empty icon. |
| `/admin`, `/admin/` | anonymous | `admin.enabled` | `GET` returns the signed-out [dashboard](admin-dashboard.md) shell, which holds no relay data. Other methods get 404. |
| `/admin/api/*` | admin | `admin.enabled` | Every method and path under the prefix checks its NIP-98 `Authorization: Nostr` header before reading the body: it decodes the header and parses its event strictly; checks its kind, empty content, time window and `u` and `method` tags; checks that the signer it names is in `admin.pubkeys`; and verifies the event and its signature. A request that fails any of these is refused without its body being read. A signer not in the list and a bad signature get the same 401, so the reply does not tell a forged event which keys are admins. Its timing could: a signer not in the list is refused before the signature is verified, one verification sooner than a forgery naming an admin, which enough samples could measure. Checking the signer first is deliberate, so a stranger costs no verification. It then reads the body (at most 64 KiB), checks the time window again and the `payload` tag when the request has a body, and claims the event in the replay cache. Only then does it route, to `GET /admin/api/overview`, `PUT /admin/api/config` (which also needs `admin.allow_config_writes`), or `POST /admin/api/backup` (which requires an empty body and a file-configured `database.backup_dir`, and never accepts a caller-supplied path). |

## Metrics listener

With `observability.metrics_listen` set, Wok binds a second listener at that
address when it starts, and warns when the address is reachable beyond
loopback and private networks. It is meant for a private address, so it sends
no CORS headers. Hyper reads the request head within
`relay.handshake_timeout_secs`. Like the relay listener, every request then
passes NIP-86 IP blocks and the per-address connection budget, keyed on the
connecting address, and any path or method but these gets 404.

| Path | Party | Gate | What runs |
| --- | --- | --- | --- |
| `/metrics` | metrics scraper | `observability.metrics_enabled` | `GET` returns the Prometheus metrics; 404 while metrics are off, which a reload can change. |

## Messages

WebSocket and Unix-socket connections carry the same client messages to the
same ingester. Before Wok reads a message's verb:

- **WebSocket:** Wok's own RFC 6455 codec decodes the frames and, when the
  client negotiated permessage-deflate (`relay.compression_enabled`), inflates
  the message, up to `relay.max_websocket_payload_size`. Past half that size
  plus 64 KiB, a message may inflate to at most 32 times its compressed
  size; one past its limit is refused before more of it is inflated. A text
  message that is not UTF-8 once whole and inflated closes the connection
  with 1007 before the relay sees it, and a frame or message the codec
  refuses, such as a Close frame whose body is invalid, closes it with its
  RFC 6455 status code (1002, 1007 or 1009) and logs why.
  `relay.frame_read_timeout_secs` is the
  longest gap between reads while part of a frame or message is buffered,
  and `relay.message_read_timeout_secs` the longest a message or control
  frame may take from its first byte to its last; a pause while the relay
  does not read, because the connection's hold is full, counts against
  neither.
- **Unix socket:** the peer check runs once, when the connection is accepted
  and before any frame is read. Each frame's four-byte length is checked
  against `relay.unix.max_frame_bytes` before its body is read.
- A connection's messages wait for the ingester in a queue it shares with
  other connections. Each connection may have at most the largest message a
  transport accepts there, in bytes, and at most 64 messages, not yet
  handled. The next one is held until there is room and a slot, and the
  transport stops reading once its hold is full, while it keeps writing to
  the client. A WebSocket read is decoded about a maximum message at a time,
  the rest left compressed until the hold has room.
- The whole message is parsed as strict JSON. A malformed message spends the
  invalid-message budget (`relay.abuse.invalid_*`). A message that is exactly
  `"\n"` is a keepalive and does nothing.

| Message | Party | Gate | Checks, in order |
| --- | --- | --- | --- |
| `EVENT` | anonymous | none | Per-address EVENT budget; by the kind the event states, an AUTH event (22242) is refused, and so is a kind `relay.auth.accepted_kinds` (kind 62 is exempt while NIP-62 is on) or the NIP-86 kind policy does not allow, a NIP-62 vanish request while NIP-62 is off or whose `relay` tags do not name this relay, and, while AUTH is unusable, a recipient-only or authenticated kind, which nobody could read (kind 62 is exempt whatever its class); NIP-13 proof of work, counted from the id the event states, which a vanish request those gates let through does not need; on kind-5 deletion requests, `events.max_deletion_targets` (counting `e` and `a` tags); event parse, with the tag limits and hex decoding of the id, pubkey and `e` and `p` tags, and normalizing its JSON, all before the event size limit, so a message at the transport limit pays for that work; timestamp window; id and signature verification; event-id ban, author ban and `relay.auth.write_policy`; the per-author budget, charged to the connection's first AUTHed identity when another key signed the event; a repost may not embed a protected event; NIP-70 protected events and `relay.auth.owner_only_kinds` need the author's AUTH; an event already stored is answered `duplicate:` and goes no further. The writer then runs the write-policy plugin; only an event it accepts is checked again against stored vanish requests, the bans, the kind policy, `accepted_kinds`, the write policy, while AUTH is unusable the recipient-only and authenticated kinds, and the author's AUTH that NIP-70 protected events and `owner_only_kinds` need, before it stores or broadcasts it, then against the storage quotas. A vanish request skips the author ban, the write policy, the plugin, the NIP-70 and owner-only checks, the stored vanish markers, proof of work and both storage quotas, but not the event-id ban, the kind policy, the per-author budget or the disk reserve; when the rest of a writer batch is over the global quota, the batch's vanish requests are written on their own. The author ban and the write policy wait for the signature, so an unsigned event cannot ask whether a key is a member or banned. Storing an event updates each negentropy tree it matches, with NIP-77 on or off (see [Trees while NIP-77 is off](mesh-and-maintenance.md#trees-while-nip-77-is-off)). |
| `AUTH` | anonymous | `relay.auth.enabled` and `relay.auth.service_url` | Per-address EVENT budget; the gate; the connection must hold a challenge; kind 22242, this connection's `challenge` and the relay's `relay` tag, as the event states them; event parse and signature verification. |
| `REQ` | anonymous | none | The connection's REQ budget, which is larger once authenticated, then the address's REQ backstop (see [rates](config.md#rates)); a connection over its own budget does not spend the backstop; subscription id; `relay.auth.read_policy`; filter count and bytes; subscriptions and filter bytes per connection; a NIP-50 `search` filter while `relay.search_enabled` is off, or while more than 100,000 events wait for the search index (`error: search index is building`); filter parse and validation (`relay.filter_validation`); query-work estimate; AUTH when every filter asks only for restricted [read classes](config.md#read-classes). Each matching event is then checked against the read classes before it is sent. |
| `COUNT` | anonymous | `relay.max_filter_limit_count` above 0 | The gate first, before the COUNT budgets; then as `REQ`, with the COUNT budgets and without the subscription cap, and a COUNT that may count restricted kinds must name only what the connection may read. A COUNT meets `relay.max_subs_per_connection` once its filters are parsed and priced, as the most queries a connection may have waiting for a scan slot. |
| `CLOSE` | anonymous | none | A valid `CLOSE` is never budgeted; one with an invalid id spends the invalid-message budget. |
| `NEG-OPEN` | anonymous | `relay.negentropy_enabled` | The REQ budgets, as for `REQ`; subscription id; the gate; `relay.auth.read_policy`; payload size; filter bytes (`relay.max_req_filter_size`); a `search` filter while `relay.search_enabled` is off, or while the search index is building, as for `REQ`; filter parse and validation; query-work estimate, which counts index seeks and not rows, because a sync is meant to move many events, up to all the relay holds (see [Sync](config.md#sync)); AUTH for restricted kinds; hex decoding of the payload. The negentropy worker then checks the connection's sessions' filter bytes (`relay.max_filter_bytes_per_connection`), the read policy again, sessions per connection and the sync memory budgets, reserved for the whole view before its scan. The view is at most `relay.max_sync_events`, and the connection's scans at once at most `relay.abuse.max_concurrent_historical_queries`. |
| `NEG-MSG` | anonymous | `relay.negentropy_enabled` | The connection's NEG-MSG budget, then the address's REQ backstop; subscription id; the gate; payload size and hex decoding; the session lookup. The negentropy worker then refuses one sent before the reply to the session's last message, and stops a reply's lookups at a budget of storage work. |
| `NEG-CLOSE` | anonymous | `relay.negentropy_enabled` | The gate first. It has no budget: the negentropy worker handles a run of them as one removal each, before the snapshot it takes for other messages. |

Wok accepts one cost of NIP-62 by choice. Anyone can store a vanish request
that targets the relay, one per fresh key, even where the relay restricts who
may publish (`relay.auth.write_policy` `authenticated` or `members`),
requires proof of work (`relay.abuse.min_pow_difficulty`), or is full
(`relay.abuse.max_stored_events`), which the request then exceeds. Each key
has one vanish marker, which a later request only moves forward, but every
request is kept as an event of up to `events.max_event_size`: kind 5 cannot
delete it, and the sweep does not. On a connection that has not
authenticated, each new key gets a new per-author EVENT budget, and vanish
requests are exempt from both storage quotas, so they are limited only by
the per-address EVENT budget (which a Unix connection skips), the per-author
EVENT budget for repeated requests from one key, and the disk reserve
(`database.min_free_disk_bytes`). Wok keeps the disk reserve for vanish
requests: it bounds storage once the quotas do not, and leaves room for the
sweep that deletes what a request names. NIP-62 requires a relay to honor a
vanish request that targets it, on a relay that restricts who can post
whatever the user's status, and storing the request keeps its vanish marker
across `wok import` and sync, which learn of a vanish only from the request
itself. An operator who means to refuse vanish requests still can, with
`relay.nip62.enabled = false`, a NIP-86 `disallowkind` of 62, an event-id
ban or a blocked address.

A vanish marker costs the writer one pass over the key's events and the
events that `p`-tag it, which anyone can add to. Each maintenance
transaction, every 2 seconds, examines at most
`relay.nip62.deletion_batch_size` index entries and visits as many markers.
A pass resumes where it stopped and runs once, so tagging a vanished key
costs the writer one index entry and one event read per event, not one per
tick.

## Management API

NIP-86 requests are a `POST` to `/` with
`Content-Type: application/nostr+json+rpc`. They get 404 unless
`admin.enabled` is set. Before reading the body, Wok checks the NIP-98
`Authorization: Nostr` header as the dashboard API does, with a required
`payload` tag and the `u` tag compared with `admin.public_url`, and refuses a
request that fails. In place of `admin.pubkeys`, the signer the event names
must hold a management level, checked before the signature is verified; a
signer with none and a bad signature get the same 401, though, as on the
dashboard API, the first is answered one verification sooner, and neither
claims a replay slot. Wok then reads the body (at most 64 KiB), checks the time window
and the signer's level again and the body against the `payload` tag, and
parses it. The body
must name a `method` and a `params` array, refuses a method that is not in
its method table or is above the signer's level, and only then reads the
method's parameters.
[nip86.md](nip86.md#supported-methods) lists every method with the level it
needs. With `relay.auth.accepted_kinds` set, the kind-policy methods work
under that ceiling: `allowkind` cannot make the relay accept a kind the file
does not list.

## Operator inputs

| Input | Read by | Notes |
| --- | --- | --- |
| Config file | `wok relay` and the other commands | Strict TOML. `wok relay` checks the file every second and reloads `Live` settings; a file that fails to parse keeps the running configuration. Without a file at the `--config` path, `wok relay` and the database commands run on the built-in defaults with a warning. |
| Write-policy plugin | The writer | `relay.write_policy_plugin` runs through `sh -c`; event JSON goes to its standard input. See [write-policy plugins](production-deployment.md#write-policy-plugins). |
| Dashboard configuration writes | `PUT /admin/api/config` | Admin only, with `admin.allow_config_writes`. Admin credentials, proxy trust, the access settings (shown read-only), plugin paths and restart-only settings stay file-only; see [config.md](config.md#reload-and-dashboard-boundaries). |
| Management state | NIP-86 | Bans, allow lists, roles, kind policy and IP blocks are stored in the database and apply at once. The relay-info methods edit the config file like a dashboard write. |

### Commands

| Command | Reads | Notes |
| --- | --- | --- |
| `wok relay` | Config file, the network, the Unix socket | Everything on this page. |
| `wok info` | Database | |
| `wok storage-backend` | Runtime identity | Prints the sole RocksDB layout identity without reading config or opening a database. |
| `wok backup` | Configured database | Creates a native RocksDB checkpoint in a new directory without replacing a path. Requires the exclusive process lock; stop the relay first. |
| `wok migrate strfry` | strfry LMDB environment and config | Reads the strfry source through registered read-only LMDB FFI and creates RocksDB directly; no writable LMDB intermediate. Parses its HOCON-subset config. Verifies each event's id and signature against its stored payload, that the payload names the packed record's id, pubkey, kind and created_at, and that the packed tags, address, first recipient and expiration come from the payload; an event that does not verify refuses the migration (see [Events that do not verify](migration-from-strfry.md#events-that-do-not-verify)). Runs `lsof` to check that no process has the database open. Writes only a new directory. |
| `wok migrate rocksdb` | Explicit Wok LMDB v4/v5 source and new output paths | Copying requires `--confirm-relay-stopped`. A registered read-only LMDB snapshot preserves all logical tables and exact primary/payload bytes. Bounded conversion verifies the target before publishing without replacement; failures retain staging. Does not load service config. See [offline migration](migration-to-rocksdb.md). |
| `wok config show` | Config file | |
| `wok config minimize` | Config file | Rewrites the file and keeps the original as `<file>.bak`. |
| `wok doctor` | Config file, database, runtime paths | |
| `wok reindex` | Database | Needs `--confirm-relay-stopped`; keeps the original as a sibling backup. |
| `wok import` | JSONL events on standard input | Verifies ids and signatures unless `--no-verify`. |
| `wok export` | Database | Writes JSONL to standard output. |
| `wok scan` | Filter argument, database | |
| `wok event` | Database | |
| `wok delete` | Filter argument, database | |
| `wok purge-superseded` | Database | |
| `wok monitor` | Lines on standard input, database | Each line is bounded by `events.max_event_size`. |
| `wok dict stats` | Filter argument, database | |
| `wok dict train` | Filter argument, database | |
| `wok dict compress` | Filter argument, database | |
| `wok dict decompress` | Filter argument, database | |
| `wok negentropy list` | Database | |
| `wok negentropy add` | Filter argument, database | |
| `wok negentropy build` | Database | |
| `wok integrity` | Database | |
| `wok rocksdb-check` | RocksDB database | Offline read-only physical audit of exact primary/payload bytes, signatures, author postings/frontiers and table counts; not a full semantic audit of every other derived index. |
| `wok sync` | A remote relay | Parses its NIP-77 messages; verifies each downloaded event before storing it. |
| `wok upload` | JSONL events on standard input, a remote relay | Sends each line that is event JSON to the URL and matches the relay's OKs to them by id. Exits nonzero if it skipped a line, the relay refused an event, or the connection closed with acknowledgments outstanding. |
| `wok download` | A remote relay | Checks each event as `wok import` does, ids and signatures unless `--no-verify`, and skips and reports those that fail. Exits nonzero if it skipped any, the connection closed before EOSE, the relay refused the REQ (CLOSED, or a refusal NOTICE before any event), or `--timeout` seconds passed without the WebSocket handshake, an event or EOSE. |
| `wok router` | Router config file, every relay it names | Verifies each downloaded event before storing it. Reloads the router config when it changes. |

Outbound commands dial whatever URL they are given, including loopback and
private addresses; see [outbound connections](mesh-and-maintenance.md#outbound-connections).

## Profiles

The attack-surface tests start relays from a set of configuration files in
[`crates/wok-compat/tests/profiles/`](../crates/wok-compat/tests/profiles/).
Each one is a native TOML file, loaded like any other, and stands for one way
of running Wok. A test only points it at a temporary database and port.

| Profile | Stands for |
| --- | --- |
| `default` | No settings: what a relay runs before its operator configures it. AUTH is unusable, and the dashboard, NIP-86 and the Unix socket are off. |
| `public` | A public relay configured as [wok.toml](wok.toml) asks: AUTH works, so DMs and gift wraps reach their recipients. |
| `marmot` | The `marmot` preset, as a Marmot app's default relay runs it: `relay.auth.accepted_kinds` limits it to the kinds MDK publishes, every filter must be scoped, COUNT and compression are off, and writes stay open. |
| `gated` | A members-only relay: `relay.auth.read_policy` and `write_policy` set to `members`, AUTH, the dashboard and NIP-86. |
| `minimal` | Every optional capability off: negentropy, COUNT, NIP-91, NIP-50 search, NIP-62, AUTH and compression. |
| `proxied` | Behind a reverse proxy that passes the client's address in `X-Real-IP`. |
| `unix` | The Unix socket on, limited to one UID. |
| `monitored` | A public relay scraped by Prometheus on a private address: metrics on, on a listener of their own. |

A test checks that each profile still has the properties in this table, so a
change of default cannot quietly make a profile stand for something else.
`minimal` must turn off every capability that some setting can turn off.

## Golden transcripts

`wok-compat` `tests/golden_transcripts.rs` sends one fixed script to a relay
of every profile:
- events that are accepted, duplicated, forged, mistimed or refused by a
  gate, and REQs, COUNTs and NEG-* messages that are served or refused;
- malformed messages, and AUTH with right and wrong challenges and
  signatures;
- HTTP requests for NIP-11, the landing page, `OPTIONS /`, `/metrics`, the
  NodeInfo paths and `/admin`; the dashboard API and NIP-86 unsigned, signed by a stranger and
  forged; and `/metrics` on the metrics listener when the profile has one.

It saves what the relay answers in `tests/transcripts/<profile>.txt`. Ids,
keys and signatures are numbered in order of first appearance, timestamps are
offsets, and the AUTH challenge and the NIP-11 `version` are placeholders, so a
transcript is the same on every run. HTML pages and the Prometheus text are
recorded by status and content type only, so a change to those bodies, or to
a path the script does not request, does not show here.

A change that moves a check, such as refusing a request before its signature
is verified, changes some answers. Rerun the test with
`WOK_BLESS_TRANSCRIPTS=1` and review the diff of `tests/transcripts/` in the
pull request: lines that change should be the requests the change is meant to
refuse differently, and nothing in the `default` or `public` transcripts
should change unless that is the point of the change.

## Reachability

`scripts/attack-surface-reach.py` measures which relay functions each kind of
caller reaches. It builds the `wok-compat` `tests/reachability.rs` probe with
coverage instrumentation and runs its phases against a relay of every
profile, each phase in a process of its own:

- **startup** starts the relay, and its Unix socket when the profile
  enables it, and stops it;
- **anonymous** sends what a client that never authenticates can: every
  message verb, well formed and malformed, every method on each path of the
  listeners, and NIP-98 requests unsigned, signed by a stranger, and forged
  in a stranger's name and in an admin's; and it connects to the Unix socket
  as a peer the socket refuses;
- **authenticated** authenticates with NIP-42 and sends what AUTH unlocks;
- **admin** calls the dashboard API and every NIP-86 method as an admin,
  then gives the database watcher a second to see their changes and start a
  read of the database;
- **local** sends the anonymous messages over the Unix socket as a peer it
  admits.

A phase the profile closes, such as admin without `admin.enabled`, sends
nothing. Each phase hangs up its connections and waits until the relay has
queued their teardown before it stops the relay, so a connection's teardown
is counted in the phase that opened it. The probe shares its process with
the relay, so it signs events, frames Unix messages and builds its NIP-77
message without the relay's crates: every function counted is one the relay
ran. Its relays run without the maintenance timer, which every two seconds
has the writer delete expired events and sweep the events of authors who
vanished (NIP-62). No caller sends that tick, and whether the first one lands
inside a phase depends on how long the phase takes on the runner, so the
admin phase, with its wait of a second, would count it on a slow run and not
on a fast one. Code that maintenance shares with a request is still counted
in the phase whose request runs it.

From each run it keeps the functions of the relay crates (`wok-relay`,
`wok-ws`, `wok-unix`, `wok-event`, `wok-query`, `wok-negentropy` and
`wok-db`) that ran at least once. The anonymous set is what an
unauthenticated client reaches beyond startup, the authenticated set is what
AUTH adds to that, the admin set is what an admin's requests add to that,
and the local set is what an admitted Unix peer adds to that.
`crates/wok-compat/tests/reachability/<profile>.txt` lists each set by
function name, with its size in the phase's heading. A closure is named by
the function that holds it, without its number.

```bash
scripts/attack-surface-reach.py            # print the sizes and what changed
scripts/attack-surface-reach.py --check    # fail on a function newly reached
scripts/attack-surface-reach.py --bless    # rewrite the baseline
```

It needs `cargo-llvm-cov`, `rustfilt` and the `llvm-tools-preview` rustup
component. CI runs `--check` (`.github/workflows/reachability.yml`) on every
pull request and push to master that changes a crate, the script or the
toolchain. Run it locally too on a change that adds a path, a message or a
setting, or moves a check, so a baseline rewrite lands in the same pull
request. A function the anonymous phase newly reaches is code an
unauthenticated client can now run: it belongs after the cheapest check that
can refuse the request, or the baseline is rewritten with the reason in the
pull request. A phase whose baseline lists functions and that now reaches none
also fails, and so does a profile with no baseline. An emptied phase is
intended when the profile now closes that caller, since the probe skips a
closed caller, or when what that caller added was removed or now runs for
anonymous callers: rewrite the baseline with the reason. When the caller is
still open and the probe did not send, the probe is broken. A function no
longer reached is listed but does not fail. The baselines are blessed on
macOS. On Linux, where CI runs, each profile's anonymous phase lists
`wok_db::env::statvfs_u64::<u32>` as no longer reached: that copy exists only
where `f_bavail` is a `u32`. Bless on macOS, or the Linux rewrite drops that
line and the next `--check` on macOS fails. Some functions run on some runs
and not others, such as a query path that depends on timing, so `--bless`
keeps the union of three runs, and the database watcher, which runs on a
timer, is left out.

## Setting combinations

`wok-compat` `tests/setting_combinations.rs` turns on each security setting
in its `SETTINGS` list over the `public` profile, alone and with each other
setting of a different key, and sends every combination the
[golden transcript](#golden-transcripts) script, with the same events in
every run. A reply refuses its step when it carries a refusal (an `OK` that is
false, a `CLOSED`, `NEG-ERR` or `NOTICE`, or an HTTP status of 400 or more)
and no data (no `EVENT`, `COUNT` or `NEG-MSG`). The test fails when:

- a step that one setting refuses for a reason of its own, where `public`
  serves it or refuses it differently, is served with another setting on;
- a step that each of two settings refuses is served with both on;
- a setting changes none of the script's answers other than what NIP-11
  advertises, so a setting that is advertised but not enforced, or that does
  nothing, is noticed.

`OPENS` lists, step by step, where the first rule or the second is meant not
to hold, and why; `UNPROBED` lists the settings the script cannot see, and
why. A combination Wok refuses to load or start is printed and does not fail:
refusing it is the safe outcome. Add a setting to `SETTINGS` when it restricts
or opens an entry point.

`OPENS` records that `relay.abuse.enabled = false` turns
`relay.abuse.min_pow_difficulty` off with the other abuse limits, as
[config.md](config.md) says, and as the relay warns at startup, on reload
and in `wok doctor`; that without AUTH, gift wraps and kind 30078
are refused, to write and to read, only because they are recipient-only and
owner-only, so emptying those lists serves them; and that
`observability.metrics_enabled` is what serves `/metrics` on the metrics
listener. Emptying `recipient_only_kinds` over `public` is the operator's
choice, which the relay warns about at startup and in `wok doctor`; the
`marmot` preset refuses to start with it.

## Keeping this page current

| Test | Fails when |
| --- | --- |
| `wok-compat` `tests/attack_surface.rs` | A path the listener answers, in any profile, has no row in [Network listener](#network-listener), or a row's path is unreachable while its gate is open, or reachable while it is closed. The same holds for the [metrics listener](#metrics-listener) in profiles that set one. Candidate paths are the tables' own, every path literal in `wok-ws`, and a few decoys. |
| `wok-compat` `tests/attack_surface.rs` | A verb that `ClientCommand::parse` accepts has no row in [Messages](#messages), or a row names a verb it rejects. |
| `wok-compat` `tests/attack_surface.rs` | A message whose [Messages](#messages) row names a gate is served while some profile closes that gate, or refused by it while the profile opens it. Each is sent as a valid message over a WebSocket, and only the gate's own refusal counts. |
| `wok-compat` `tests/attack_surface.rs` | A profile file is added, removed or loses one of its properties, or is missing from [Profiles](#profiles). |
| `wok-ws` `nip86` tests | A NIP-86 method is missing from the [nip86.md](nip86.md#supported-methods) table, or its level there differs from the code's. |
| `wok-cli` tests | A `wok` command has no row in [Commands](#commands), or a row names a command that does not exist. |
| `wok-compat` `tests/golden_transcripts.rs` | A profile's relay answers the script differently from its file in `tests/transcripts/`, or a transcript has no profile. |
| `scripts/attack-surface-reach.py --check`, in CI (`reachability.yml`) | A phase of the [reachability](#reachability) probe reaches a relay function that its profile's file in `tests/reachability/` does not list, a phase whose file lists functions reaches none, or a profile has no file. |
| `wok-compat` `tests/setting_combinations.rs` | With two settings on, a step that one refuses for a reason of its own, or that each refuses, is served, and `OPENS` does not list it; or a setting changes nothing but NIP-11 and is not in `UNPROBED`. |
