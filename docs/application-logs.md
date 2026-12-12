# Optional application logs

The WebUI exposes **Settings → Logs**. Recording is **off after every process
start**. Opening the page or connecting a viewer is read-only; only the explicit
**Start log recording** action enables collection. Regular stdout logging and
its configured `logLevel` are unchanged. Messages emitted before Start cannot
be recovered by this feature.

## Lifetime and storage

The C process owns an append-only RAM journal while recording. There are no
fixed history-row or total-byte quotas and no silent truncation of messages.
The journal is shared between viewers and survives reconstruction of the DNS
and HTTP runtime when settings are applied. It is not saved to configuration or
a file and does not survive a process exit.

Stop is global: it disables capture and frees the router's collected records.
A subsequent Start creates a new random recording-session ID. Repeating Start
while already running is idempotent and does not erase the current session.
A slow/disconnected viewer may not have received every record before Stop frees
it; only completely received records belong to its local history.

The browser keeps its own in-memory history independently of the server. Tab
changes, capture Stop, backend disconnection, and a new recording session do
not erase received entries. New sessions have a separator. Reconnection resumes
after the last complete `(session, id)` without duplicate records. Clear is
local and does not reset the resume cursor. Logout/account changes clear the
browser's sensitive history. Page reload/closure loses it; no localStorage or
IndexedDB is used for log data.

**Save application logs** exports all received entries, including those hidden
by filters, directly from browser memory. The raw bytes (newlines, NUL and
non-UTF-8 bytes included) are preserved; display-only escaping is not exported.
No backend request is needed, so saving works after the process has died.

The viewer colors `key=value` keys blue and IPv4/IPv6 addresses orange, using
the existing palette. Ordinary values keep the normal text color. Highlighting
does not change the message text, filters or exported bytes.

**Wrap log lines** switches long records to multiple visual lines instead of
horizontal scrolling. It is off by default and saved as the browser-local
`log_wrap` preference. Wrapped rows are measured for virtualization; the viewer
still renders only the visible range and retains its follow-latest behavior.
This preference does not change router configuration or split original records.

Optional diagnostic fields are omitted by their backend producers before the
record reaches stdout or the RAM journal. Routing messages include a profile
only when configured, and a configured interface only when present. Observer
messages include resolver metadata only when validated; absent netfilter.d
event metadata is omitted as well. Empty or whitespace-only optional strings
are absent, while actual names such as `unknown`, `null` and `undefined`, kernel
states, `0` and `false` remain data. The logger and WebUI do not remove arbitrary
fields from completed messages. Display, search and export therefore use the
same received record, including records from older daemon versions.

**Expand logs** fills the browser page with the existing panel. The rightmost
toolbar button restores its previous size; Escape also restores it when the
search field or another control has not already handled that key. The search,
received history and reading position remain in the same view. The transition
uses synchronized translations inside fixed overflow clips, with a smooth
start and stop over the same 240 ms. It does not animate clip paths, resize log
rows on each frame or scale their text. Reduced-motion preferences disable the
transition.

Unlimited retention is not unlimited physical memory: a long/noisy recording
can exhaust RAM. Allocation failures are counted and surfaced as `dropped`,
not concealed as successful delivery. Stop recording when diagnostics are done.
Messages still in the process/network at a crash cannot be guaranteed in the UI.

## API

All endpoints reuse the existing API authentication middleware.

- `GET /api/v1/logs/capture`: current state; never enables capture.
- `PUT /api/v1/logs/capture`: exactly `{"enabled":true}` or `{"enabled":false}`.
- `GET /api/v1/logs/stream`: a single authenticated SSE response, history then live.
  Reconnect with `?session=<32 lowercase hexadecimal digits>&after=<decimal ID>`.

`capture` events contain `enabled`, `session`, `through` and `dropped`. The last
two fields are decimal uint64 strings. `log` events contain `session`, decimal
`id`, byte `offset`, total byte `length`, numeric `level`, boolean `end`, and
base64 `data`. `ready` marks that the history through its fixed high-water ID
has been delivered; following events are live.

A transport fragment holds up to 12 KiB of original bytes, below the shared
64 KiB SSE-frame limit after encoding. This is a transport/work-size bound,
not a message-length or history limit. A large record spans fragments; clients
commit it only when complete and retry it after interruption. No entire-history
copy or per-viewer log queue is created on the router.

## Concurrency

The disabled capture path is one atomic revision read: no capture allocation,
mutex acquisition or notifications. Enabled producers copy owned records and
append under a mutex. Readers copy only the requested fragment while holding
that mutex; no borrowed pointer can outlive Stop. Generation checks reject a
producer that crosses Stop/Start while allocating.

Each viewer uses a coalesced nonblocking pipe notification to wake the HTTP
loop from logger/worker threads. Pipe bytes are wakeups, never log records.
HTTP watcher removal happens before the stream owner unsubscribes and closes
both pipe ends. Existing send-turn budgets, backpressure, heartbeat, stream
admission and authorization revalidation remain in effect. There is no polling
of the journal and no task allocation for every log line.

## Design provenance

The console layout, colors, filter and 16-pixel virtual rows are adapted from
Kirill (`shevernitskiy`), upstream commit
`MagiTrickle/MagiTrickle@4f94aa69daf726c6547105b2094bbd6aae55870c` (PR #33).
The old unauthenticated EventSource and component-owned history were replaced.
The full-message formatter incorporates the independent logging fix from PR #42.

## Validation

- `test_log_capture.c`: disabled fast path, full 128 KiB records and NUL,
  11,000 records without eviction, stop/start, allocation faults, notifications,
  concurrent producers and stop/start races.
- `test_application_log_stream.c`: read-only controls, input validation,
  complete replay, 140,000-byte messages, live data, resume and recording sessions.
- `application-log-history.test.ts`: fragment integrity/order, independent
  retention, resume/deduplication, multiple sessions, local Clear and exact export.
- `test_dns_pipeline.c`: response-local routing summaries, group/family/TTL
  isolation, failed addresses and retries, bounded chunks without lost addresses,
  owned diagnostic metadata and disabled-DEBUG behavior. Existing routing/cache
  equivalence assertions continue to exercise the unchanged matching pipeline.
- `test_routing_logs.c`: summaries of the selected priority groups after all
  writes, active family-specific routes, failed membership queries, separate
  configured-interface DEBUG records, and lossless address-list chunks.
- `application-logs.spec.ts`: real chunked HTTP fixture for opt-in operation,
  tab switching, disconnect/offline export, resume, wrapping and page expansion.
  It also checks rapid animation reversals, retained reading position, viewport
  resizing and reduced motion. This is not a substitute for router hardware
  testing or killing a deployed daemon.

No performance improvement is claimed without measurements.

## Diagnostic message semantics

TRACE preserves individual rtnetlink notifications; an RTM_NEWLINK record
is an **observation**, not proof that the interface transitioned between
states. Each record includes the interface index, administrative flag,
operational state and carrier when present, MTU, notification type and
kernel flags/change mask. No notification is suppressed or aggregated.
These additional fields are *observational only*; link, address, route and
recovery callbacks still run for every notification.

DEBUG DNS responses identify the queried name/type, upstream server, client,
response RCODE, transport, response size and elapsed time (milliseconds,
negative if unavailable). A normal NXDOMAIN is not a routing warning.
Successful per-set writes use DEBUG `routing set updated`, with a comma-separated
`addresses` field. Entries combine only when their group ID, address family,
record kind, domain, matched name, group name, configured interface/profile,
effective TTL and actual attempt count agree. The interface field is named
`configured_interface`: a write to one matching set does not establish which
group wins destination routing. Failed writes retain individual
`routing set update failed` records.

After every matching set has been updated, INFO `routing priority selected`
reports the highest-priority enabled set containing each answered address.
These records also combine matching addresses in `addresses`, while preserving
the group ID, family, record kind, domain, group name, priority, source, active
interface and profile. Selection uses read-only kernel membership, including
static prefixes and addresses learned from other names; the interface reflects
the last successfully reconciled route for that family. Failed membership
queries retain individual `routing priority unavailable` warnings and never
appear in a successful selection summary. These diagnostics describe managed
destination-group precedence, not a future packet's complete firewall path.

Different responses are never merged. Kernel writes and retries still happen
immediately in their existing order. DEBUG summaries flush before the INFO
selection phase, and remaining INFO summaries flush at the end of the response.

The diagnostic buffer holds at most 32 successful outcomes and 4096 bytes of
owned metadata. A full buffer emits a complete chunk and continues; unusually
long metadata is logged directly and intact. Large responses may therefore
produce several summary lines, without dropping addresses or truncating text.
When DEBUG is disabled, successful writes skip address formatting and diagnostic
copying. When INFO is disabled, selection queries are skipped as well. Routing,
cache updates and failure handling are unchanged.

The logger prefixes records with UTC milliseconds; SSE and the browser retain
and export the full original text. Omitting optional fields at the producer
shortens the stored record and the transmitted payload; hiding text only in
the view would not reduce either retained copy. Allocator size classes and
JavaScript string storage mean byte savings do not imply an identical RSS
reduction. See the [field-byte accounting](../tools/bench/results/log-field-storage-2026-12-08.json).
