# tools/bench — MagiTrickle backend benchmark tooling

Reproducible performance measurement of the C daemon and original Go package.
For real-device comparisons, use [router-benchmark.md](router-benchmark.md):
paired package runs, real DNS upstream, paced and capacity workloads, response
validation, daemon and generator CPU recorded separately. Published device
results: [router-raw](../../docs/c-rewrite/router-raw/2026-10-14/).

Historical host methodology: `docs/c-rewrite/benchmark-methodology.md`.
Frozen Go baseline: `docs/c-rewrite/baseline-raw/`.

## Routing, cache and rule updates

`python3 tools/bench/run_routing.py --smoke` checks both implementations
against the same fixtures. For a paired run, select an available Linux CPU
and a new output path, for example
`python3 tools/bench/run_routing.py --cpu 2 --output /tmp/routing.json`.
The driver builds the baseline from Git and the candidate from the working
tree using GCC, PCRE2 and cJSON. It measures process CPU time, peak RSS,
application allocations and requested bytes. The event loop tests use
epoll and real kernel timers. An in-memory ipset transport exercises
reconciliation without changing the host firewall.

[cache_lifetime.c](cache_lifetime.c) measures bytes in allocations still
owned by the DNS cache after insertion, partial expiry, full expiry and
destruction. It excludes allocator overhead. The fixture runs two batches
per workload and checks that each fully expired cache returns to its empty
size. From the repository root, select a backend source tree and run

```sh
src=src/backend-c
tmp=$(mktemp -d)
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -O2 -fno-builtin -I"$src/include" \
    tools/bench/cache_lifetime.c "$src/src/dns_cache/cache.c" \
    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup,--wrap=free \
    -o "$tmp/cache-lifetime"
"$tmp/cache-lifetime"
```

For separate allocation counts through the [DNS proxy](dns-comparison.md),
pass `--count-allocations` to both the build and run commands of
`run_dns_host_compare.py`. The counters cover the whole event loop,
including probes and warmup. They exclude allocations inside shared
libraries and count the full requested size of every `realloc`. Use
uninstrumented binaries for throughput and latency comparisons.

See the [measurements and workload definitions](results/routing-2026-12-15/README.md)
for the baseline revision, loopback UDP/TCP comparison and limits of these
measurements. The separate subscription fault test runs the full daemon
and requires a disposable network and filesystem.

## HTTP response allocations

[http_static.c](http_static.c) serves one file over loopback through the
daemon's HTTP server and static handler. The client checks the status and
every byte. The counters cover application code in the event loop from
accept until delivery, including headers and connection state. They
exclude shared-library internals, the client and server setup. Requested
bytes are cumulative allocation sizes, which can exceed peak live memory.

To compare revisions, point `src` at each backend tree in turn. From the
repository root with Bash, GCC, cJSON and Python 3, run

```bash
src=src/backend-c
tmp=$(mktemp -d)
gcc -std=c11 -O2 -fno-builtin -D_POSIX_C_SOURCE=200809L -DCOUNT_ALLOCATIONS \
    -I"$src/include" tools/bench/http_static.c "$src"/src/api/{httpd,staticfiles,json}.c \
    "$src"/src/platform/loop.c "$src"/src/util/{err,queue}.c -lcjson -pthread \
    -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=strdup -o "$tmp/http-static"
python3 - "$tmp/http-static" "$tmp/test.js" <<'PY'
import http.client, pathlib, subprocess, sys
asset = pathlib.Path(sys.argv[2])
asset.write_bytes(bytes(range(256)) * 4096)
with subprocess.Popen([sys.argv[1], asset.parent], stdout=subprocess.PIPE, text=True) as server:
    client = http.client.HTTPConnection("127.0.0.1", int(server.stdout.readline()), timeout=10)
    client.request("GET", "/" + asset.name, headers={"Connection": "close"})
    response = client.getresponse()
    assert response.status == 200 and response.read() == asset.read_bytes()
    client.close()
    assert server.wait(timeout=10) == 0
    print(server.stdout.read().strip())
PY
```

## Components

- `dnsstub` — fixed-answer upstream DNS (UDP+TCP; `-cname N` adds a CNAME
  chain to every A answer).
- `dnsload` — load generator; UDP = persistent socket per worker, TCP =
  one connection per query (matches the proxy contract). JSON results on
  stdout. `-mode probe` prints time-to-first-answer (startup metric).
- `genconfig` — deterministic bench configs (N rules,
  domain/namespace/wildcard/regex/mixed). Group is `enable: false` by
  default so the Go daemon runs DNS+matching without ipset/iptables privileges.
  C omits disabled groups from matching; use the enabled-group router protocol
  for fair package comparisons (D-80). `-group-enable` enables real netfilter.
- `configbench` — historical Go `LoadConfig`/`SaveConfig` timings; now a
  separate module. Requires an original backend checkout and an explicit
  replacement path (`cd configbench; go mod edit -replace=magitrickle=/path/to/src/backend; go mod tidy`).
- `run_baseline.sh` — historical Go orchestration; requires the removed
  Go backend checkout; see header comment for
  requirements (root, free ports 3553/5399/8080) and env vars
  (`LOAD_SEC`, `REPEATS`, `SOAK_SEC`, `GROUP_ENABLE`).

## Build the independent tools

```sh
cd tools/bench
go test -race ./dnsload
go build -o ../../.build/bench/dnsload ./dnsload
go build -o ../../.build/bench/dnsstub ./dnsstub
go build -o ../../.build/bench/genconfig ./genconfig
```

The main module does not depend on the deleted Go backend. `dnsload -corpus`
reads real names, `-qps` sets aggregate offered load (0 = unlimited). Success
requires a matching NOERROR A answer; errors include timeouts and invalid
responses. RPS uses actual elapsed time. UDP uses persistent worker sockets;
TCP opens a connection for each request. Latency includes TCP connection setup, the DNS exchange and response validation. `loader_cpu_pct` comes from `getrusage`.

`run_c_baseline.sh` remains the host C runner. Build the tools above and the
host C daemon first; its historical frozen numbers use the earlier loader.
New response checks and elapsed-time accounting do not retroactively change
the old JSONL files.

## CI and frontend commands

`ci-measure.py` records a command's wall time, exit status, CPU affinity and
repository commit, and writes its complete output to a sibling `.log` file.
Use separate baseline and candidate worktrees on the same otherwise idle host;
alternate at least three runs and compare medians. Install dependencies before
measuring a build, and keep the browser revision and test selection unchanged
when comparing E2E execution.

```sh
python3 tools/bench/ci-measure.py --label frontend-build --cpus 4 \
  --cwd src/frontend --output /tmp/frontend-build.json -- bun run build
python3 tools/bench/ci-measure.py --label frontend-e2e --cpus 4 \
  --cwd src/frontend --output /tmp/frontend-e2e.json -- \
  bun run test:e2e --grep-invert @entware_kn --workers=4
```

The initial Bun migration measurements are in
[results/bun-ci-baseline.json](results/bun-ci-baseline.json). The three paired
production builds produced byte-identical bundles. The old workflow's successful
[main run](https://github.com/dan0102dan/mt-c/actions/runs/47534886512) supplies
the CI baseline. Compare its job/step execution times separately from time spent
waiting for a runner. Do not compare a failed or partially rerun pipeline with a
single successful complete run, or report the sum of runner times as elapsed time.

### Application-log expansion

`frontend-log-expand.mjs` measures the production log viewer with 10,000 retained
records and 20 new records per second. It exercises repeated expansion,
restoration and rapid reversal at desktop and mobile widths, with wrapping on
and off and while reading older entries. The SSE server is the same fixture
used by the application-log browser tests; no router is contacted.

```sh
cd src/frontend
bun --bun run build
cd ../..
bun tools/bench/frontend-log-expand.mjs --serve --out /tmp/log-expand.json
```

Use `--executable /path/to/chromium` for an installed browser, or `--cpu 4` for
Chromium CPU throttling. `--preview-dir /path/to/saved-dist` serves a previous
production build for comparisons. `--widths 1280` and `--modes wrap-tail` narrow
the same scenarios for targeted profiling. `--trace` also saves a Chrome timeline
beside each scenario report for checking compositor failures and paint work;
tracing adds overhead, so compare it only with another traced run. The report
records requestAnimationFrame intervals,
long tasks, layout counts and visible areas without rendered rows. Raw frames
are written beside the report. The idle phase uses the same incoming log stream
and background effects. Run on an otherwise idle host; headless rAF measurements
describe main-thread cadence, not physical monitor presentation or every user's
device. This diagnostic is not a machine-dependent CI timing assertion.

The [2026-12-07 production run](results/log-expand-2026-12-07.json) used
Chromium 148.0.7778.96 with no CPU throttling. Across all six scenarios, the
95th-percentile frame interval was at most 16.8 ms. No long task over 50 ms or
uncovered log area was observed; at most 107 log rows were mounted. Two isolated
33.3–33.4 ms rAF intervals occurred during desktop tail transitions. These are
reported rather than treated as proof of constant 60 FPS or zero presentation
drops on physical devices. Mobile-size runs use Chromium, not Safari/iOS.

The historical [2026-12-08 comparison](results/log-panel-motion-2026-12-08.md)
records the transform-only reveal at commit
`e9a770cb78bd9bf3105df0582d326b7f2773d336` against the previous production build,
including all six scenarios, three desktop runs per version, and separate CPU×4 traces.
The configured transition remains 240 ms. In the traced eight normal transitions,
viewport Paint events fell from 78 to 8 without wrapping and from 86 to 8 with
wrapping; the final panel animations reported no compositor failures. Normal
rAF p95 remained around 16.8 ms. The report includes the isolated long tasks in
the first final run, their absence in the two desktop repeats, and the remaining
CPU×4 delays. It does not establish zero presentation drops on physical devices.

The later follow-up moves absent-field omission to backend emission and removes
the UI filter without changing the animation. No new performance series was
run for that follow-up. The report preserves the measured commit's metrics,
asset and harness hashes, and historical validation counts. Its harness fixture
included `profile=`; the current fixture omits that empty token. Reproduce the
historical comparison with the recorded commit and harness, or record a new
comparison when using the current source.

## Absent log-field payload accounting

The [2026-12-08 field-byte report](results/log-field-storage-2026-12-08.json)
records the exact UTF-8 size of omitted source fragments, example totals, and
source hashes. It explains why omission at the backend reduces retained payload
while view-only hiding does not. This is deterministic text accounting, not an
RSS measurement; allocator and JavaScript storage effects are not measured.
