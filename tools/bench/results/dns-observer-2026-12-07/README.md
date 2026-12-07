# DNS observer: host CI measurements, 2026-12-07

These are measurements of the production DNS proxy and optional loopback
observer on an x86-64 GitHub Actions Linux runner. They are not measurements
on a Keenetic or OpenWrt router, and they do not include TLS or a public DNS
provider.

## Provenance

- [Workflow run 47769676789](https://github.com/dan0102dan/mt-c/actions/runs/47769676789).
- [Kernel job 146462898709](https://github.com/dan0102dan/mt-c/actions/runs/47769676789/job/146462898709), completed successfully.
- PR head: `8ce0b57db4202c1203ea75db169c550ed80e44ba`.
- Tested GitHub merge commit: `43892ef8bfa6ea59b54bb0a42540f347eb01d839`, including main's Hosts/routing diagnostic changes.
- Downloaded artifact: `dns-observer-kernel-measurements`, ID `16037892708`.
- Original artifact ZIP SHA-256: `87bdab7262bbad9fd22767d45671b7d8f26b428a4c53a9966c53cb03aea03734`.

The JSON files and smoke log in this directory are copied unchanged from that
artifact. [metadata.json](metadata.json) records the exact kernel, executable
hash, source hashes and parameters. The later benchmark-helper shutdown check
does not change the workload or measured production C sources; it makes a
nonzero helper exit or teardown timeout fail the check.

## Paired results

Three repetitions per case and variant, alternating execution order. Both
variants use the same production proxy at DEBUG with log output directed to
`/dev/null`; only observation is toggled. Loaded runs last three seconds after
a 0.5-second warmup, and idle runs last two seconds. The mapped DoH case uses
a synthetic `https-dns-proxy` process at `127.0.0.1:40510`, including actual
process discovery, bounded identity validation and endpoint log formatting.

| Case | CPU disabled, % of one core | CPU enabled, % of one core | Difference, percentage points | RSS disabled, KiB | RSS enabled, KiB | RSS difference, KiB |
|---|---:|---:|---:|---:|---:|---:|
| Idle | 0.00165 | 0.00140 | -0.00025 | 8092 | 8192 | +100 |
| UDP/53, 100 queries/s | 0.830 | 0.983 | +0.153 | 8056 | 8188 | +132 |
| Mapped local DoH proxy, 100 queries/s | 0.609 | 0.928 | +0.320 | 8088 | 8204 | +116 |
| UDP/53, 3000 queries/s | 15.379 | 16.791 | +1.413 | 8080 | 8204 | +124 |

All values are medians of the three runs; differences subtract those medians.
The tiny idle CPU difference is measurement noise, not a CPU saving. Process
CPU excludes sender/upstream work and filter/softirq work charged elsewhere
by the kernel. This compares enabled and disabled observation in the same
binary, not the entire feature binary against the previous release.

| Case | DNS p95 disabled, microseconds | DNS p95 enabled, microseconds | Replies disabled | Replies enabled |
|---|---:|---:|---:|---:|
| UDP/53, 100 queries/s | 218.24 | 227.04 | 900/900 | 900/900 |
| Mapped local DoH proxy, 100 queries/s | 157.28 | 211.95 | 900/900 | 900/900 |
| UDP/53, 3000 queries/s | 116.05 | 123.37 | 27000/27000 | 27000/27000 |

Latency values are medians of each run's p95. Lower absolute latency in one
case does not compare real providers: the UDP/53 and mapped cases use
different synthetic responder implementations. Across all 24 runs there
were zero missing replies, invalid replies and send errors. These short
host runs do not establish a universal latency or loss guarantee.

The enabled high-rate runs recorded six observation pauses in total. Their
CPU result includes deliberate diagnostic sampling gaps; it must not be
used as a cost estimate for complete observation of 3000 queries/s.

## Memory accounting and kernel checks

Persistent observer structures occupy **60,616 bytes** on this build.
The requested receive-buffer accounting limit is 8,192 bytes, and Linux
reports `SO_RCVBUF=16,384`. This is an accounting limit, not measured resident
kernel memory. Allocator overhead, temporary discovery/YAML buffers and code
pages are outside the persistent-structure count; RSS is reported separately.

The real-kernel checks passed for IPv4 and IPv6, exactly one copy of each
loopback packet, filtering unrelated UDP, full disable/re-enable, default
DoH listener discovery without `-a`, URL query redaction, stale PID rejection,
and continued forwarding after observation pressure. Disabling the observer
reported no active socket or allocated observer state.

- [checks.json](checks.json): kernel checks and pressure counters.
- [results.jsonl](results.jsonl): every run with CPU, memory, DNS workload and observer counters.
- [summary.json](summary.json): machine-readable aggregate values used above.
- [smoke.log](smoke.log): actual diagnostic events from synthetic requests.

Reproduce using the commands in [DNS upstream observation](../../../../docs/dns-upstream-observation.md).
