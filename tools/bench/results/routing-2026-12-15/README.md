# DNS routing and memory measurements

The baseline is `591663f6b17bb603e89a4bdd14c4a04e3379c5ad`.
The runner defaults to `3d7a099bed77ac9f614198cfc6d750d86b6b859c` on
`main` after the squash merge of PR #88. Both revisions have the same Git
tree (`2ff83f58ecbe2bb313a5d8a42bc8f9ca5e68cac1`).
Unless stated otherwise, arrows go from that tree to the candidate.
We measured DNS handling and rule updates on Linux x86-64. The tests
do not measure packet forwarding on a physical router.

- With live ipsets, ten clients and [logging at the packaged level](dns-kernel-info.json),
  median throughput rose by 7.8% over UDP and 51.5% over TCP. The
  upstream ran on loopback and could reuse TCP connections. These runs
  used replies with two CNAMEs and four A records and sent logs to
  `/dev/null`. The [UDP proxy allocation count](allocations.json) for
  this answer fell from 47 to 10 calls per reply in a separate test.
- Higher capacity did not guarantee lower latency. At a [fixed rate](dns-kernel-fixed.json)
  of 5,000 TCP queries/s in the guest with `logLevel: error`, p50 rose
  from 241 to 372 µs and p95 from 480 to 902 µs. We checked
  [request spacing](#checking-the-fixed-rate-tcp-median) separately.
  At 500 TCP queries/s with [5 ms of upstream delay](dns-kernel-delay.json)
  and `info` logging, p50 fell from 10.44 to 5.34 ms.
  With [one UDP client](#one-client-at-the-default-log-level), the
  direction of the throughput change differed between two series.
- With 10,000 namespace rules and 50,000 warm cache names,
  [synchronization](routing.json) used 35.5% less CPU time and
  51.2% less peak RSS with an in-memory ipset transport. With
  20,000 live addresses in the kernel, [rule replacement](live-rules.json)
  took 9.3–22.2% less wall time depending on the operation.
- For 60,000 single-address names the [live bytes owned by the cache](cache-lifetime.json)
  fell by 62.9% on x86-64 and 68.4% on big-endian MIPS. These counts
  exclude allocator overhead. [Allocation failure tests](failures.txt)
  reproduced leaks in the group and subscription JSON builders. The
  corrected builders passed every forced failure.
- After [100 expiry cycles](expiry.json) of 54,000 names each, daemon
  RSS was 51,984 KiB before the changes and 39,756 KiB afterward.
  In 60 separate ASan cycles the process held exactly 1,862,309 live
  bytes after every cleanup. A [one-hour mixed test](mixed.json) of
  DNS traffic and subscription updates produced 4,838,400 valid replies
  across the three builds.

[Live ipsets](#full-daemon-with-live-ipsets) ·
[Loopback proxy](#dns-proxy-on-loopback) ·
[Allocations](#allocations-through-the-proxy) ·
[Individual operations](#individual-operations) ·
[Memory failures and reloads](#memory-failures-and-daemon-reloads) ·
[Implementation](#findings-behind-the-measurements) ·
[Regression checks](#regression-checks) ·
[Reproduction](#reproduction)

## Full daemon with live ipsets

The [guest measurements](dns-kernel.json) include **11,678,404** valid replies
in 42 ten-second runs. All measured queries succeeded. For every run,
the harness checked ipset membership after warmup and again after load.
The IPv4 set contained the expected one or four addresses, with timeouts
within 30 seconds of 3,900 seconds. The IPv6 set stayed empty.

| Transport | CNAME | A | Queries/s | Change | Pairs with higher QPS | p95 ms | p99 ms | Daemon CPU µs/query | Final RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 0 | 1 | 44,247 → 46,984 | +6.2% | 7/7 | 0.281 → 0.255 | 0.423 → 0.399 | 22.31 → 21.13 | 20,308 → 20,128 |
| UDP | 2 | 4 | 26,359 → 29,251 | +11.0% | 7/7 | 0.449 → 0.401 | 0.682 → 0.514 | 37.86 → 34.12 | 20,340 → 20,100 |
| TCP | 2 | 4 | 8,883 → 12,860 | +44.8% | 7/7 | 1.624 → 1.266 | 2.126 → 1.488 | 107.51 → 71.24 | 20,324 → 20,152 |

Values are medians of seven runs per binary, including both latency percentiles.
Each pair alternates which binary runs first. The change compares the
two medians. The win count compares queries/s within each pair.
CPU time includes work charged to the daemon by Linux. RSS excludes
kernel memory and the stub and load generator. Startup allocations
contribute to the peak values recorded in the raw data.

Throughput rose and CPU time per query fell in all 21 pairs. With
two CNAMEs and four A records, median CPU time per query fell 9.9%
over UDP and 33.7% over TCP. P99 was lower in six UDP pairs and
all seven TCP pairs for this answer. Single-A UDP had a smaller p99
difference, with decreases in four of seven pairs.

The full daemon used a single enabled group of 10,000 namespace rules,
a compressed local upstream and 1,024 matching query names. It used
`logLevel: error` and disabled port 53 remapping. Each
run started the daemon, upstream and ten clients in a fresh guest
network namespace. Each answer carried the same fixed IPv4 address
or set of four addresses. This exercises repeated updates of known
entries. It does not measure sustained insertion of distinct routes.

### Replacing 10,000 rules with 20,000 live addresses

The [dual-stack runs](live-rules.json) exercised the full daemon with
distinct addresses in both kernel sets. Start with the same 10,000
namespace rules. From guest CPU 2, send one UDP IN A query per name
`d%06d.bench.example.com`, starting at zero. Answer each one on loopback
with a 300-second A and AAAA record. Use consecutive addresses starting
at `10.101.0.1` and `2001:db8:101::1`. The client received only the A
answer, checked byte for byte, and both sets acquired all 10,000 entries.

Stop DNS traffic. Use a new HTTP connection to
`PUT /api/v1/groups/aa000001/rules?save=false` for each complete rule list.
Keep the IDs. Change all rules to exact domains, switch `bench` to `spare`
to empty both sets, restore the matching domains and finally restore
the namespace rules. Check every returned rule and all kernel members
after each step. The allowed TTL was 3,900 seconds down to 3,900 minus
elapsed whole seconds since priming began, with five seconds of slack.

| Step | HTTP time ms | Change | Pairs with lower time |
| --- | ---: | ---: | ---: |
| Switch to exact names | 119.4 → 101.1 | -15.4% | 6/7 |
| Remove all matches | 44.3 → 34.5 | -22.2% | 7/7 |
| Restore exact names | 112.9 → 97.2 | -13.9% | 6/7 |
| Switch to namespace rules | 120.8 → 109.6 | -9.3% | 6/7 |

Each value is the median of seven processes per build, each represented
by its median over five cycles. Timing includes connecting, submitting
the request and reading the complete response. It excludes generating
the request and checking its effects. Ten more cycles under sanitizers
bring the total to 320 replacements and 150,000 DNS lookups.

Median final RSS fell from 30,176 to 27,072 KiB. Median peak RSS
changed little, from 32,896 to 32,804 KiB. Each process retained
19 descriptors from the warm sample through all replacements. The
rule IDs matched in all 320 HTTP responses. Kernel membership and TTLs
passed after every change.

### Reclaiming space after DNS expiry

The [expiry check](expiry.json) ran six batches in each of three
disposable guests. Each batch had 18,000 sequential UDP queries and
54,000 distinct names. Two batches would exceed the default limit of
65,536 cached domains. Use the same 10,000 namespace rules as above.
Set `additionalTTL: 0s`, `disableDropAAAA: true` and all record TTLs to
14 seconds. Give each query a unique prefix under a matching rule.
The response contains two consecutive CNAMEs followed by A and AAAA
records for the final target. Both aliases are under `cache.example.net`
and only the original name matches a rule. Use new names and addresses
in every batch and compare every client response byte for byte.

Check both sets of 18,000 addresses. Temporarily replace the matching
rules with the `spare` rules to empty both sets, then restore the original
rules. Check all addresses and TTLs again. After each 30-second cleanup
boundary, verify both sets are empty before and after a fresh pair of
rule replacements. The three guests ran concurrently on separate CPUs.
RSS and VmHWM below refer to the daemon only. Each row covers one process.

| Build | Initial RSS KiB | After first expiry KiB | After expiries 2–6 KiB | Final RSS KiB | Peak KiB | Warm descriptors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 21,328 | 50,824 | 50,828–50,840 | 50,840 | 50,840 | 19 |
| Candidate | 20,176 | 36,672 | 36,680–38,736 | 38,736 | 38,736 | 19 |
| Candidate with sanitizers | 85,712 | 159,876 | 160,336–160,488 | 160,488 | 176,084 | 19 |

All 324,000 replies and all membership checks passed. After the sixth
expiry the updated daemon used 38,736 KiB, down 23.8% from 50,840 KiB.
Its post-expiry RSS rose by 2,052 KiB from the second to the third
batch and by another 4 KiB in the next three batches. Repeated
repopulation demonstrates recovery of the domain slots. The allocator
can retain freed pages.

#### Following the RSS increase over 100 batches

We repeated the same test for 100 consecutive batches per build with
fresh processes. Each daemon saw 5.4 million distinct names and 1.8
million UDP queries. The [extended samples](expiry.json) include
every snapshot and membership check. All checks passed. The first,
middle and last medians cover batches 1–10, 46–55 and 91–100.
RSS values are in KiB. Each row covers a single process.

| Build | Batch 1 | First median | Middle median | Last median | Batch 100 | Range over final 50 | FDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 50,848 | 50,910 | 51,984 | 51,984 | 51,984 | 51,984–51,984 | 19 |
| Candidate | 36,592 | 38,656 | 39,720 | 39,754 | 39,756 | 39,720–39,756 | 19 |
| Candidate with sanitizers | 159,964 | 160,508 | 160,776 | 160,786 | 160,788 | 160,768–160,796 | 19 |

The candidate's post-expiry RSS grew by 2,052 KiB at batch 3 and by
1,024 KiB at batch 46. It varied by 36 KiB over the last 50 expiries
and finished 23.5% below the baseline. All three processes held 19
file descriptors at every post-expiry sample. This run showed no
sustained growth proportional to the number of names. To distinguish
allocator retention from live objects we measured both separately.

#### Where the extra 2 MiB went

A [separate diagnostic](expiry.json) under `allocator_probe` measured
eight batches in each daemon with glibc 2.39. We linked the original
objects again, first checking that each link produced the same daemon
byte for byte. We then added [a test wrapper](allocator-probe.c) around
the scheduled cleanup. We ran one diagnostic guest at a time on host
CPUs 3 and 7 while the two longer tests were active. This test measures
memory only.

The wrapper used `mallinfo2` to sample arena space marked in use
(`uordblks`), free arena space (`fordblks`) and separate mappings
(`hblkhd`). Those are allocator counters. They include other parts
of the application and can include allocator bookkeeping. RSS comes
from `/proc/self/smaps_rollup`. The samples below follow the cleanup
of 54,000 names, before the next HTTP request. The final row for each
build follows a single diagnostic `malloc_trim(0)` call.

| Build | Batch | Names left | In use B | Free B | Mapped B | RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 1 | 0 | 2,716,368 | 39,148,848 | 0 | 50,812 |
| Baseline | 2 | 0 | 2,720,160 | 39,145,056 | 0 | 50,816 |
| Baseline | 3 | 0 | 2,723,792 | 39,141,424 | 0 | 50,820 |
| Baseline | 8 | 0 | 2,729,568 | 39,135,648 | 0 | 50,924 |
| Baseline | After trim | 0 | 2,729,568 | 29,682,080 | 0 | 12,964 |
| Candidate | 1 | 0 | 2,711,856 | 24,567,504 | 0 | 36,612 |
| Candidate | 2 | 0 | 2,716,256 | 24,563,104 | 0 | 36,620 |
| Candidate | 3 | 0 | 2,719,744 | 26,669,056 | 0 | 38,672 |
| Candidate | 8 | 0 | 2,726,912 | 26,661,888 | 0 | 38,680 |
| Candidate | After trim | 0 | 2,726,912 | 22,344,704 | 0 | 12,932 |

Both daemons went from 54,000 cached names to zero with no cache drops
in each of the eight batches. Between the second and third cleanups, the
candidate's RSS rose by 2,052 KiB. Arena space in use rose by 3,488 bytes
and free space by 2,105,952 bytes. The change was almost entirely in
the space glibc held for reuse.

After the eighth cleanup, trimming returned 25,748 KiB of resident
pages in the candidate and 37,960 KiB in the baseline. Neither count
of bytes in use changed. Free space can remain part of an arena even
after glibc releases physical pages. After two more HTTP replacements
the candidate's `VmRSS` was 27,364 KiB.

#### The second rise in RSS

In a [100-batch repeat](expiry.json) with the candidate and the same
wrapper (see `long_allocator`), each cleanup removed all 54,000 names.
No insertion was dropped. At batch 46, RSS rose another 1,024 KiB.
Space marked in use rose by 960 bytes while free arena space grew
by 1,088,576 bytes. Over all 100 post-cleanup samples, the in-use
counter rose from 2,711,856 to 2,794,656 bytes, a change of 82,800
bytes. Allocator counters alone cannot identify which bytes belong to
live application objects.

After the last cleanup the allocator held 27,683,680 free bytes.
A single diagnostic trim lowered RSS from 39,660 to 13,036 KiB
without changing bytes marked in use. The final two HTTP rule
replacements brought `VmRSS` to 28,456 KiB. This was a separate
instrumented process. Neither production build calls `malloc_trim`.

#### Live allocations across 60 cleanups

A separate [ASan wrapper](allocator-live.c) measured current allocated
bytes across the process immediately before and after each scheduled
cleanup. The [samples](expiry.json) under `asan_live` cover 60 batches
and 1,080,000 UDP queries. All 60 cleanups saw 54,000 names beforehand
and none afterward, with zero cache drops.

In every batch, ASan reported 9,895,381 live bytes before cleanup and
1,862,309 afterward, a decrease of 8,033,072 bytes. Its heap reservation
varied between 137,998,336 and 139,046,912 bytes. The live byte counts
were identical across batches. This test found no accumulating live
allocations in the measured process. It uses the sanitizer allocator,
so its byte counts cannot be compared directly with glibc's counters.

#### Cost of returning pages before the next batch

A second [diagnostic wrapper](allocator-refill.c) ran 18 batches in
one process using the final daemon objects. It checked that each cleanup
removed 54,000 domains. After three warmup batches, cleanups 4 through
17 gave seven pairs. Each pair had one cleanup followed by a trim call
and one with no trim. We alternated their order. Cleanup 18 provided
the last measurement. The [per-cycle data](expiry.json) under `refill`
include process CPU and minor fault counters. No major faults occurred.

Each refill interval begins just after the trim or control and ends just
before the next cleanup. It includes 18,000 new queries, four full HTTP
rule replacements and background activity. The trim column gives median
wall time inside `malloc_trim`. Refill CPU excludes that call. Other
guests were active, so these times describe only this diagnostic.

| After expiry | Trim ms | Minor faults on refill | Refill CPU ms |
| --- | ---: | ---: | ---: |
| Reuse | 0.000 | 1 | 1,039.00 |
| Call `malloc_trim(0)` | 1.240 | 7,421 | 1,068.54 |

Returning pages cost 1.240 ms of event-loop time at the median. All
seven refill intervals after trimming had more minor page faults, which
do not involve a disk read. They used more process CPU in six pairs,
with a 2.8% increase across medians. The daemon frees its records and
lets the allocator reuse that space. It does not force a whole-process
trim during DNS cleanup.

### Equal offered load with live ipsets

The [fixed-rate guest data](dns-kernel-fixed.json) cover another 28 runs
with two CNAMEs, four A records and ten clients. The rates were fixed
before the final run. From the baseline in the
[earlier guest series](tcp-investigation.json), take 70% of the lowest
capacity for each transport and round down to the nearest thousand.
This gives `-qps 17000` on UDP and `-qps 5000` on TCP. Apply the rate to the
one-second warmup and 12-second measurement, alternating the order of
the two builds across seven pairs. All 3,696,000 timed queries succeeded.
The same live ipset checks passed.

| Transport | Offered/s | Replies/s | p95 ms | p99 ms | Daemon CPU µs/query |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDP | 17,000 | 17,000 → 17,000 | 0.171 → 0.144 | 0.373 → 0.329 | 45.59 → 42.70 |
| TCP | 5,000 | 5,000 → 5,000 | 0.480 → 0.902 | 0.880 → 1.330 | 128.00 → 98.17 |

At 17,000 queries/s, UDP p50 fell from 0.097 to 0.091 ms. P95 and p99
fell in six and five of seven pairs. TCP at 5,000 queries/s showed
higher latency. P50 rose from 0.241 to 0.372 ms (+54.4%). P95 rose
from 0.480 to 0.902 ms (+87.9%). Both increased in all seven pairs.
P99 rose in six pairs. Median TCP CPU time per query fell by 23.3%.
The [timing diagnostic](pacing-kernel.json) below tests sensitivity
to the request schedule.

### Routing logs at the default level

The first series used `logLevel: error` to isolate rule updates. The
[second capacity series](dns-kernel-info.json) used the
[packaged log level](../../../../files/common/var/lib/magitrickle/config.yaml),
`info`. This also exercises kernel membership checks, priority selection
and log formatting. The process wrote to `/dev/null`, so storage,
terminal and external logger costs are excluded. The harness checked
process-wide write counts and bytes in `/proc/PID/io` for activity.

All other daemon settings, query names, CPU assignments and durations
were unchanged. A fourth case tests single-A TCP with 64 clients,
matching the higher-concurrency host workload below. The 56 timed
runs returned 9,758,855 valid replies.
The same membership and TTL checks passed after warmup and load.

| Transport | Clients | CNAME | A | Queries/s | Change | Pairs with higher QPS | p95 ms | p99 ms | Daemon CPU µs/query | Final RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 10 | 0 | 1 | 33,604 → 35,605 | +6.0% | 7/7 | 0.356 → 0.332 | 0.458 → 0.442 | 29.69 → 27.97 | 20,352 → 20,168 |
| UDP | 10 | 2 | 4 | 15,795 → 17,033 | +7.8% | 7/7 | 0.775 → 0.710 | 1.060 → 1.007 | 62.31 → 58.06 | 20,336 → 20,168 |
| TCP | 10 | 2 | 4 | 6,993 → 10,593 | +51.5% | 7/7 | 1.990 → 1.310 | 2.488 → 1.886 | 135.13 → 91.64 | 20,316 → 20,072 |
| TCP | 64 | 0 | 1 | 8,535 → 12,116 | +42.0% | 7/7 | 12.308 → 9.101 | 15.553 → 10.988 | 106.70 → 70.89 | 20,256 → 20,064 |

Throughput rose and CPU time per query fell in all 28 pairs. For
two CNAMEs and four A records, median CPU time per query fell by 6.8%
on UDP and 32.2% on TCP. In that workload, individual gains in queries/s
ranged from 1.8% to 10.8% for UDP and 34.4% to 60.0% for TCP. With
64 clients running single-A TCP, median p99 fell from 15.553 to
10.988 ms, with decreases in all seven pairs. This upstream accepted
multiple queries per TCP connection.

### Adding a 5 ms round trip to the upstream

The [delayed upstream test](dns-kernel-delay.json) kept the two CNAMEs,
four A records, ten clients, 10,000 rules and `info` logging to `/dev/null`.
The client still used loopback. In the same VM we placed the upstream
in a second network namespace and connected it to the daemon using a
virtual Ethernet pair. Linux `netem` added 2.5 ms in each direction,
including during TCP connection setup. This is a controlled delay.
It does not simulate link loss, congestion or a physical device.

Both transports used 500 queries/s for a one-second warmup and 12 seconds
of measurement. This offered rate leaves time for a new connection and
a reply before each client's next scheduled query. The upstream could
answer multiple queries per TCP connection. We alternated the order of
the builds in seven pairs per transport. All 168,000 timed queries passed.
Neither queue reported drops. Both ipsets passed membership and TTL checks
after warmup and load. At this rate one CPU tick counts for about 1.67 µs
per query in each 12-second sample.

| Transport | Replies/s | p50 ms | p95 ms | p99 ms | Daemon CPU µs/query |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDP | 499.8 → 499.8 | 5.274 → 5.260 | 5.682 → 5.475 | 7.046 → 6.404 | 128.33 → 120.00 |
| TCP | 499.6 → 499.8 | 10.441 → 5.342 | 10.943 → 5.800 | 12.547 → 8.706 | 201.67 → 165.00 |

TCP p50 fell by 5.099 ms (48.8%), close to the cost of the extra
round trip for a new upstream connection. P50, p95, p99 and CPU time
per query all fell in each of the seven TCP pairs. Median UDP latency
changed by 14 µs (0.3%), with a lower p50 in five pairs. This test
uses a different offered rate, log level and network path from the
5,000-query/s loopback test.

### One client at the default log level

To measure end-to-end latency at the lowest concurrency, we
[repeated the series](dns-kernel-single.json) with
`-concurrency 1` for all four cases. The sole client starts its next
query after receiving the previous reply. This still offers continuous
load. Across 56 runs, all 4,100,641 measured queries returned valid replies
and the membership and TTL checks passed.

| Transport | Clients | CNAME | A | Queries/s | Change | Pairs with higher QPS | p95 ms | p99 ms | Daemon CPU µs/query | Final RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 1 | 0 | 1 | 12,128 → 11,053 | -8.9% | 2/7 | 0.135 → 0.140 | 0.175 → 0.179 | 43.70 → 46.55 | 20,360 → 20,204 |
| UDP | 1 | 2 | 4 | 7,979 → 7,793 | -2.3% | 3/7 | 0.193 → 0.191 | 0.236 → 0.239 | 80.43 → 77.11 | 20,260 → 20,164 |
| TCP | 1 | 2 | 4 | 3,597 → 4,794 | +33.3% | 7/7 | 0.388 → 0.288 | 0.430 → 0.341 | 169.35 → 121.54 | 20,312 → 20,160 |
| TCP | 1 | 0 | 1 | 4,775 → 6,177 | +29.4% | 7/7 | 0.268 → 0.211 | 0.328 → 0.272 | 118.75 → 79.54 | 20,308 → 20,060 |

With one client, median UDP throughput fell 8.9% for a single A and
2.3% for two CNAMEs and four A records. P50 rose by 2 µs for each shape.
Individual changes in throughput ranged from −19.0% to +0.6% for one A
and from −13.4% to +7.9% for the longer answer. Single-A UDP used 6.5%
more CPU per query across the medians.

Both TCP cases had higher throughput and lower CPU per query in all
seven pairs. Throughput rose 33.3% with the two CNAMEs and 29.4% with
a single A. In those cases p99 fell in seven and six pairs respectively.

#### Checking single-client UDP with fixed CPU placement

In the first single-client series the guest pinned the daemon, stub and
load generator to different virtual CPUs. QEMU could run those virtual
CPUs anywhere on host CPUs 12–14. To check the UDP results we repeated
both workloads with the same binaries, guest script for each run and
data. We started QEMU paused with `-S` and used `query-cpus-fast` to
locate its three virtual CPU threads. We pinned them individually to
host CPUs 12, 13 and 14 on separate physical cores before `cont`.

The [follow-up samples](dns-kernel-single.json) under `pinned_udp` used
ten alternating pairs per case, with each build going first five times.
Each round tested both UDP cases and alternated which went first. All
4,795,515 measured queries succeeded and both ipsets passed verification.
These runs are separate from the 56 shown above.

| CNAME | A | Queries/s | Change | Pairs with higher QPS | p50 ms | p95 ms | p99 ms | Daemon CPU µs/query |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 14,453 → 14,600 | +1.0% | 10/10 | 0.063 → 0.062 | 0.075 → 0.075 | 0.092 → 0.092 | 37.51 → 36.88 |
| 2 | 4 | 9,387 → 9,552 | +1.8% | 10/10 | 0.101 → 0.100 | 0.115 → 0.112 | 0.135 → 0.131 | 67.15 → 64.37 |

With fixed placement, throughput increased and CPU time per reply
fell in all 20 pairs. Median throughput increased by 1.0% for a single
A and 1.8% for the longer answer. The two series differ in placement,
order, pair count and time of measurement. They do not establish a
consistent single-client UDP speedup across environments.

## DNS proxy on loopback

The [raw data](dns-host.jsonl) and [run settings](dns-metadata.json) cover
56 runs, seven alternating pairs per case. **34,622,083** measured queries
returned valid answers. No request timed out, no invalid response was observed
and the proxy reported no drops.

The runner recorded UDP and TCP in sequence in a single output directory.
It starts a fresh proxy for each run, verifies readiness, warms it
for one second and then measures ten seconds with ten clients. The
configuration contains one enabled group of 10,000 namespace rules, with
logging set to `error`. The loader samples from 1,024 matching names at
unlimited offered load.

| Transport | CNAME | A | Queries/s | Change | p95 ms | Proxy CPU µs/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 0 | 1 | 83,938 → 86,646 | +3.2% | 0.155 → 0.154 | 11.43 → 11.04 |
| UDP | 0 | 4 | 76,790 → 84,056 | +9.5% | 0.174 → 0.162 | 12.53 → 11.39 |
| UDP | 2 | 4 | 60,192 → 72,166 | +19.9% | 0.209 → 0.189 | 15.68 → 13.27 |
| TCP | 0 | 1 | 13,930 → 16,379 | +17.6% | 1.046 → 0.970 | 68.56 → 39.13 |

Each value is the median of seven runs, including the per-run p95.
Proxy CPU uses process ticks at 100 Hz. It excludes CPU charged to the
upstream stub and client. UDP uses persistent sockets. The TCP client opens
one connection per query. The revised proxy can reuse an upstream TCP
connection.
The bottleneck can vary on a shared host.

The harness links the production DNS transport, event loop, codec, cache,
matcher and pipeline. A counter consumes actions synchronously. The test
excludes netlink writes, route logging and device I/O.

The revised proxy used less CPU per reply in all 28 pairs. Throughput
rose in 27 pairs. Single-A UDP had a median p99 of 0.268 → 0.269 ms
and a lower p99 in just three pairs. With four A records, p99 fell
from 0.290 to 0.285 ms. With two CNAMEs and four A records it fell
from 0.362 to 0.307 ms. Single-A TCP p99 fell from 2.813 to 1.265 ms.
Both the last two cases had lower p99 in all seven pairs.

### Higher concurrency

The [64-client runs](dns-64.jsonl) used the same binaries and fixture,
eight seconds per sample and seven alternating pairs per case. All
21,009,000 measured queries succeeded. The proxy dropped no requests.

| Transport | CNAME | A | Queries/s | Change | p95 ms | Proxy CPU µs/query |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| UDP | 0 | 1 | 59,761 → 65,475 | +9.6% | 1.437 → 1.370 | 15.97 → 14.41 |
| UDP | 0 | 4 | 55,269 → 63,206 | +14.4% | 1.506 → 1.363 | 17.12 → 14.94 |
| UDP | 2 | 4 | 44,406 → 57,134 | +28.7% | 1.785 → 1.509 | 21.73 → 16.49 |
| TCP | 0 | 1 | 13,676 → 15,830 | +15.8% | 5.660 → 5.865 | 71.81 → 41.29 |

All 21 UDP pairs had higher throughput and lower CPU time per query.
With two CNAMEs and four A records, throughput rose by 28.7% across
medians. P99 fell in all seven pairs, from a median 2.432 to 2.162 ms.
P99 varied more for the other two cases. With a single A record it
changed from 1.991 to 1.958 ms, falling in just three pairs. With
four A records it fell from 2.369 to 1.880 ms, with five pairs lower.

With 64 clients saturating the proxy over TCP, p50 and CPU time per
query fell in every pair while p95 rose in every pair (+3.6% across
medians). P99 increased in six of seven pairs, from a median 7.237
to 7.789 ms (+7.6%). The candidate handled 15.8% more queries/s. The
fixed-rate comparison below controls for the difference in throughput.

### UDP at equal load with 64 clients

The [fixed-rate runs](udp-64-fixed.jsonl) kept the rate selected in the
[earlier 64-client series](development.json). We used 70% of the lowest
baseline UDP throughput (44,553 queries/s), rounded down to 31,000.
This was 70.0% of the lowest baseline result in the final series
(44,279 queries/s). Use
`--udp-only --concurrency 64 --duration 8 --qps 31000` with the same
one-second warmup and seven pairs. All 10,415,929 queries succeeded.

| CNAME | A | Queries/s | p50 ms | p95 ms | p99 ms | Proxy CPU µs/query |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 31,000 → 31,000 | 0.042 → 0.043 | 0.780 → 0.415 | 1.935 → 1.297 | 16.13 → 15.44 |
| 0 | 4 | 31,000 → 31,000 | 0.046 → 0.045 | 0.459 → 0.483 | 1.545 → 1.420 | 16.85 → 16.01 |
| 2 | 4 | 31,000 → 31,000 | 0.052 → 0.048 | 0.624 → 0.496 | 1.607 → 1.676 | 20.08 → 17.54 |

CPU time per query fell in all 21 pairs, with median reductions of
4.2%, 5.0% and 12.7% respectively. Latency varied more. With a single A
record, median p50 rose by 1 µs and p99 fell in six pairs. With four
addresses, median p95 rose 5.2% despite decreases in five pairs. With
two CNAMEs, median p99 rose 4.3% despite decreases in four pairs.
The last two results do not support a consistent change at those
percentiles.

### TCP at a fixed rate

The [fixed-rate comparison](tcp-fixed.jsonl) used `--tcp-only --qps 7000`
and `--duration 12` with ten clients in a separate output directory. The
offered rate meets the [rate selection rule](../../dns-comparison.md),
below 80% of the lowest baseline capacity result (13,608 queries/s).
All 1,175,997 measured queries succeeded across seven pairs.

| Build | Queries/s | p50 ms | p95 ms | p99 ms | Proxy CPU µs/query |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 7,000 | 0.248 | 1.078 | 2.083 | 72.26 |
| Candidate | 7,000 | 0.349 | 0.888 | 1.691 | 41.43 |

The median p50 increased by 101 µs (+40.7%). It rose in all seven
pairs. P95 fell in all seven pairs and p99 fell in six. CPU time
per query fell by 42.7% across the medians, with a decrease in
each pair.

### Checking the fixed-rate TCP median

We [repeated the 7,000-query/s test](tcp-kernel-7000.json) with the
original client against the full daemon in the isolated guest, using
`logLevel: error`, one A record, ten clients and 12-second measurements.
All 1,175,616 timed queries and ipset checks passed across seven pairs.
Median client p50 was 0.263 → 0.159 ms, p95 was 1.551 → 0.640 ms and
p99 was 2.104 → 1.298 ms. CPU per query was 97.38 → 75.00 µs.

A separate [host timing diagnostic](pacing.json) recorded each client's
scheduled and actual start and its completion. Both series used the same
two proxy binaries, a single Go runtime CPU, ten clients, the same query
schedule and seven alternating 12-second pairs. The first used
`time.Sleep` as in the original generator. The second used a separate
nonblocking Linux `timerfd` per worker with `CLOCK_MONOTONIC` and the
remaining time until the same target. All 2,351,994 timed
queries succeeded. These extra runs are excluded from the main tables.

The target interval was about 143 µs. Gaps are intervals between
consecutive starts across all workers. Start delay is the time between
the scheduled start and the actual start.
Client latency includes connection setup and answer validation. The last
two columns include the delay before the query started. All times are µs.

| Pacing | Gaps under 30 µs | Gaps within 30% of target | Start delay p50 | Client p50 | Client p95 | Client p99 | Scheduled to finish p50 | Scheduled to finish p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Go sleep | 18.8% → 44.0% | 43.3% → 10.0% | 58 → 359 | 238 → 347 | 1008 → 842 | 1924 → 1437 | 298 → 721 | 4558 → 2812 |
| timerfd | 0.3% → 0.5% | 93.6% → 94.0% | 11 → 8 | 145 → 103 | 642 → 510 | 1593 → 1322 | 159 → 112 | 4809 → 3128 |

We also [traced the guest](pacing-kernel.json) at 5,000 TCP queries/s
with the same two CNAMEs, four A records and real ipsets as the main
fixed-rate test. The target interval was 200 µs. We alternated the order
of the pacing methods as well as the two builds. The same checks passed
on 1,680,000 measured replies and on both ipsets.

| Pacing | Gaps under 30 µs | Gaps within 30% of target | Start delay p50 | Client p50 | Client p95 | Client p99 | Scheduled to finish p50 | Scheduled to finish p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Go sleep | 0.3% → 2.1% | 42.9% → 37.0% | 91 → 93 | 297 → 301 | 944 → 828 | 1752 → 1723 | 370 → 375 | 2688 → 2890 |
| timerfd | 0.0% → 0.0% | 96.0% → 98.9% | 17 → 16 | 257 → 167 | 770 → 307 | 1414 → 504 | 292 → 183 | 1628 → 649 |

On the host, the average gap remained about 143 µs in every case.
With `time.Sleep` the median gap changed from 130 to 34 µs. The share
of gaps shorter than 30 µs rose from 18.8% to 44.0%. With `timerfd`
both median gaps were about 143 µs. Client p50 rose in all seven host
pairs with `time.Sleep` and fell in all seven with `timerfd`. The same
directions held when measuring from the scheduled start.

In the guest, the repeat with `time.Sleep` did not reproduce the full
increase in p50 and p95 from the uninstrumented test. Median p50 rose
by 4 µs and median p95 fell by 116 µs. With `timerfd`, guest p50 and
p95 fell in six of seven pairs. The traces round to the nearest µs
here, while the ordinary generator truncates fractional µs.

These tests show that the same average rate can produce different
arrival patterns. The client and server can affect each other's
scheduling on loopback. Tracing itself may influence results. The
measurements do not isolate a single cause of the regression. The main
tables retain the uninstrumented results.

### TCP reuse and high-percentile latency

The [earlier measurements](tcp-investigation.json) explain why we
revisited upstream connection handling. In that file, the intermediate
build used the revised routing path and opened a new TCP upstream per
request. Its 64-client p99 under saturation rose from 7.953 to
11.436 ms. At 10,000 queries/s, p99 fell from 5.838 to 4.557 ms.
The table below uses only the final builds and their paired baseline runs.

| 64 TCP clients | Queries/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Capacity | 13,676 → 15,830 | 4.559 → 3.866 | 5.660 → 5.865 | 7.237 → 7.789 |
| [10,000 queries/s](tcp-64-fixed.jsonl) | 10,000 → 9,999 | 0.230 → 0.125 | 4.024 → 2.117 | 7.357 → 4.777 |

The second row uses `--concurrency 64 --tcp-only --qps 10000 --duration 10`
and the same seven-pair procedure. All 1,399,998 measured queries succeeded.
At this rate, p50 and p99 fell in all seven pairs. The median p50
decreased by 105 µs. P99 fell by 35.1% across the medians. P95 fell
in six pairs. Median CPU time per query fell from 70.80 to 43.20 µs,
with decreases in all seven pairs. This result and the increase in
p99 at saturation refer to different loads.

In a separate five-pair diagnostic, timing each nonblocking `connect`
call found 278 of 621,346 calls taking at least 1 ms in the baseline
and 1,451 of 634,170 in the intermediate build. Changing the ephemeral
port range in isolated guest namespaces did not reproduce the host
p99 increase. These observations do not establish a cause. No host
network settings were changed.

We [repeated the diagnostic](connect-diagnostic.json) on the final
builds using one A record, 64 clients, one second of warmup and eight
seconds of load. The linker wrapper measured elapsed time inside
`connect` using `CLOCK_MONOTONIC`. The baseline made 616,792 calls
for 616,792 replies. The candidate made 19,090 calls for 707,127 replies.
These totals include setup and warmup. All instrumented timings are
excluded from the throughput tables.

The [TCP lifecycle check](tcp-reuse.json) varied IPv4 and IPv6 on
both sides, one or 16 clients, response prefix fragmentation, immediate
and delayed closes, and limits of 1, 2, 7 or 128 upstream replies per
connection. The candidate and sanitized build each passed 28,000
exchanges. With a single client and a 128-reply limit, 1,000 replies
took eight upstream connections. At most ten idle connections remained.

[D-101](../../../../docs/c-rewrite/decisions.md#d-101--reuse-idle-dns-upstream-tcp-connections-2026-12-15)
limits reuse to ordinary single questions and documents the exception
for stale connections. After EOF or reset before the first response
byte on a reused connection, the proxy may send a fully written lookup
once more within the original deadline. The upstream could see that
read-only query twice. Partial writes and partial replies end the
exchange. The pool never shares signed requests, updates or transfers.

### An upstream that closes after each answer

The [single-query connection test](tcp-investigation.json) under
`one_query_per_stream` used the original and final proxies. In a separate
build of [dnsstub](../../dnsstub/main.go), set `MaxTCPQueries: 1` on
the `dns.Server` instance. This makes the upstream close each TCP
connection after one reply. Run the loopback proxy comparison with
`--tcp-only --duration 8`, one A record, ten clients, a one-second
warmup and seven pairs. Repeat with `--qps 7000`. All 2,541,292 queries
in the timed intervals returned valid answers.

| Offered/s | Queries/s | p50 ms | p95 ms | p99 ms | Proxy CPU µs/query |
| --- | ---: | ---: | ---: | ---: | ---: |
| Capacity | 15,455 → 15,894 | 0.626 → 0.606 | 0.784 → 0.784 | 0.975 → 1.020 | 63.53 → 61.50 |
| 7,000 | 7,000 → 7,000 | 0.188 → 0.384 | 0.953 → 0.952 | 1.212 → 1.182 | 72.50 → 67.14 |

With no opportunity for upstream reuse, median capacity increased
by 2.8%. P95 was 0.784 ms on both builds and p99 rose by 4.6%.
At 7,000 queries/s, p50 rose from 0.188 to 0.384 ms in the medians,
increasing in all seven pairs. P95 differed by 1 µs and median p99
fell by 2.5%. CPU time per query fell in all seven pairs at both loads.
The large gains with persistent TCP upstreams do not carry over to
this workload.

### Trying an immediate write on TCP reuse

A [separate trial](tcp-investigation.json) under `immediate_screen`
used the final proxy as its control. **In this table only**, arrows go
from the final implementation to a discarded alternative. The alternative
sent the query immediately after taking an idle connection. It registered
write interest only if the send would block, saving two epoll interest
changes on successful first sends.

The loopback proxy used a single A record, a one-second warmup and seven
alternating six-second pairs per workload. All 3,506,324 timed requests
succeeded.

| Clients | Offered/s | Queries/s | p50 ms | p95 ms | p99 ms | Proxy CPU µs/query |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | Unlimited | 17,483 → 17,489 | 0.545 → 0.544 | 0.793 → 0.741 | 1.075 → 1.072 | 36.52 → 36.03 |
| 64 | Unlimited | 17,283 → 17,329 | 3.570 → 3.567 | 5.644 → 5.653 | 7.010 → 6.950 | 37.88 → 37.06 |
| 10 | 7,000 | 7,000 → 7,000 | 0.325 → 0.329 | 0.638 → 0.650 | 1.019 → 1.107 | 35.95 → 35.24 |

Median CPU time per query fell by 1.3–2.2% across these three workloads.
Median capacity changed by less than 0.3% at both concurrency levels.
At 7,000 queries/s, p99 rose in five pairs (+8.6% across the medians).
The small CPU difference and inconsistent latency results gave little
reason to maintain a second send path. The final proxy keeps sends
driven by write readiness.

## Allocations through the proxy

A [separate instrumented run](allocations.json) used ten clients, 32
rotating names, a one-second warmup and four measured seconds at 2,000
queries/s. Each process handled 10,001 valid replies including the
readiness probe and warmup. No query failed or was dropped. These runs
are excluded from all timing tables.

| Transport | CNAME | A | Calls/reply | Bytes requested/reply | Change in bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| UDP | 0 | 1 | 11.01 → 5.00 | 1,490 → 1,212 | -18.6% |
| UDP | 0 | 4 | 20.01 → 8.01 | 2,636 → 2,089 | -20.7% |
| UDP | 2 | 4 | 47.02 → 10.02 | 4,283 → 2,726 | -36.4% |
| TCP | 0 | 1 | 21.01 → 11.02 | 3,471 → 2,935 | -15.4% |

The [linker wrappers](../../bench_allocations.h) count application calls
to `malloc`, `calloc`, `realloc` and `strdup` during the event loop. The byte
total includes the full requested size of every resize, even when the
allocation remains in place. It measures allocation traffic. Use the RSS
columns for process memory. Shared library internals are excluded.

## Individual operations

[Raw CPU samples, RSS values and input hashes](routing.json) come from
[run_routing.py](../../run_routing.py) and [routing.c](../../routing.c).
Each process runs one case pinned to CPU 17. The table gives the median
process CPU time per operation across seven alternating pairs. VmHWM is
the median peak resident size in KiB including setup, input data and the
allocator. It cannot be divided by the number of operations.

| Case | CPU per operation | Change | Allocation calls/op | Peak KiB |
| --- | ---: | ---: | ---: | ---: |
| `watch1` | 1192.75 → 1208.81 ns | +1.3% | 1 → 1 | 1,808 → 1,816 |
| `watch10` | 1335.53 → 1283.69 ns | -3.9% | 1 → 1 | 1,808 → 1,816 |
| `watch100` | 2625.58 → 1429.97 ns | -45.5% | 1 → 1 | 1,824 → 1,820 |
| `wire` | 255.46 → 126.91 ns | -50.3% | 6 → 3 | 1,808 → 1,812 |
| `name` | 34.65 → 25.66 ns | -25.9% | 0 → 0 | 1,800 → 1,804 |
| `escaped` | 11.49 → 0.51 µs | -95.6% | 0 → 0 | 1,864 → 1,808 |
| `a` | 102.39 → 63.58 ns | -37.9% | 2 → 0 | 1,848 → 1,896 |
| `miss` | 97.75 → 50.48 ns | -48.4% | 2 → 0 | 1,852 → 1,900 |
| `multi` | 532.22 → 205.87 ns | -61.3% | 8 → 0 | 1,848 → 1,904 |
| `multiglob` | 80.70 → 3.63 µs | -95.5% | 8 → 0 | 2,068 → 2,024 |
| `multiregex` | 159.35 → 37.59 µs | -76.4% | 8 → 0 | 6,984 → 2,384 |
| `chain` | 1822.94 → 732.60 ns | -59.8% | 33 → 0 | 1,848 → 1,896 |
| `rotate` | 8903.66 → 2415.14 ns | -72.9% | 33 → 0 | 14,904 → 10,860 |
| `fanin` | 391.99 → 12.47 µs | -96.8% | 521 → 7 | 2,044 → 2,016 |
| `cache` | 42.99 → 20.17 ms | -53.1% | 180,000 → 60,000 | 15,964 → 7,532 |
| `aliases` | 90.47 → 30.45 ms | -66.3% | 300,000 → 90,003 | 17,372 → 8,956 |
| `snapshot` | 15.68 → 7.79 ms | -50.3% | 200,067 → 50 | 19,604 → 12,016 |
| `json` | 40.18 → 32.58 ms | -18.9% | — | 48,236 → 38,080 |
| `regex` | 148.93 → 124.54 µs | -16.4% | 0 → 0 | 7,216 → 2,264 |
| `wildcard` | 31.81 → 5.75 µs | -81.9% | 0 → 0 | 2,004 → 1,988 |
| `manual` | 36.43 → 6.34 µs | -82.6% | 0 → 0 | 2,004 → 1,980 |
| `keyword` | 29.76 → 10.47 µs | -64.8% | 0 → 0 | 2,004 → 1,984 |
| `sync` | 66.74 → 43.08 ms | -35.5% | 200,160 → 134 | 33,984 → 16,588 |
| `exact` | 25.85 → 5.66 ms | -78.1% | 90,082 → 25 | 20,164 → 9,760 |
| `static` | 14.51 → 2.67 ms | -81.6% | 70,050 → 25 | 20,388 → 10,244 |

A separate untimed build counts application calls to `malloc`, `calloc`,
`realloc` and `strdup`. This excludes shared-library internals such as PCRE2
and cJSON. The JSON case therefore omits the allocation count. Zero applies
only to the measured operation after fixture setup.

With 10,000 namespace rules and 50,000 cached names, the median peak in
`sync` fell by 17,396 KiB (51.2%). In the smaller `a`, `miss`, `multi`
and `chain` processes the peak rose by 48–56 KiB. Application allocation
calls during each of these four measured operations fell to zero.

The `rotate` case revisited 16,384 separate chains. CPU time per query
fell by 72.9% and peak RSS by 27.1%. With four addresses for one owner
and 1,024 patterns, CPU time fell by 95.5% for globs and 76.4% for PCRE2.
These cases exercise matching after decoding, without network I/O.

Replacing a single descriptor and timer pair took 16 ns more (+1.3%).
The baseline was faster in four of seven `watch1` pairs. With 10 active
pairs the median cost fell by 3.9%, and with 100 it fell by 45.5%.
The revised backend used less CPU time in all seven paired runs of
each of the other 24 cases.

- `watch1`, `watch10` and `watch100` replace the oldest of 1, 10 and 100
  active pairs. Each pair consists of a file descriptor and a reusable
  timer. One iteration deletes both registrations and adds them again.
  It uses epoll and timerfd calls without callback dispatch or network I/O.
- `wire` decodes and frees a question and a compressed one-A reply.
- `name` formats the wire name `d000000.bench.example.com.`. The
  `escaped` case formats four labels with 250 data bytes of value 255,
  filling a 255-byte wire name including the root.
- `multi` matches four consecutive A records with one exact name.
  `multiglob` and `multiregex` do the same with 1,024 imported globs or
  regular expressions. Only the last pattern matches. Each operation
  emits four actions and checks the matching name and address sum.
- `a` and `miss` pass one decoded A record through a warm cache, with one
  enabled exact-name rule that matches or misses. `chain` uses two CNAMEs
  and four A records. It checks four final writes with twelve attempts.
- `rotate` fills the cache with 16,384 different two-hop CNAME chains
  and four A records per final name. It then visits the chains twice
  in a fixed permutation. Only the first name matches the namespace
  rule. Each timed call updates the five-byte labels, traverses the
  populated cache and checks the same twelve attempts as `chain`.
- `fanin` is a stress case with 512 aliases pointing to the same name.
  Only the last alias matches.
- `cache` inserts 60,000 distinct address records and expires them.
  `aliases` does the same for 30,000 address and 30,000 CNAME records.
- `snapshot` builds and frees a matching snapshot from a 50,000-rule
  subscription. `json` builds, encodes and releases its API representation.
- `regex`, `wildcard`, `manual` and `keyword` alternate a miss with a hit
  on the last of 1,024 patterns. Compilation precedes timing. The imported
  and manual globs use the same single-star form `host*.ruleN.test`.
  The keyword case uses the imported two-star form `*ruleN.*` with
  one literal substring.
- `sync`, `exact` and `static` call the production ruleset and ipset
  reconciliation code with 10,000 rules and 50,000 warm cache names.
  Namespace rules match 50,000 hosts, exact rules match 10,000, and static
  /32 rules supply 10,000 permanent hosts. The in-memory transport returns a
  matching live list. Unexpected staging fails the run.

### Allocation counts on 32-bit big-endian MIPS

The [MIPS measurements](mips-allocations.json) use the same input and
`routing.c` under QEMU user mode. Each build ran every case twice for
one iteration in a fresh process. Both counts and requested bytes
matched across repeated runs. The binaries used a MIPS glibc sysroot
with dynamic glibc. PCRE2 and cJSON were linked from target archives,
so these counts include direct calls from those libraries. Do not
compare them directly to the host counts. The table omits CPU time
and RSS because emulation affects both.

| Case | Calls per operation | Requested bytes per operation | Change in bytes |
| --- | ---: | ---: | ---: |
| `wire` | 6 → 3 | 880 → 888 | +0.9% |
| `chain` | 33 → 0 | 765 → 0 | -100.0% |
| `rotate` | 33 → 0 | 891 → 0 | -100.0% |
| `fanin` | 521 → 7 | 15,742 → 8,128 | -48.4% |
| `cache` | 180,000 → 60,000 | 11,502,230 → 3,822,230 | -66.8% |
| `aliases` | 300,000 → 90,003 | 10,374,460 → 4,846,026 | -53.3% |
| `snapshot` | 200,067 → 50 | 8,056,031 → 5,242,838 | -34.9% |
| `json` | 600,040 → 300,033 | 35,106,943 → 32,168,024 | -8.4% |
| `sync` | 200,160 → 134 | 22,170,368 → 14,817,848 | -33.2% |
| `exact` | 90,082 → 25 | 6,616,420 → 3,191,552 | -51.8% |
| `static` | 70,050 → 25 | 5,904,812 → 3,191,552 | -45.9% |

The MIPS decoder requested eight extra bytes across two messages.
Recording ownership adds four bytes per message on this ABI. The
decoder made three allocation calls instead of six for this fixture.
The 10,000-rule namespace reconciliation case requested 33.2% fewer
bytes, and the cache cycle requested 66.8% fewer. Zero for `chain`
covers only the already-decoded pipeline operation.

The disassembly in `domain_hash_loop` shows the cache bucket computation
from MIPS GCC at `-O2`. In the baseline, each byte in the hash loop took
11 instructions including the branch delay slot. Preserving only the
low bits used by the index brought the count to five. This is a static
instruction count. The effect on device throughput has not been measured.

For this check, use the source list and C flags in
[the native runner](../../run_routing.py), a MIPS O32 big-endian
cross compiler, target headers, a target sysroot and `-latomic`.
Define `COUNT_ALLOCATIONS` and wrap the same four allocator functions.
Run `qemu-mips -L "$MIPS_SYSROOT" "$binary" "$case" 1` for each case,
with the target loader at `$MIPS_SYSROOT/lib/ld.so.1`.

## Memory failures and daemon reloads

[Fault-injection results](failures.txt) show leaks at three allocation sites in
the group builder and five in the subscription builder. The original
builders also returned partial trees in 63 and 69 trials respectively.
We failed one cJSON allocation per run. The revised builders released
every detached tree and returned no partial results. The permanent
[regression test](../../../../src/backend-c/tests/unit/test_rules_json.c)
checks seven builders. The same results file records an independent
subscription length probe and ordered cache comparison. An oversized
`Content-Length` now stops the transfer before the application grows its
buffer. The baseline allocated up to 8 MiB. Sizes at the limit, chunked
bodies and unknown lengths were checked separately. Growth in process RSS
alone would not prove a leak.

### Memory owned by the DNS cache

[This fixture](../../cache_lifetime.c) counts blocks that the cache
still owns at each checkpoint. The [live byte counts](cache-lifetime.json)
include the empty cache itself. They exclude allocator metadata, the
measurement headers, other parts of the daemon and kernel memory.
Both revisions ran two successive batches per case. Each chain has two
CNAMEs plus the final name. Full expiry occurred at 14 seconds of simulated
time. The sparse case kept one source and one address past the first second.

| State | x86-64 live bytes | 32-bit MIPS live bytes |
| --- | ---: | ---: |
| 60,000 names, one A each | 12,220,984 → 4,534,872 | 11,240,496 → 3,557,440 |
| 18,000 chains, one A and one AAAA | 11,002,984 → 7,185,944 | 8,822,496 → 5,662,976 |
| 16,384 chains, four A and four AAAA | 12,115,992 → 9,701,432 | 10,129,424 → 8,307,744 |
| 4,096 aliases, 4,096 IPs on one target | 659,614 → 501,942 | 557,170 → 402,558 |
| One alias and one IP remain | 205,069 → 35,072 | 168,145 → 17,592 |
| All records expired | 40,984 → 34,872 | 20,496 → 17,440 |
| After cache destruction | 0 → 0 | 0 → 0 |

With 60,000 single-address names the cache held 62.9% fewer bytes
on x86-64 and 68.4% fewer on MIPS. The savings were smaller for
multi-address names. After partial expiry in the sparse case, the
x86-64 baseline still held 164,085 bytes above the empty cache. The new
cache held 200 bytes above its empty size. Both versions returned to one
empty cache block after full expiry and zero blocks on destruction.

The [build example](../../README.md#routing-cache-and-rule-updates)
uses GNU linker wrappers for the cache translation unit. Set `src` to
the corresponding backend directory for each run. For MIPS use the same
target toolchain and loader as for the allocation measurements above.

### Mixed DNS traffic and automatic refreshes

In a [longer test](mixed.json), three independent guests each ran one
daemon for 60 one-minute rounds. The guests ran concurrently on separate
CPU sets. We collected memory and descriptor counts only. The builds
used two enabled blackhole subscriptions with 2,048 namespace rules
each, an additional TTL of zero, the default upstream connection limit
of ten per transport and `logLevel: error`.

- At startup and once per minute, the daemon fetched both lists from a
  local HTTP stub. One list stayed the same. The second cycled through
  a matching list, a nonmatching list, the matching list again and HTTP
  404. The API check verified both lists each round, including stable IDs
  across unchanged and failed fetches.
- Two seconds into each round, four UDP clients offered 512 queries/s
  in total and four TCP clients offered 128 queries/s. Both loads ran
  for 42 seconds. Each combination of transport and round had a different
  name prefix and sampled from 2,048 names. Each upstream answer contained
  two CNAMEs, four A records and four AAAA records with five-second TTLs.
- At second 25 and just after the clients finished, we checked the exact
  membership of all four IPv4 and IPv6 sets. At second 58, we checked
  that all were empty. Each checkpoint also recorded resident, anonymous
  and private dirty memory, thread count and descriptor counts.
  The idle samples follow about 14 seconds without client traffic.

The two middle RSS columns show median idle RSS for the first and last
ten rounds. The final and peak columns use the last idle sample. Memory
values are KiB. The descriptor ranges cover all 60 idle samples.

| Build | UDP replies | TCP replies | Early RSS | Late RSS | Final RSS | Peak | FDs | Sockets |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 1,290,240 | 322,560 | 18,364 | 18,948 | 18,948 | 19,292 | 24–28 | 11–12 |
| Candidate | 1,290,240 | 322,560 | 18,182 | 18,672 | 18,672 | 18,672 | 24–29 | 11–12 |
| Candidate with sanitizers | 1,290,240 | 322,560 | 99,194 | 104,908 | 103,820 | 111,008 | 26–28 | 12 |

All 4,838,400 measured replies passed. Each process fetched both lists
60 times, including 15 expected HTTP 404 responses on the rotating list.
The API, set membership and expiry checks passed in every round. The
sanitized process exited without sanitizer errors or a leak report.

The candidate's idle RSS reached 18,672 KiB in round 37 and stayed
there through round 60. The baseline reached 18,948 KiB in round 45.
The final difference was 276 KiB. This mixed workload had a smaller
working set than the 54,000-name expiry test.

The candidate had 12 open sockets at every idle sample from round 2
onward. The remaining descriptors comprised eight other descriptors
and five to nine timerfds. From round 41 through round 60 all idle
samples had 29 descriptors, including nine timers. The event loop
keeps a bounded pool of reusable UDP timers. None of the three
processes grew beyond three threads at idle.

### Timeouts and shutdown

The [descriptor check](timeout-cleanup.json) used the loopback fixture
with 100 slots and a one-second timeout. For each build, open 32 TCP
connections that send a single prefix byte, 32 that receive only a
partial upstream frame and 32 UDP exchanges with a silent upstream.
After the last datagram arrives, allow the proxy to finish registering
its timer before sampling `/proc/PID/fd`. Let five waves expire and stop
the proxy during the sixth.

In all three builds, each wave reached 130 sockets and 96 timers.
After each timeout wave, only the two listeners and D-88's 32 reusable
timers remained. The baseline passed this check. The sanitized
candidate also stopped cleanly with all 96 exchanges pending.

### Changing and failing subscriptions

A separate [150-second test](soak.json) ran the full daemon in fresh
x86-64 Linux guests with no external network, three vCPUs and 2 GiB RAM.
Each used the same two-CNAME local stub, 5,000 rotating names, changing
and failing HTTP subscriptions, and seven SIGHUPs. Runtime routing groups
were disabled. The one-minute timer scheduled three refresh rounds. The
bounded worker queue rejected three scheduling attempts. The list count
records HTTP responses from the stub. It does not verify that each update
reached the active configuration.

| Build | Valid DNS answers | Final VmHWM KiB | Final RSS KiB | Changing lists | Fetch errors | Reloads |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 6,070,684 | 23,932 | 23,932 | 3 | 9 | 7 |
| Candidate | 7,913,162 | 13,200 | 13,200 | 3 | 9 | 7 |
| Candidate with sanitizers | 4,283,343 | 86,684 | 86,684 | 3 | 9 | 7 |

All three runs ended cleanly. The sanitizer run reported no leaks or
other memory errors. Each build ran once.
The query counts verify that the proxy stayed active under load.
VmHWM is the kernel value read at the end, stored separately from the
periodic RSS series. The highest sanitized build RSS sample exceeded the final VmHWM by 4 KiB.
Sanitizer quarantine and shadow memory
influence RSS. This short exercise cannot establish long-term stability.

### Repeated rule replacement with a warm cache

The [reload test](reload.json) ran each build once in the same isolated
guest configuration as the live ipset test. Warm the cache with two
20-second UDP runs against a compressed two-CNAME, four-A upstream.
Use ten clients, `-qps 5000 -ndomains 10000` and
`-pattern 'a.d%06d.bench.example.com.'`, then repeat with the prefix
`b.`. All 600,000 timed queries succeeded across the three builds.

Stop the load generator. Atomically replace the YAML 50 times and send
SIGHUP after each replacement. Odd iterations change all 10,000 namespace
rules from `.bench.example.com` to `.spare.example.com`. Even iterations
restore the original rules. After each reload, read
`GET /api/v1/groups/aa000001/rules`, check every rule and compare the
response hash with earlier responses for the same state. Both hashes
agreed across builds. The IPv4 set emptied on each odd iteration and
regained all four addresses from the cache on each even iteration. The
IPv6 set stayed empty.

| Build | Warm RSS KiB | First reload KiB | Final RSS KiB | Peak KiB | Last ten RSS KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 31,680 | 54,852 | 65,364 | 65,364 | 65,364–65,364 |
| Candidate | 24,724 | 48,020 | 49,988 | 49,988 | 49,984–49,988 |
| Candidate with sanitizers | 110,808 | 136,664 | 139,252 | 155,304 | 137,528–139,260 |

Peak RSS fell by 15,376 KiB (23.5%) in this run. Over the last ten
reloads the baseline's RSS held steady and the candidate's varied by
4 KiB. All three builds completed all 50 changes with three threads.
The sanitizer run exited without a leak report. These samples do not
exclude leaks over a longer period.

### Refreshing one of two active subscriptions

The [subscription refresh test](subscription-refresh.json) used the
same guest, with no manual groups. Configure two enabled subscriptions
on `blackhole`, set the interval to zero and supply the same list from
a loopback HTTP stub. Each list contains 10,000 lines in the form
`DOMAIN-SUFFIX,d%06d.bench.example.com`, starting at zero. Refresh both
via `POST /api/v1/subscriptions/{id}/sync?save=false`. Use the warmup
above with only the `a.` prefix, 15 seconds and 2,000 queries/s.

Stop the DNS load. Update just the second subscription 100 times by
passing a URL in the POST body. Alternate between a list with `spare`
in place of `bench` and the original list. Check every returned rule
and the IPv4 and IPv6 sets for both subscriptions. The first subscription
kept its four addresses. The second alternated between zero and four
addresses.

Every fifth round, fetch the same list again and verify that its rule
IDs stay unchanged. Then request a missing list. The API returned 502
on all 20 such requests per build. After each error, read back both
subscriptions and check both URLs, all 20,000 rules and their IDs,
and both IPv4 and IPv6 sets. All checks passed.

| Build | Warm RSS KiB | Final RSS KiB | Peak KiB | Last ten RSS KiB | Open descriptors |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 32,392 | 44,044 | 53,236 | 44,044–44,904 | 37–39 |
| Candidate | 27,944 | 36,992 | 45,172 | 36,992–38,892 | 38 |
| Candidate with sanitizers | 130,848 | 165,176 | 173,504 | 165,176–168,960 | 42 |

Peak RSS fell by 8,064 KiB (15.1%) and final RSS fell by 7,052 KiB
(16.0%) in this run. Open descriptors stayed at 38 for the candidate
and 42 under sanitizers. The baseline had 37 except at sample 32, when
it had 39. The number of cached timer descriptors can vary with warmup.
The sanitized process exited without a leak report.

## Findings behind the measurements

The [development samples](development.json) preserve an earlier run
that already used the TCP pool, before the changes to owner matching
and cache storage. In that earlier guest run, at 5,000 TCP queries/s,
median p50 increased from 230 to 307 µs and median p95 from 597 to
769 µs. That build also completed an earlier 60-round test of DNS
traffic and subscription changes. The earlier series and the separate
cache layout trial are excluded from all final comparisons.

- The loop previously searched a linked list for each descriptor or
  timer, then scanned it again to unlink the entry. A fixed index of
  64 chains now identifies the matching link by type and number. It
  costs 512 bytes of pointers on x86-64. Each watch stores one callback
  in a union. A completed exchange also unlinks directly.
- UDP uses the receive buffer through the first send and copies a request
  only if more work remains. TCP keeps a single registration per socket.
  The receive callback previously had an unreachable connect branch.
  One callback now serves both reads and partial writes per socket.
  Dedicated streams release the request after sending. Reusable streams
  retain at most 284 request bytes through validation. The upstream
  buffer can become the client frame for an equal-sized response.
- Warm DNS matching formerly copied alias strings and address lists for
  each record. Cache views now borrow them for the synchronous loop turn.
  Reverse CNAME lookup uses the one-target-per-name invariant to avoid a
  growing search through previously visited strings. A run of consecutive
  A or AAAA records with identical owner bytes reuses the first match or
  miss in each of up to 32 groups. Every address keeps its own TTL. Any
  CNAME ends the run. Larger snapshots still match per record.
- A domain with a single address and no outgoing CNAME stores the address
  in the node. On receiving a second IP or a CNAME, it moves the first IP
  to a list. Cleanup can undo this transition or release the list even
  when a CNAME remains. The reverse index now uses 256 to 16,384 buckets.
  This adds up to 128 KiB of bucket storage on a 64-bit system at maximum
  size. It keeps source order intact across both growth and shrinkage.
- The DNS text formatter reserves space per label and writes decimal
  escapes directly. Both the cache and the exact matcher calculate the
  original hash at the machine word size, retaining the low bucket bits.
- Exact rule synchronization uses the domain hash table directly. Static
  subnets need no list of names. The construction indexes are released
  before ipset normalization, and TTL filtering compacts the lists in place.
- Building a subscription matcher skips a temporary copy of its rules.
  Each group reuses one PCRE2 workspace. A glob with a single star between
  literals compares its ends directly. Two boundary stars enclosing
  a nonempty literal allow a substring search. Imported keywords share
  one ASCII case conversion per group for names up to 255 bytes. Other
  globs still use the general matcher.
- The daemon already builds its DNS snapshot before kernel setup. The app
  reuses this snapshot at startup. Subscription refreshes build from
  typed rules and discard unchanged downloads before switching state.
  Interface route requests share one builder and retain their own
  kernel error handling.

The audit found no in-tree callers of
`mt_queue_capacity`, `mt_nl_watcher_create` and `mt_dns_client_table_add`.
Only profile route tests call `mt_ipset_to_link_on_addr_change` directly.
All four remain available. The GCC host build still defines all 537
previous `mt_*` symbols. This is a symbol check only. Internal struct
layouts changed. See [D-100](../../../../docs/c-rewrite/decisions.md#d-100--keep-routing-state-and-rule-responses-consistent-on-allocation-failure-2026-12-15)
for ownership and error handling,
[D-102](../../../../docs/c-rewrite/decisions.md#d-102--match-consecutive-dns-addresses-for-one-owner-once-2026-12-15)
for owner matching and
[D-103](../../../../docs/c-rewrite/decisions.md#d-103--keep-one-dns-address-in-its-domain-node-2026-12-15)
for the cache layout and ordering.

## Regression checks

- [Memcheck and equivalence results](failures.txt) cover 20 unit test
  programs, 6,821,020 allocations and the same number of frees. Each
  program exited with zero held bytes and no unexpected file descriptors.
  Running multiple copies of the subscription tests exposed a separate
  test fixture leak on a failed listen. Both failure paths now have tests.
- A comparison against the baseline matched on one million cache
  operations, including name order and TTLs. Four additional sweeps grew
  the cache to 49,152 names and expired addresses and aliases in stages.
  Both checks agreed across x86-64 and big-endian MIPS. One million
  comparisons of presentation names agreed on status and all successful
  strings. A separate comparison checked 360,000 single-pattern and
  360,000 grouped lookups on 40,000 generated wildcard patterns.
- Native GCC builds with warnings as errors ran 105 test programs in
  the default configuration and 110 with `ENTWARE_KN=1`. Both configurations
  also passed under Clang with ASan, leak detection and UBSan.
- An isolated guest ran the differential suite against unchanged golden
  files, including 44 HTTP steps. Only the three documented PCRE2
  differences appeared. Both legacy and nft iptables frontends passed
  live ipset, recovery and DNS queue checks. The guest also exercised
  the profile route and ipset cases skipped in unprivileged host runs.
- Eighteen test programs ran with QEMU MIPS big-endian and glibc.
  They include transport, timer, cache, matching, wire-format, netlink,
  rule update and serialization checks. The live ipset case ran in the
  x86-64 guest. DNS fixtures capture `sendmsg` at the source call so that
  32-bit glibc's redirect to `__sendmsg64` cannot bypass the test.
- A separate x86-64 musl 1.2.4 build ran all 105 default test programs
  with its own libraries. GCC used `-Werror -Wno-error=sign-conversion`
  for that build. The system `CMSG_NXTHDR` macro triggers the same signed
  mask warnings in the proxy and observer on both revisions. Clang also
  ran all 105 musl test programs with the default warning settings. None
  of these checks exercise device firmware or package installation.
- A loopback check compared 48 replies per binary byte for byte. It
  combined IPv4 and IPv6 clients and upstreams, UDP and TCP, both AAAA
  filter settings and A, AAAA and local PTR requests.
- All seven fuzz targets ran 200,000 inputs each. Static analysis completed
  with cppcheck and clang-tidy. Comparing diagnostic text per file against
  the same baseline configuration found 123 existing warnings and no new
  ones, down from 128. A Clang 18 syntax check with
  `-Wunreachable-code-aggressive -Wunused -Wunneeded-internal-declaration`
  ran against the generic and Keenetic source lists from the Makefile.
  It produced no diagnostics on either revision.

## Reproduction

The host reported an Intel Core i9-10900X, Linux 7.0.0-44-generic,
glibc 2.39, GCC 13.3.0 and Go 1.23.1. Select available separate logical
CPUs and free loopback ports. Use matching build dependencies and isolated
source directories for both proxy builds. The proxy build helper recreates
its own `build/perf-compare` directory.

```sh
tmp=$(mktemp -d)
python3 tools/bench/run_routing.py --cpu 17 --pairs 7 --output "$tmp/routing.json"

# BASE and CANDIDATE point to separate source checkouts.
# Build dnsload and dnsstub as described in tools/bench/README.md.
cp tools/bench/run_dns_host_compare.py tools/bench/dns-proxy-host.c tools/bench/bench_allocations.h "$tmp/"
sed 's/address: 0.0.0.0/address: 127.0.0.1/g' tools/bench/dns_compare.py > "$tmp/dns_compare.py"
python3 "$tmp/run_dns_host_compare.py" --build-only \
    --baseline-source "$BASE" --candidate-source "$CANDIDATE" \
    --baseline "$tmp/old" --candidate "$tmp/new"
python3 "$tmp/run_dns_host_compare.py" --baseline "$tmp/old" --candidate "$tmp/new" \
    --dnsstub "$PWD/.build/bench/dnsstub" --dnsload "$PWD/.build/bench/dnsload" \
    --rules 10000 --names 1024 --repeats 7 --duration 10 --warmup 1 \
    --proxy-cpu 17 --stub-cpu 15 --loader-cpu 16 \
    --port 23553 --upstream-port 25399 --output "$tmp/results"
```

For the 64-client test add `--concurrency 64` and use `--duration 8`
with a fresh output directory. For counts add `--count-allocations` to
both commands. Use separate binary and output paths, ten clients and
`--names 32 --repeats 1 --qps 2000 --duration 4`.

For the optional scheduling diagnostic, apply the
[measurement patch](dnsload-timing.patch) to a disposable copy of
`dnsload` on Linux. The patch records positive fixed-rate runs only.
The ordinary load generator and both proxy builds stay unchanged.

```sh
(
    cd tools/bench
    mkdir -p "$tmp/paced/dnsload"
    cp go.mod go.sum "$tmp/paced/"
    cp dnsload/main.go "$tmp/paced/dnsload/"
    patch -d "$tmp/paced" -p1 < results/routing-2026-12-15/dnsload-timing.patch
    cd "$tmp/paced"
    gofmt -w dnsload/main.go dnsload/timing.go
    go build -o "$tmp/dnsload-paced" ./dnsload
)
```

Use the same host commands with `--dnsload "$tmp/dnsload-paced"`,
`--tcp-only --duration 12 --qps 7000` and new output paths for each
run. Set `MT_PACER=sleep` for one series and `MT_PACER=timerfd` for the
other. The equivalent guest diagnostic uses `-proto tcp -duration 12s`
and `-qps 5000`, two CNAMEs and four A records. Apply the same setting
to the one-second warmup. Each run uses ten clients.

For the full daemon comparison, use the two `magitrickled-c` executables
from those `build/perf-compare` directories and the loopback YAML generated
by the host run. The measured guest used 2 GiB, three virtual CPUs,
Linux 7.0.0-44-generic, iptables-legacy 1.8.10 and ipset 7.19.
QEMU had no network adapter and ran on host CPUs 12–14. Each repetition
used a fresh network namespace with loopback up in the disposable guest.
Pin the daemon to guest CPU 0, the upstream to CPU 1 and the load generator
to CPU 2. Set `GOMAXPROCS=1` for both Go programs.

1. Use `dnsstub -listen 127.0.0.1:25399 -compress -cname C -answer-count A`
   with C and A from the table. Probe it before starting the daemon with
   `--config` and a fresh copy of the YAML.
2. Probe the daemon. Warm for one second, then run
   `dnsload -server 127.0.0.1:23553 -proto PROTO -ndomains 1024 -concurrency 10 -duration 10s`.
   Use the same protocol for probes, warmup and load.
3. Check `mt_aa000001_4` and `mt_aa000001_6` in `ipset save` after warmup
   and after the timed load. Check the contiguous IPv4 range starting at
   `10.99.0.1` and the TTL using the criteria in
   [the emulator comparison](../../../ci/router-emulator-compare.py).
   Read process ticks from `/proc/PID/stat` and RSS from `/proc/PID/status`
   before and after load. Require a clean daemon shutdown.

Run [the subscription fault test](../../run_c_subscription_fault_soak.sh)
only in a disposable guest, with the same script and stub for all three builds.
The measured guests used `DURATION=150 SAMPLE_INTERVAL=5 MT_BENCH_PREBUILT=1`.
The sanitizer guest set `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:quarantine_size_mb=32`
and `UBSAN_OPTIONS=halt_on_error=1`. Live kernel integration was checked
separately using the differential and kernel test suites with both
iptables frontends.

The [expiry driver](expiry-guest.py) runs in the same disposable guest
setup with `mt_pair=1` on the kernel command line. Place it alongside
`config.yaml` and the corresponding executable, named `baseline`,
`candidate` or `sanitized`. Use `unshare --net python3 expiry-guest.py candidate 100`
for the long run. Replace 100 with 6 for the initial check or 8 for the
allocator diagnostic.

For the diagnostic only, set `probe` to the absolute path of
`allocator-probe.c`, `obj` to a new object file path and `out` to a new
binary path in a temporary directory. From each checkout's
`src/backend-c` directory, use the same glibc host toolchain as the
regular build and link the test wrapper as follows.

```sh
gcc -std=c11 -D_POSIX_C_SOURCE=200809L -O2 -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -c "$probe" -o "$obj"
make -f Makefile -f - BUILD=perf-compare CFLAGS_EXTRA=-Werror \
    OBJ="$obj" OUT="$out" probe-allocator <<'MAKE'
.PHONY: probe-allocator
probe-allocator: $(LIB_OBJS) $(MAIN_OBJ)
	$(CC) $(LDFLAGS) -Wl,--wrap=mt_cache_cleanup -o "$(OUT)" "$(OBJ)" $^ $(LDLIBS) $(DEP_LIBS)
MAKE
```

For the 100-batch allocator check on the final build, use a copy of
`allocator-probe.c` and change only `cycle == 8` to `cycle == 100`.
Run the expiry driver for 100 cycles with that diagnostic binary.

For the refill test use the final checkout, set `probe` to the absolute
path of `allocator-refill.c`, select new output paths and repeat the
same build. Use the result as `candidate` and run the expiry driver
for 18 cycles. These wrappers are diagnostic tools for the glibc host only.

For the ASan allocation check use the final checkout, a fresh object
path and output path, and the absolute path of `allocator-live.c` as
`probe`. Build with Clang 18 and the sanitizer runtime. Run the expiry
driver with the resulting binary as `sanitized` for 60 cycles.
The separate `.control` binary omits the diagnostic wrapper.

```sh
clang -std=c11 -D_POSIX_C_SOURCE=200809L -g -O1 -fno-omit-frame-pointer \
    -fsanitize=address,undefined -Wall -Wextra -Wpedantic -Werror \
    -Iinclude -c "$probe" -o "$obj"
make -f Makefile -f - BUILD=asan-host CC=clang \
    OPT='-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer' \
    LDFLAGS='-fsanitize=address,undefined' OBJ="$obj" OUT="$out" probe-live <<'MAKE'
.PHONY: probe-live
probe-live: $(LIB_OBJS) $(MAIN_OBJ)
	$(CC) $(LDFLAGS) -o "$(OUT).control" $^ $(LDLIBS) $(DEP_LIBS)
	$(CC) $(LDFLAGS) -Wl,--wrap=mt_cache_cleanup -o "$(OUT)" "$(OBJ)" $^ $(LDLIBS) $(DEP_LIBS)
MAKE
```

For the [delayed upstream script](delayed-guest.py), add `mt_delay=1`
to the disposable guest's kernel command line. Use the guest setup
above with `ip`, `tc`, `unshare`, the `veth` and `sch_netem` modules,
`dnsstub`, `dnsload`, the host comparison's loopback `config.yaml` and
both daemons named `baseline` and `candidate`. Keep the script in the
same directory. The script starts a fresh pair of network namespaces
for every trial and uses documentation addresses within those namespaces.

```sh
unshare --net python3 delayed-guest.py 12 7
```

Run the [mixed workload script](mixed-guest.py) in a disposable guest
as above with `mt_mixed=1` on its kernel command line. Place the script,
the host run's loopback `config.yaml`, `dnsload`, `dnsstub` and a daemon
binary named `baseline`, `candidate` or `sanitized` in one directory.
With loopback available, ipset modules loaded and iptables-legacy
selected, run the following from that directory in a fresh guest per
build. Change the binary name to match the build.

```sh
unshare --net python3 mixed-guest.py candidate 60
```
