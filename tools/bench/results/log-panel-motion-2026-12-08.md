# Log-panel motion: historical baseline / e9a770c comparison

Date: 2026-12-08. The [complete JSON report](log-panel-motion-2026-12-08.json)
retains every normal, repeated and CPU4 report without rounding. Tables round
milliseconds to one decimal place. Intermediate candidates are excluded.

The measured candidate is **`e9a770cb78bd9bf3105df0582d326b7f2773d336`**.
Throughout this report, “final” means that historical candidate. All metrics,
hashes and validation counts below belong to that revision.

The subsequent follow-up omits absent optional fields at backend emission and
removes the duplicate UI filter. Its animation implementation is unchanged, but
**no new performance measurement series was run for the follow-up**. These
results must not be presented as measurements of the updated source or bundle.

## Conditions and provenance

- Baseline: `8fb3f8b528773c46ccb0705ca3702320fb774342`. Final: `e9a770cb78bd9bf3105df0582d326b7f2773d336`; historical source and production asset SHA-256 values are in the JSON.
- Baseline assets: `index-DBQYhEOb.js`, `index-fQNuioBv.css`; final assets: `index-xovhIRfn.js`, `index-Cg_muy8h.css`.
- Bun 1.4.5, production builds, headless Chromium 148.0.7778.96, Linux x86_64. No simultaneous test/build/browser jobs during measurement.
- Each scenario: 10,000 initial records, 20 new synthetic SSE records/s, idle phase, four expand/collapse cycles, six rapid toggles at 55ms intervals. Background effects remain at application defaults.
- Normal runs use CPU×1. One full run per version covers six scenarios; two additional alternating pairs repeat desktop `nowrap-tail` and `wrap-tail`. `wrap-middle` and mobile remain single-run.
- Duration remains **240ms**. Final uses transform-only reveal wrappers, `ease-in-out`, non-scrollable `overflow:clip` masks, and the browser's pending animation start.
- All retained runs use the same geometry/coverage probe. The final harness adds optional `--trace` capture and report metadata; CPU4 captures used an equivalent scratch copy before the switch was added. Both harness hashes are recorded.
- The recorded harness hashes refer to the measured version, whose synthetic line included `profile=`. The current harness omits that empty token; its fixture change was not remeasured and does not replace the historical hash.

## Full normal run: all six scenarios

Values are **baseline → final**. `Cycles` means four complete expand/collapse
cycles; `Reversals` is the rapid-toggle phase. The JSON also retains every idle
phase. Idle gaps over 25ms total 0 → 3 in this full-run pair.

| Viewport | Mode | Phase | p95 rAF, ms | Maximum rAF, ms | Gaps >25ms |
| --- | --- | --- | ---: | ---: | ---: |
| 1280×900 | `nowrap-tail` | Cycles | 16.8 → 16.8 | 33.3 → 116.7 | 3 → 5 |
| 1280×900 | `nowrap-tail` | Reversals | 16.7 → 16.8 | 16.8 → 16.8 | 0 → 0 |
| 1280×900 | `wrap-tail` | Cycles | 16.7 → 16.7 | 16.8 → 50.1 | 0 → 1 |
| 1280×900 | `wrap-tail` | Reversals | 16.8 → 16.7 | 33.3 → 16.8 | 1 → 0 |
| 1280×900 | `wrap-middle` | Cycles | 16.8 → 16.7 | 33.4 → 16.8 | 2 → 0 |
| 1280×900 | `wrap-middle` | Reversals | 16.7 → 16.7 | 16.7 → 16.7 | 0 → 0 |
| 390×844 | `nowrap-tail` | Cycles | 16.7 → 16.7 | 16.8 → 33.4 | 0 → 1 |
| 390×844 | `nowrap-tail` | Reversals | 33.3 → 16.8 | 33.3 → 16.8 | 2 → 0 |
| 390×844 | `wrap-tail` | Cycles | 16.8 → 16.8 | 50.1 → 16.8 | 1 → 0 |
| 390×844 | `wrap-tail` | Reversals | 33.3 → 16.8 | 33.4 → 33.3 | 2 → 1 |
| 390×844 | `wrap-middle` | Cycles | 16.8 → 16.7 | 33.4 → 33.3 | 2 → 1 |
| 390×844 | `wrap-middle` | Reversals | 16.8 → 16.7 | 16.8 → 16.8 | 0 → 0 |

Across all full-run phases, gaps over 25ms total **13 → 12**, while gaps over
50ms total **1 → 4**. The final run has three long tasks: **113, 67 and 63ms**.
Both versions have zero detected uncovered areas and zero page errors; at most
107 log rows are mounted. These findings do not establish a uniform rAF improvement.

## Desktop repeats: three observations per version

Pair 1 is the desktop subset of the full runs above. Pair 2 and pair 3 ran in
the order baseline2, final2, baseline3, final3. The table shows cycle-phase
**median [minimum–maximum]**; the JSON includes all phases and individual samples.
CDP task/layout durations below are converted from seconds to milliseconds.

| Mode | Metric | Baseline | Final |
| --- | --- | ---: | ---: |
| `nowrap-tail` | p95 rAF, ms | 16.8 [16.8–16.8] | 16.8 [16.8–16.8] |
| `nowrap-tail` | Maximum rAF, ms | 33.4 [33.3–50.1] | 50.0 [33.5–116.7] |
| `nowrap-tail` | Gaps >25ms | 5.0 [3.0–6.0] | 4.0 [2.0–5.0] |
| `nowrap-tail` | Task time, ms | 1297.7 [1278.1–1309.8] | 1196.0 [1166.0–1430.9] |
| `nowrap-tail` | Layout time, ms | 54.8 [52.6–60.0] | 59.1 [57.0–74.7] |
| `wrap-tail` | p95 rAF, ms | 16.7 [16.7–16.8] | 16.7 [16.7–16.8] |
| `wrap-tail` | Maximum rAF, ms | 16.8 [16.8–33.3] | 16.8 [16.8–50.1] |
| `wrap-tail` | Gaps >25ms | 0.0 [0.0–1.0] | 0.0 [0.0–1.0] |
| `wrap-tail` | Task time, ms | 1051.0 [1044.4–1107.9] | 1032.0 [1015.0–1092.6] |
| `wrap-tail` | Layout time, ms | 35.0 [34.5–37.0] | 40.1 [38.9–46.1] |

The two final desktop repeats contain no long tasks, but the first final run
remains in the statistics. Baseline repeat2 also has a **55ms idle long task**.
Cycle task-time medians fall in both modes while layout-time medians rise;
p95 stays essentially unchanged. Phase length and incoming-record counts vary,
so lower task totals alone do not establish lower CPU work per second. Three
observations cannot quantify hardware-wide tail-latency guarantees.

## Separate CPU×4 traces

Both traced runs use the same categories and throttling. Counts below cover
the eight ordinary panel transitions; rapid reversals are excluded from these
transition counts. Paint time and Raster CPU cover the whole trace.

| Metric | No wrap: baseline → final | Wrap: baseline → final |
| --- | ---: | ---: |
| Viewport Paint events in eight transitions | 78 → 8 | 86 → 8 |
| Panel animation failure status records | 16 → 0 | 16 → 0 |
| Main-thread Paint interval union, ms | 540.9 → 463.8 | 308.7 → 313.0 |
| RasterTask thread CPU, ms | 347.6 → 199.2 | 221.9 → 162.1 |
| Layer creations during four cycles | 44 → 72 | 44 → 72 |

Old panel/search animations report unsupported `clip-path`; final panel
animation status records all have `compositeFailed: 0` (48 records per mode).
Each final viewport/reveal/content wrapper has one initial Paint per transition.
This supports removal of repeated panel repaint during motion. It does not
mean all paint work disappears: wrapped full-trace Paint union rises slightly
and layer creation count increases. Nested Paint durations must not be added
as independent CPU work; the JSON records the interval-union method and hashes.

Main-thread delays remain under CPU×4: total long tasks **33 → 30** across both
scenarios and all phases. Cycle p95 is 83.3 → 83.4ms without wrapping and
66.7 → 83.4ms with wrapping; maximum cycle rAF grows 233.3 → 266.7ms and
150.0 → 183.4ms respectively. Final uncovered-area samples are zero; baseline
has one during rapid wrap reversal. The trace improvement is compositor/paint
behavior, not an across-the-board latency reduction.

For the final ordinary transitions, the first viewport Paint starts 251.9–340.7ms
before the Animation end event under CPU×4. The configured animation is still
240ms; event delivery and main-thread work can extend this diagnostic interval.
It is not a measurement of physical presentation duration.

## Reproduction

Build and preserve the baseline `dist/` from the baseline commit above, then
build the measured candidate at `e9a770cb78bd9bf3105df0582d326b7f2773d336`.
Run both saved bundles with the harness from that measured commit on an
otherwise idle host; substitute paths to the bundles and installed Chromium.
Use the recorded historical fixture and hashes when reproducing this comparison.
Running the current source or harness creates a new comparison.

```sh
bun tools/bench/frontend-log-expand.mjs --serve \
  --preview-dir /path/to/baseline-dist \
  --executable /path/to/chrome-headless-shell \
  --out /tmp/log-motion-before.json

bun tools/bench/frontend-log-expand.mjs --serve \
  --preview-dir /path/to/e9a770c-dist \
  --executable /path/to/chrome-headless-shell \
  --out /tmp/log-motion-final.json
```

For desktop repeats, add `--widths 1280 --modes nowrap-tail,wrap-tail` and
alternate baseline/final twice more. For the separate timeline captures, add
the same selection plus `--cpu 4 --trace`; compare only traced runs to traced
runs. Raw frame and trace files are saved beside each output JSON.

The geometry/style sampling itself adds work. Headless rAF callback timing is
not physical display FPS; mobile-sized Chromium does not test Safari/iOS or the
user's device. Motion and field-display changes are measured together. All
normal and traced outliers are retained rather than excluded from the report.

## Functional verification

Measured commit `e9a770c`: `bun run check` (0 errors/warnings), production build,
**17/17** log-view unit tests and **15/15** application-log Playwright scenarios passed.
Production desktop/mobile states and intermediate animation frames were viewed.
These checks cover behavior and state preservation; they are separate from
the performance diagnostics above.

The follow-up passed its separate functional checks: **11/11** log-view unit
tests after removal of the UI filter, **15/15** application-log browser scenarios,
`bun run check` (0 errors/warnings), and a production build. These checks verify
the follow-up's behavior; they do not constitute another performance run or
replace the historical results above.
