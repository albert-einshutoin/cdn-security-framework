# Edge pass-through performance budgets and Cloudflare pilot

| Scope | Evidence |
| --- | --- |
| Local loopback | [Calibrated wall times and budgets](#local-calibration) apply only to the reference environment. The [rerun](#rerun-the-local-check) was **INCONCLUSIVE**. |
| real-Edge | **INCONCLUSIVE, not a budget**. The [Cloudflare pilot](cloudflare-edge-pilot.md#cpu-capture-follow-up) lacks complete per-request CPU data. |

## Rerun the local check

From the root of a Git checkout with Node.js and npm, install the locked dependencies and run the opt-in check. It builds the runner and uses local workerd with a synthetic origin. No Cloudflare account or deployment is needed.

```sh
npm ci --ignore-scripts
npm run benchmark:edge:check
```

On [main at 73d60df](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/package.json), [#1188](https://github.com/albert-einshutoin/cdn-security-framework/pull/1188) updated workerd to `1.20261210.1`. The check returned **`INCONCLUSIVE`** (exit 3) and `environmentMismatch: ["workerd"]`. No limits were exceeded in that run. The runtime mismatch prevents a pass.

The [runner](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/src/scripts/benchmark-edge-local.ts) prints the report path under `reports/`. Inspect `rows` for comparisons and `aggregate.series` for wall times and mean CPU per request (µs) for the client and the entire workerd process. Unavailable workerd CPU is `null`. Managed Edge CPU stays `UNKNOWN`. The calibration file contains no CPU measurements or CPU limits.

| Runner exit | Meaning |
| --- | --- |
| 0 | PASS on a matching environment |
| 1 | FAIL on a response assertion or a gated limit overrun on a matching environment |
| 2 | Error, such as an invalid budget or startup failure |
| 3 | INCONCLUSIVE on an environment mismatch after measurement |

## Local calibration

The [committed budget](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/benchmarks/edge/local-budget.json) records Darwin arm64, Apple M4 (CPU count 10), Node.js `v24.22.1` and workerd `1.20261202.1`. The check compares these environment fields. It cannot detect background load. See `calibration.identity` for source head `7ee2008`, tree and artifact hashes.

Each series uses concurrency 1, 200 warmups and 1,000 measured requests per run. Each cell shows **calibration median / budget in ms** for a client wall-time percentile across 5 runs (`series[].quantiles`, fields `medianMs` and `budgetMs`). A check compares the median of each percentile across 3 fresh runs. **Only p50 must stay at or below budget.** p95 and p99 are advisory because tail latency varies with host load.

For each percentile, the relative tolerance is the larger of 10% and twice the calibration range (maximum minus minimum) divided by the median. The budget adds the larger of 0.2 ms and the median times that tolerance. The runner rounds the median, tolerance and final budget to 4 decimal places.

The [inputs](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/src/scripts/edge-benchmark-fixture.ts) cover normal forwarding, [256 regex rules](https://github.com/albert-einshutoin/cdn-security-framework/blob/73d60df103c0bb9e9da235aa798f107974ef5a0f/src/scripts/benchmark-edge-k6.ts), padded 64 KiB GraphQL, 1 MiB HMAC signing and RS256/JWKS. Each input runs against a no-op (`bare`) and the generated Worker. For `-deny` inputs, the no-op must reach the origin. The generated Worker must return the expected denial without an origin marker, including during warmup.

| Series | p50 (gate) | p95 (advisory) | p99 (advisory) |
| --- | ---: | ---: | ---: |
| `basic/bare` | 0.2678 / 0.4678 | 0.3630 / 1.7290 | 0.7661 / 3.0499 |
| `basic/generated` | 0.2884 / 0.4884 | 0.3522 / 0.6922 | 0.8549 / 1.3455 |
| `method-deny/bare` | 0.2698 / 0.4698 | 0.3747 / 0.8133 | 0.7455 / 1.4061 |
| `method-deny/generated` | 0.2493 / 0.4493 | 0.2902 / 0.6616 | 0.3544 / 1.1458 |
| `regex/bare` | 0.3058 / 0.5058 | 0.4097 / 0.9307 | 0.5720 / 1.5150 |
| `regex/generated` | 0.3680 / 0.5680 | 0.5530 / 2.2490 | 0.7377 / 4.3645 |
| `regex-deny/bare` | 0.2739 / 0.4739 | 0.3381 / 0.5611 | 0.5120 / 2.2666 |
| `regex-deny/generated` | 0.2640 / 0.4640 | 0.3410 / 0.5410 | 0.5287 / 1.3117 |
| `graphql/bare` | 0.3467 / 0.5487 | 0.5673 / 1.8691 | 1.0890 / 3.5708 |
| `graphql/generated` | 0.4133 / 0.6133 | 0.7188 / 1.8390 | 1.5633 / 3.3584 |
| `graphql-deny/bare` | 0.3356 / 0.5356 | 0.4284 / 0.7126 | 0.6457 / 1.5881 |
| `graphql-deny/generated` | 0.2935 / 0.4935 | 0.4012 / 1.0530 | 0.6065 / 2.3269 |
| `hmac/bare` | 1.4271 / 1.9641 | 2.3423 / 3.6587 | 3.1508 / 6.2490 |
| `hmac/generated` | 2.1792 / 2.8310 | 3.1773 / 5.5028 | 3.9503 / 7.4277 |
| `rs256/bare` | 0.2653 / 0.4653 | 0.3027 / 0.5169 | 0.3893 / 1.1295 |
| `rs256/generated` | 0.3202 / 0.5202 | 0.3933 / 1.0157 | 1.0611 / 1.7153 |
| `rs256-deny/bare` | 0.2747 / 0.4747 | 0.3296 / 0.6680 | 0.4117 / 1.5307 |
| `rs256-deny/generated` | 0.2637 / 0.4637 | 0.3063 / 0.9219 | 0.3665 / 1.6417 |

## CPU capture follow-up

**Real Cloudflare qualification remains INCONCLUSIVE.** [#1114](https://github.com/albert-einshutoin/cdn-security-framework/pull/1114) at [`a9d56f7`](https://github.com/albert-einshutoin/cdn-security-framework/blob/a9d56f72357b3d99c3ba097a794bac9d90ea50db/docs/benchmarks/cloudflare-edge-pilot.md#L107-L253) records the following gaps.

- **2026-10-17** — Service Binding requests lacked ingress location data. A direct pilot matched CPU to 111 of 120 measured requests. The 1 MiB no-op comparison stopped on HTTP errors. A separate trial matched 996/1,000 stored CPU records. In a later 1 MiB probe, stored logs matched 195/200 no-op and 200/200 generated requests. The live stream matched only 73/400 across both arms. These sources were kept separate.
- **2026-10-18** — An initial deployment check stopped before load. In the next attempt, the first basic no-op CPU query returned only M1 of the two measured IDs. M1 recorded 0 ms CPU and 6 ms wall time at KIX. M0 remained **UNKNOWN**. Collection stopped before the generated CPU query and the GraphQL and HMAC workloads.
- **2026-10-21 JST** — The PR body records a read-only recheck of existing logs under [four query conditions](https://github.com/albert-einshutoin/cdn-security-framework/blob/a9d56f72357b3d99c3ba097a794bac9d90ea50db/docs/benchmarks/cloudflare-edge-pilot.ja.md#L298-L309). The original query and separate changes to time range, event type or service key all returned M1 and missed M0, even with `COMPLETED`, `ABR=1` and `sampleInterval=1`. The extra rows were readiness and warmup requests. The cause remains **UNKNOWN**.

The following pilot measurements predate these attempts. Local wall times cannot establish a managed Edge CPU or latency budget.

## Generated Cloudflare Worker pilot — 2026-10-16

Status: **failed partial measurement; qualification INCONCLUSIVE**. Related work: [Issue #1026](https://github.com/albert-einshutoin/cdn-security-framework/issues/1026). This pilot leaves the issue open and establishes no managed Edge performance gate.

### Environment and workload

- Compiler commit: [`7f1e1c4a1d2d5e02565b71c728566d7eff2bf048`](https://github.com/albert-einshutoin/cdn-security-framework/commit/7f1e1c4a1d2d5e02565b71c728566d7eff2bf048); source tree `45198d20e9138dfe7ec93e5a4c73a2d9f83053c9`, identical to main merge `597335d5e3a97eedc74a1adf31e30cb0f01bf47d`.
- Real Cloudflare Workers Free; compatibility date `2026-10-12`, flag `global_fetch_strictly_public`. Disposable gateway → Service Binding → generated Worker or `fetch(request)` no-op → synthetic HTTP origin; synthetic JWKS and credentials only. Compiler output was not instrumented. Deployment used `--no-bundle`; deployed version IDs were retained, but remote module bytes were not downloaded and rehashed.
- Five workloads: normal GET; 256 regex rules with an approximately 8 KiB path; a 64 KiB GraphQL request; 1 MiB body signing; RS256/JWKS authentication. Selected allow/deny outputs, forwarding, hashes, signatures, and security headers had correctness checks.
- Inputs were synthetic: the 64 KiB GraphQL body is a small query padded with spaces, the 8 KiB path uses repeated ASCII, and the 1 MiB signing body repeats one ASCII character. These sizes do not describe equally sized complex production inputs.
- At most four in-flight client requests, paced at no more than 50 starts/second. This was a capped closed-loop test, not a sustained-throughput or saturation result. KIX and PDX were both observed.
- Planned: 100 warmup + 500 measured requests per workload/variant/run, three runs, with separate no-op A/A intervals. Actual: 8,809 requests started; 13 completed 500-request measurement intervals = 6,500 samples. Completed series plus smoke retained 8,314 individual rows. The interrupted series' other 495 requests were not individually retained; their outcomes are unknown.

### CPU observations

The following are **provider log-query display values for the entire pilot**, including startup, smoke, warmup, and complete/partial measurement phases. They are not isolated 500-request CPU distributions. The query grouped `$workers.cpuTimeMs` by Worker, restricted to the disposable pilot's name prefix. Effective CPU sample counts, underlying precision, query sampling, and percentile-estimator accuracy were not verified. `uniq($metadata.requestId)` was not accepted as the CPU sample count.

| Generated workload | CPU p50 ms | CPU p95 ms | CPU p99 ms |
| --- | ---: | ---: | ---: |
| Normal forwarding | 1 | 1 | 2 |
| Regex 256 / approximately 8 KiB path | 1 | 2 | 5 |
| GraphQL 64 KiB | 1 | 3 | 6 |
| HMAC body signing 1 MiB | 3 | 5 | 15 |
| RS256/JWKS | 1 | 4 | 7 |

The shared no-op's display was 1 / 1 / 2 ms across multiple inputs. Its percentiles cannot be subtracted to obtain individual features' added CPU. Gateway and origin observations were separate; Service Binding CPU rollup attribution was not established, so their quantiles were not added together. RS256 includes initial key acquisition and later requests; isolate cache-hit completeness was not proven.

GraphQL Analytics yielded a CPU p50/p95/p99 estimate of **0.941 / 1.369 / 2.028 ms** for the normal generated workload in run 0. Its estimated request count was 520 for 500 client requests, `avg.sampleInterval` approximately 4.19, with unknown quantile reservoir size. Raw CPU/wall fields were in microseconds and converted to milliseconds. Target-Worker data was empty in the other 16 of 17 observed intervals, including after one delayed recheck. Those values remain **UNKNOWN**. API rate limits also prevented completion of the lifetime query. These estimates and the whole-pilot log display have different populations and must not be pooled.

### Client response times

Run 0 is the only complete five-workload comparison. Each cell below uses 500 individual samples and nearest-rank percentiles, in milliseconds. Timing ends when the response body is drained. It includes network, gateway, origin, and body transfer, with mixed PoPs.

| Workload | No-op p50 / p95 / p99 ms | Generated p50 / p95 / p99 ms |
| --- | ---: | ---: |
| Normal forwarding | 22.751 / 131.785 / 140.127 | 23.606 / 131.429 / 133.865 |
| Regex / approximately 8 KiB | 22.436 / 38.248 / 134.674 | 25.877 / 131.805 / 134.027 |
| GraphQL 64 KiB | 32.826 / 137.534 / 157.774 | 39.758 / 143.144 / 155.617 |
| HMAC 1 MiB | 124.535 / 187.969 / 203.523 | 123.405 / 190.694 / 201.849 |
| RS256 | 26.485 / 131.179 / 135.254 | 24.325 / 132.163 / 138.255 |

Unequal PoP proportions can move p95 substantially. Neither the regex difference nor a generated percentile below the no-op proves a code regression or improvement. There was no old/new product revision comparison. Supplemental run-1 intervals are retained separately in the [aggregate JSON](cloudflare-edge-pilot.json).

### Failure, cleanup, and evidence limits

On the second run's no-op 1 MiB path, the **test gateway** returned HTTP 503 with `Worker exceeded CPU time limit.` The provider invocation display showed CPU 10 ms and wall 34 ms. Generated HMAC code was not on that path. The gateway buffers, concatenates, and forwards the body; no profile established which internal operation consumed each millisecond. No product defect is inferred from this fixture failure, and the plan/CPU limit was not raised.

This attempt reached deletion confirmation for all eight disposable Workers within 364.727 seconds. An earlier deployment attempt was interrupted by a host reboot before load began; its deletion was delayed beyond 15 minutes. All eight names from that attempt were confirmed absent before the single retry. Both attempts' resources are now deleted. Existing sites, DNS, routes, permissions, and subscriptions were not changed.

The published JSON contains selected aggregates, workload metadata, and SHA-256 provenance for retained local evidence. Full raw logs, cloud runner/fixtures, and individual CPU samples are not published with this report; it is **not an independently reproducible benchmark package**. No credentials, account identifiers, deployment URLs, local filesystem paths, or raw request headers are included. Historical measurements are not rerun by documentation CI.

### Requirements for a qualified benchmark

1. **Make the measurement fixture eligible.** Keep input limits and correctness oracles while removing avoidable gateway copies; measure fixture overhead independently. Establish cleanup that survives loss of the load-generator host. A fixture limit/error invalidates the run; do not relax the threshold to label it successful.
2. **Bind each observation to its population.** Pin compiler, policy/input hashes, generated bytes, deployed version, runtime/plan, PoP, request ID, and interval. Export target-Worker CPU and wall values with known units, precision, sample rates, and completeness. Preserve missing values, errors, timeouts, and truncated results. A CDN WAF/cache response before Worker invocation must not be credited to generated code.
3. **Separate conditions.** Normal traffic, early/late rejects, body/path/header boundaries, JWT/JWKS cold and cache-hit behavior, GraphQL, regex, DLP, and supported attack families need explicit expectations. Keep PoPs, platform/event stages, cache state, and concurrency separate. Test baseline and generated code with identical fixtures and alternating order, including no-op A/A checks.
4. **Choose a load model and report delivered load.** Measure both fixed-concurrency latency and fixed-arrival-rate behavior; disclose scheduling delay, missed starts, errors, throughput, and client resource limits. Load tools measure client latency; platform telemetry is still required for Edge CPU.
5. **Qualify statistical and regression rules.** A proposed starting design is at least 1,000 measured requests × three runs per comparable workload/variant. Evaluate p95 only after A/A stability and telemetry completeness pass. Treat p99 as descriptive until a larger study, initially 10,000 × five runs, assesses tail variability and temporal correlation. These are project proposals, not universal guarantees of statistical sufficiency. Do not average run/PoP percentiles. Relative thresholds need an absolute floor above observed measurement error and explicit baseline review. No managed Edge threshold is enforced.

### Existing tools and public suites

These are candidates for future work; none was installed or run for this documentation change.

| Tool or suite | Relevant use | Boundary |
| --- | --- | --- |
| [Grafana k6](https://grafana.com/docs/k6/latest/using-k6/scenarios/executors/constant-arrival-rate/) and [thresholds](https://grafana.com/docs/k6/latest/using-k6/thresholds/) | Scripted scenarios, fixed arrival rate, percentile/error thresholds | Allocate enough VUs and report dropped iterations; CPU needs provider telemetry. |
| [Vegeta](https://github.com/tsenart/vegeta) | Constant-rate HTTP load and reporting | Reuse product-specific payloads and correctness checks; not an Edge security score. |
| [wrk2](https://github.com/giltene/wrk2) | Constant-throughput latency tests that account for coordinated omission | Its README documents approximately ±1 ms latency granularity; unsuitable for establishing sub-ms CPU costs. |
| [OWASP CRS regression corpus](https://github.com/coreruleset/coreruleset/tree/main/tests/regression/tests) with [go-ftw](https://github.com/coreruleset/go-ftw) | Reusable HTTP security regression inputs; cloud mode can judge HTTP statuses | Select applicable supported controls and adapt expectations to this framework's contracts. A correctness corpus does not itself define a performance workload. |
| [OWASP Benchmark](https://owasp.org/projects/benchmark) | Java/Python vulnerability-detection tool evaluation | AST-tool evaluation, not a drop-in generated-Edge CPU benchmark. |

For this project, a reasonable next design is **k6 + versioned framework workloads/oracles + provider CPU evidence**, borrowing applicable CRS cases for correctness coverage. No reviewed source here supplies a single standard score covering generated Edge CPU, latency, and all security behavior. That is a scope assessment, not a claim that no other suites exist.

Provider references: [invocation CPU/wall fields](https://developers.cloudflare.com/changelog/post/2025-04-09-workers-timing/) and [metrics, reservoir quantiles, and CPU rollover](https://developers.cloudflare.com/workers/observability/metrics-and-analytics/).
