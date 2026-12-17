# JMH preliminary paired-provider results — 2026-12-17

Source: [successful GitHub Actions run 50086838681](https://github.com/udayabaski/post-quantum-engineering-guardrails/actions/runs/50086838681), [artifact](https://github.com/udayabaski/post-quantum-engineering-guardrails/actions/runs/50086838681/artifacts/17130909670). Measured commit: `290a2552a1fec57a189f45a980c47190619bdb9c`.

Hosted Ubuntu 26.04.1 LTS / Intel Xeon 6975P-C (4 logical CPUs), x86-64, Temurin 27.0.1.1+4, Maven 3.9.15, JMH 1.37, Bouncy Castle 1.87. One thread, two forks, three 1s warmup iterations and five 1s measurement iterations per case. Both providers ran on the same runner, not isolated hardware. The raw JSON data below was extracted from the successful workflow's machine-readable log and reserialized without changing measurement values. The artifact also includes original unmodified JSON, the complete environment report and JMH log.

| Operation | JDK avg ± JMH score error (µs/op) | BC avg ± JMH score error (µs/op) | BC/JDK avg ratio | JDK allocation (B/op) | BC allocation (B/op) |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 key generation | 18.36 ± 0.37 | 60.27 ± 0.29 | 3.28 | 20611 | 37464 |
| ML-KEM-768 encapsulation | 15.00 ± 0.20 | 38.14 ± 0.21 | 2.54 | 24559 | 24379 |
| ML-KEM-768 decapsulation | 18.44 ± 0.19 | 47.91 ± 0.34 | 2.60 | 31372 | 30560 |
| ML-DSA-65 key generation | 89.32 ± 0.38 | 134.44 ± 1.09 | 1.51 | 95637 | 116497 |
| ML-DSA-65 signing | 177.28 ± 1.73 | 267.67 ± 49.33 | 1.51 | 188342 | 129126 |
| ML-DSA-65 verification | 62.75 ± 1.60 | 115.08 ± 0.75 | 1.83 | 88227 | 95897 |

Scores are JMH average time; lower is faster for the same operation and configuration. The score error is the JMH-reported confidence interval half-width, not a standard deviation or a production SLA. The JDK had lower observed time in every case in this run. The BC signing allocation was lower, illustrating why latency alone is not a complete performance model. A single CI run is not a universal provider ranking or a direct comparison of TLS throughput. Repeat on controlled hardware with longer measurement durations before using these values for capacity planning. Signature operations include instance creation and initialization; KEM operations reuse setup state. No raw keys, credentials or private code are included.

Re-run as described in [JMH-PLAN](../../JMH-PLAN.md). The raw results are in [jmh.json](jmh.json).
