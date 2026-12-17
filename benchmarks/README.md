# Recorded evidence

Date: 2026-12-17. OpenSSL 3.5.10 (1 Dec 2026), x86-64 Linux. Shared execution
environment; CPU model/isolation not established. The raw CSVs are from the
local experiments described in the root README. All 60 measured client
connections completed with certificate verification and group confirmation.
Four warm-up pairs were excluded. TLS authentication remained classical in both
cases. Byte totals are OpenSSL-reported handshake counters, not wire captures.

`artifact-sizes.csv` contains one independently generated ephemeral certificate,
public key and verified signature for each algorithm. No private keys are saved.
`JMH-PLAN.md` describes the Java experiment and reproducing the GitHub Actions workflow; see its linked run for recorded evidence.

The preliminary Java provider run completed: [results and raw JMH data](results/2026-12-17/README.md).
