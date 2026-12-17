# Pending Java experiment

The current test environment uses JDK 21 without Maven. No Java PQC timings or
JMH results have been run. The OpenSSL transport and artifact-size probes are
separate from the proposed Java comparison.

Use JDK 27 (record exact distribution/build) and Bouncy Castle Java 1.87
(`org.bouncycastle:bcprov-jdk18on:1.87`, verify version and provider at runtime)
with a pinned JMH release. Compare the same parameter sets and same operation
using explicit provider selections rather than defaults:

| Family | Operations | Providers |
|---|---|---|
| ML-KEM-768 | keygen, encapsulate, decapsulate | JDK vs BC |
| ML-DSA-65 | keygen, sign, verify | JDK vs BC |

Use JMH `@State(Scope.Thread)` and `@Setup(Level.Trial)` for key material
excluded from each measured operation. For decapsulation/verification,
generate valid ciphertext/signatures in setup; verify correctness outside timing.
Return outputs or use Blackhole; record whether initialization is timed.
Separate keygen from other operations. Record exact payload length, RNG and
provider. Use at least 3 independent forks, 5 warmup and 10 measurement
iterations; publish raw JSON results and `-prof gc` allocation data.

Use isolated hardware when possible, document CPU/JVM flags, and test CPU
saturation and p95/p99 under representative concurrency separately.
Do not treat a microbenchmark as a TLS or production capacity result.
JDK 27 JSSE hybrid TLS can be evaluated in a second in-process harness, holding
certificate chains fixed and explicitly checking the negotiated group.

An experimental, **uncompiled/unexecuted** JMH module is included in `jmh/`.
With JDK 27 and Maven available:

```sh
cd benchmarks/jmh
mvn clean package
java -cp 'target/classes:target/dependency/*' org.openjdk.jmh.Main -f 1 -wi 1 -i 1 -w 1s -r 1s
java -cp 'target/classes:target/dependency/*' org.openjdk.jmh.Main -f 3 -wi 5 -i 10 -rf json -rff results.json -prof gc
```

Smoke-test provider aliases and correctness before collecting timings. The
module keeps the Bouncy Castle provider JAR intact rather than shading it.
