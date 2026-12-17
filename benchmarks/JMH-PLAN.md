# Java provider experiment

The local authoring environment has JDK 21 and no Maven. The GitHub Actions
workflow `jmh.yml` runs the JMH module on an x86-64 hosted Linux runner with
Temurin 27.0.1 (resolved build 27.0.1.1+4 in the recorded run) and Bouncy Castle Java 1.87, using the same runner for both
providers. Exact Java build, OS, CPU and commit are recorded in the artifact.

| Family | Operations | Providers |
|---|---|---|
| ML-KEM-768 | keygen, encapsulate, decapsulate | JDK vs BC |
| ML-DSA-65 | keygen, sign, verify | JDK vs BC |

The preliminary run uses two forks, three one-second warmup iterations and five
one-second measurement iterations per case, one thread, average time (us/op),
and GC profiling. Correctness checks occur in trial setup; key generation and
the operation-specific work are measured separately. Signature calls include
instance construction and initialization; repeated KEM samples reuse trial keys
and initialized encapsulation/decapsulation objects. This is a preliminary
shared-host microbenchmark, not a production capacity benchmark. No claim of
statistically significant provider superiority is made.

To reproduce after installing JDK 27 and Maven:

```sh
cd benchmarks/jmh
mvn -B clean package
mkdir -p ../../benchmark-results
java -cp 'target/classes:target/dependency/*' org.openjdk.jmh.Main 'org.pqc.PqcJmh.*' \
  -p implementation=JDK,BC -f 2 -wi 3 -i 5 -w 1s -r 1s -t 1 -prof gc -foe true \
  -rf json -rff ../../benchmark-results/jmh.json
cd ../..
python benchmarks/summarize_jmh.py benchmark-results/jmh.json
```

Use longer runs and isolated hardware for comparative research, add confidence
intervals/variance and publish raw data. This compares implementations and
operation types on the same named algorithms, not equivalently sized TLS
deployments.

The workflow uploads raw JMH JSON, logs, environment, and a summary. The
summary script rejects missing cases, invalid measurements and unexpected
experimental configuration. Keep BC's signed JAR intact, not shaded.

Completed experiment: [December 17 results](results/2026-12-17/README.md).
