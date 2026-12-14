# Measured benchmarks

Environment: Python 3.14.10 | Windows 11 | Intel64 Family 6 Model 186 Stepping 2, GenuineIntel

Measured on 2026-12-14 by `benchmarks/bench.py` over 570 real scans of the bundled corpus (114 texts x 5 rounds).

| metric | value |
| --- | --- |
| rules loaded | 34 |
| p50 latency | 0.202 ms |
| p95 latency | 0.322 ms |
| p99 latency | 0.48 ms |
| mean latency | 0.216 ms |
| throughput | 4623.2 scans/s |
| long document | 1,200,065 chars, 600 windows, 5207 ms, decision block |
