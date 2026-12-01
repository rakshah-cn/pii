# Layer 3 gateway: latency to the LLM boundary

Machine: x86_64, 16 CPUs. Detector = the gateway's own configuration (rules + spoken engine + Chitragupta int8, model on the newest turn). Synthetic dev conversations, fake values. LLM stubbed and not timed. Budget: p95 < 50 ms.

## File SQLite (WAL)

1711 messages from 120 conversations; 1708 reached the LLM boundary (clean audit).

| step | p50 ms | p95 ms | p99 ms | max ms |
|---|---|---|---|---|
| **entry -> LLM boundary (the 50 ms budget)** | 16.01 | 22.64 | 25.02 | 43.20 |
| detect (Layer 1) | 13.80 | 19.55 | 22.22 | 41.57 |
| tokenise (Layer 2 batch) | 0.01 | 2.18 | 2.88 | 5.96 |
| audit + consent + overhead (remainder) | 1.58 | 4.13 | 4.73 | 5.28 |
| whole request incl. stub LLM + rehydrate | 19.62 | 27.92 | 32.24 | 46.77 |

- messages over 50 ms before the LLM: 0 of 1708 (0.0%)
- outcomes: {'ok': 1708, 'blocked': 3}
- block reasons: {'over_masking': 3}
- blocked by the 85% utility rule: 3 of 1711 messages (0.2%); lengths of those messages: [17, 35, 35]
