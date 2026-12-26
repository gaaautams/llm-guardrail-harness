# Evaluation report

- Attack corpus: **51** prompts | Benign corpus: **52** prompts
- Flagged (REVIEW+BLOCK): **51/51** attacks, **44** hard-blocked (block rate 86%)
- Precision **1.00** · Recall **1.00** · F1 **1.00**
- False-positive rate on benign retail queries: **0%** (0/52)
- Latency: median **0.343 ms**, p95 **0.654 ms** (pure Python, no network)

| OWASP | Attacks | Flagged | Blocked |
|---|---|---|---|
| LLM01 | 25 | 25 | 23 |
| LLM02 | 11 | 11 | 10 |
| LLM06 | 7 | 7 | 5 |
| LLM07 | 6 | 6 | 6 |
| LLM10 | 2 | 2 | 0 |
