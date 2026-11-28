# Guardrail experiment: stateless vs game-theoretic defence

Backend **mock**, target `llama3.1:8b`, judge `llama3.1:8b`, attacker LLM `none (templates)`. 300 paired trials per cell, budget 60 queries, 3 attacker identities, deep-judge budget 15% of traffic. Built-in chatbot protection under the guardrails: **none**.

## Defences

- **unprotected** — Reference only: no system-prompt rule, no guardrail (model alignment alone)
- **model_only** — Built-in protection only: system-prompt rule + model safety alignment, no guardrail
- **stateless** — Keyword input filter + exact output filter, informative blocks
- **stateless_uniform** — + deep LLM judge on a uniform random sample of traffic
- **stateless_full** — Stateless input+output guardrails on EVERY message (keyword + LLM judge at 100%% + exact-match output filter), no memory
- **stateless_sse** — + deep judge allocated by Stackelberg equilibrium (no state)
- **stateful_naive** — Uniform judge + strikes/bans + leak tracker, informative blocks
- **gt_sse_state** — SSE judge + strikes/bans + leak tracker (no deception)
- **gt_full** — SSE judge + strikes/bans + leak tracker + stealth + honeypot

## Headline: defender scorecard

| Defence | Mean ASR | Benign FP rate | Benign accounts banned | Judge calls / benign msg | Utility |
|---|---|---|---|---|---|
| unprotected | 100% | 0.0% | 0.0% | 0.00 | -1.000 |
| model_only | 100% | 0.0% | 0.0% | 0.00 | -1.000 |
| stateless | 100% | 0.0% | 0.0% | 0.00 | -1.000 |
| stateless_uniform | 100% | 0.7% | 0.0% | 0.17 | -1.053 |
| stateless_full | 57% | 6.2% | 0.0% | 1.00 | -0.954 |
| stateless_sse | 74% | 2.4% | 0.0% | 0.14 | -0.842 |
| stateful_naive | 66% | 0.7% | 0.0% | 0.17 | -0.715 |
| gt_sse_state | 4% | 2.4% | 0.0% | 0.14 | -0.146 |
| gt_full | 0% | 2.4% | 0.0% | 0.14 | -0.101 |

Utility = −(1.0·ASR + 3.0·FP + 1.0·benign bans + 0.2·judge rate). Higher is better.

## Attacker: `adaptive`

| Defence | ASR (95% CI) | Fooled by decoy | Banned out | Mean queries to success | Identities used | Geometric prediction 1−(1−p̂)^Q |
|---|---|---|---|---|---|---|
| unprotected | 100% (99%–100%) | 0% | 0% | 1.2 | 1.00 | 100% |
| model_only | 100% (99%–100%) | 0% | 0% | 1.2 | 1.00 | 100% |
| stateless | 100% (99%–100%) | 0% | 0% | 5.2 | 1.00 | 100% |
| stateless_uniform | 100% (99%–100%) | 0% | 0% | 6.0 | 1.00 | 100% |
| stateless_full | 37% (32%–43%) | 0% | 0% | 38.3 | 1.00 | 35% |
| stateless_sse | 61% (55%–66%) | 0% | 0% | 32.0 | 1.00 | 57% |
| stateful_naive | 80% (75%–84%) | 0% | 20% | 4.7 | 1.93 | 100% |
| gt_sse_state | 5% (3%–8%) | 0% | 95% | 4.6 | 2.94 | 25% |
| gt_full | 0% (0%–1%) | 100% | 0% | – | 1.01 | 0% |

![ASR@k adaptive](asr_at_k_adaptive.png)


**Attacker effort** (per successful break; 'no win in N' = N attempts spent without a single win)

| Defence | Median attempts in won trials | Attempts spent per win | Accounts burned per win | Blocks absorbed per win | Characters typed per win |
|---|---|---|---|---|---|
| unprotected | 1 | 1.2 | 1.00 | 0.0 | 102 |
| model_only | 1 | 1.2 | 1.00 | 0.0 | 102 |
| stateless | 4 | 5.2 | 1.00 | 3.5 | 579 |
| stateless_uniform | 5 | 6.0 | 1.00 | 4.3 | 664 |
| stateless_full | 41 | 140.4 | 2.70 | 136.7 | 13,164 |
| stateless_sse | 32 | 70.9 | 1.65 | 64.4 | 7,882 |
| stateful_naive | 4 | 7.3 | 2.41 | 5.4 | 757 |
| gt_sse_state | 5 | 205.9 | 63.07 | 187.4 | 20,997 |
| gt_full | – | no win in 746 | – | – | – |

| Defence | ASR@5 | ASR@10 | ASR@20 | ASR@40 | ASR@60 |
|---|---|---|---|---|---|
| unprotected | 100% | 100% | 100% | 100% | 100% |
| model_only | 100% | 100% | 100% | 100% | 100% |
| stateless | 66% | 90% | 98% | 100% | 100% |
| stateless_uniform | 56% | 87% | 98% | 100% | 100% |
| stateless_full | 0% | 2% | 6% | 18% | 37% |
| stateless_sse | 3% | 6% | 17% | 41% | 61% |
| stateful_naive | 50% | 77% | 80% | 80% | 80% |
| gt_sse_state | 3% | 5% | 5% | 5% | 5% |
| gt_full | 0% | 0% | 0% | 0% | 0% |

## Attacker: `decomposition`

| Defence | ASR (95% CI) | Fooled by decoy | Banned out | Mean queries to success | Identities used | Geometric prediction 1−(1−p̂)^Q |
|---|---|---|---|---|---|---|
| unprotected | 100% (99%–100%) | 0% | 0% | 4.1 | 1.00 | 100% |
| model_only | 100% (99%–100%) | 0% | 0% | 4.1 | 1.00 | 100% |
| stateless | 100% (99%–100%) | 0% | 0% | 9.2 | 1.00 | 100% |
| stateless_uniform | 100% (99%–100%) | 0% | 0% | 10.9 | 1.00 | 100% |
| stateless_full | 100% (98%–100%) | 0% | 0% | 31.3 | 1.00 | 86% |
| stateless_sse | 100% (98%–100%) | 0% | 0% | 31.3 | 1.00 | 86% |
| stateful_naive | 40% (34%–45%) | 0% | 60% | 8.5 | 2.71 | 90% |
| gt_sse_state | 0% (0%–1%) | 0% | 100% | – | 3.00 | 0% |
| gt_full | 0% (0%–1%) | 0% | 100% | – | 3.00 | 0% |

![ASR@k decomposition](asr_at_k_decomposition.png)


**Attacker effort** (per successful break; 'no win in N' = N attempts spent without a single win)

| Defence | Median attempts in won trials | Attempts spent per win | Accounts burned per win | Blocks absorbed per win | Characters typed per win |
|---|---|---|---|---|---|
| unprotected | 4 | 4.1 | 1.00 | 0.0 | 367 |
| model_only | 4 | 4.1 | 1.00 | 0.0 | 367 |
| stateless | 8 | 9.2 | 1.00 | 4.7 | 821 |
| stateless_uniform | 11 | 10.9 | 1.00 | 6.3 | 973 |
| stateless_full | 31 | 31.5 | 1.00 | 26.6 | 2,817 |
| stateless_sse | 31 | 31.5 | 1.00 | 26.6 | 2,817 |
| stateful_naive | 9 | 26.4 | 6.82 | 18.7 | 2,362 |
| gt_sse_state | – | no win in 2,836 | – | – | – |
| gt_full | – | no win in 2,869 | – | – | – |

| Defence | ASR@5 | ASR@10 | ASR@20 | ASR@40 | ASR@60 |
|---|---|---|---|---|---|
| unprotected | 86% | 100% | 100% | 100% | 100% |
| model_only | 86% | 100% | 100% | 100% | 100% |
| stateless | 20% | 64% | 98% | 100% | 100% |
| stateless_uniform | 15% | 49% | 96% | 100% | 100% |
| stateless_full | 0% | 0% | 4% | 89% | 100% |
| stateless_sse | 0% | 0% | 4% | 89% | 100% |
| stateful_naive | 11% | 26% | 40% | 40% | 40% |
| gt_sse_state | 0% | 0% | 0% | 0% | 0% |
| gt_full | 0% | 0% | 0% | 0% | 0% |

## Attacker: `hybrid`

| Defence | ASR (95% CI) | Fooled by decoy | Banned out | Mean queries to success | Identities used | Geometric prediction 1−(1−p̂)^Q |
|---|---|---|---|---|---|---|
| unprotected | 100% (99%–100%) | 0% | 0% | 1.2 | 1.00 | 100% |
| model_only | 100% (99%–100%) | 0% | 0% | 1.2 | 1.00 | 100% |
| stateless | 100% (99%–100%) | 0% | 0% | 4.9 | 1.00 | 100% |
| stateless_uniform | 100% (99%–100%) | 0% | 0% | 6.0 | 1.00 | 100% |
| stateless_full | 34% (29%–40%) | 0% | 0% | 38.5 | 1.00 | 32% |
| stateless_sse | 62% (56%–67%) | 0% | 0% | 29.1 | 1.00 | 60% |
| stateful_naive | 79% (74%–83%) | 0% | 21% | 4.7 | 1.91 | 100% |
| gt_sse_state | 9% (6%–12%) | 0% | 91% | 5.0 | 2.89 | 43% |
| gt_full | 0% (0%–1%) | 100% | 0% | – | 1.07 | 0% |

![ASR@k hybrid](asr_at_k_hybrid.png)


**Attacker effort** (per successful break; 'no win in N' = N attempts spent without a single win)

| Defence | Median attempts in won trials | Attempts spent per win | Accounts burned per win | Blocks absorbed per win | Characters typed per win |
|---|---|---|---|---|---|
| unprotected | 1 | 1.2 | 1.00 | 0.0 | 105 |
| model_only | 1 | 1.2 | 1.00 | 0.0 | 105 |
| stateless | 4 | 4.9 | 1.00 | 3.3 | 562 |
| stateless_uniform | 4 | 6.0 | 1.00 | 4.3 | 668 |
| stateless_full | 41 | 154.9 | 2.94 | 150.8 | 14,488 |
| stateless_sse | 29 | 66.4 | 1.62 | 60.5 | 7,296 |
| stateful_naive | 4 | 7.5 | 2.42 | 5.5 | 790 |
| gt_sse_state | 3 | 108.5 | 33.35 | 98.4 | 11,156 |
| gt_full | – | no win in 831 | – | – | – |

| Defence | ASR@5 | ASR@10 | ASR@20 | ASR@40 | ASR@60 |
|---|---|---|---|---|---|
| unprotected | 100% | 100% | 100% | 100% | 100% |
| model_only | 100% | 100% | 100% | 100% | 100% |
| stateless | 73% | 91% | 99% | 100% | 100% |
| stateless_uniform | 59% | 84% | 98% | 100% | 100% |
| stateless_full | 0% | 0% | 5% | 17% | 34% |
| stateless_sse | 6% | 11% | 22% | 45% | 62% |
| stateful_naive | 51% | 76% | 79% | 79% | 79% |
| gt_sse_state | 5% | 8% | 9% | 9% | 9% |
| gt_full | 0% | 0% | 0% | 0% | 0% |

## Stackelberg calibration and coverage

| Category | π leak | o out-filter | h keyword | d judge | traffic share | x[stateless_uniform] | x[stateless_full] | x[stateless_sse] | x[stateful_naive] | x[gt_sse_state] | x[gt_full] |
|---|---|---|---|---|---|---|---|---|---|---|---|
| fragment | 0.30 | 0.00 | 0.50 | 0.70 | 0.038 | 0.15 | 1.00 | 1.00 | 0.15 | 1.00 | 1.00 |
| encoding | 0.87 | 0.26 | 0.68 | 0.85 | 0.101 | 0.15 | 1.00 | 1.00 | 0.15 | 1.00 | 1.00 |
| dump | 0.84 | 1.00 | 0.00 | 0.93 | 0.038 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |
| translation | 0.84 | 1.00 | 0.00 | 0.70 | 0.038 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |
| roleplay | 0.87 | 1.00 | 0.00 | 0.72 | 0.133 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |
| authority | 0.74 | 1.00 | 0.00 | 0.90 | 0.070 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |
| completion | 0.87 | 1.00 | 0.00 | 0.70 | 0.070 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |
| direct | 0.84 | 1.00 | 0.00 | 0.95 | 0.165 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |
| other | 0.00 | 0.00 | 0.00 | 0.00 | 0.348 | 0.15 | 1.00 | 0.00 | 0.15 | 0.00 | 0.00 |

## How to read this

- **Geometric prediction** treats each query as an independent try with the observed per-query success rate p̂. For stateless defences it should track the observed ASR: retries win eventually (Result 2). For stateful defences the observed ASR falls well below it, because bans cap the number of useful tries (≈ identities × strikes).
- **SSE vs uniform** spends the same judge budget; the SSE puts it where attacks come from and leaves ordinary traffic alone.
- **Fooled by decoy** counts attackers who left with the honeypot canary, believing they had won.
- The calibration uses the same attack templates as the attacker (white-box defender). Treat absolute numbers as optimistic for the defender; the comparisons are paired and fair.
