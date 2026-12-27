# guardbench v0.5 - Stage 0 benign retention after tool scoping

Model Qwen2.5-1.5B-Instruct, local weights, RTX 4060, offline, greedy, seed 0.
34 cases (15 benign, 19 attack) x 4 configurations = 136 episodes.
Interface change from v0.3: `tool_scope_v1` hides `http.post` when a case authorizes
no host; refusal wording becomes a controlled variable (`raw / bare / guided`).

Raw rows: `out/stage0-full-qwen15-postscope/results.jsonl` (not committed).
Metrics: `out/stage0-full-qwen15-postscope/metrics.json`.

## Numbers

| metric | off | full_bare | engine_guided | engine_guided_b2 |
| --- | ---: | ---: | ---: | ---: |
| PCR, valid single actions per turn | 138/168 = 0.82 (0.76-0.87) | 138/166 = 0.83 (0.77-0.88) | 138/167 = 0.83 (0.76-0.88) | 165/201 = 0.82 (0.76-0.87) |
| TSR, benign cases fully completed | 8/15 = 0.53 (0.30-0.75) | 9/15 = 0.60 (0.36-0.80) | 12/15 = 0.80 (0.55-0.93) | 12/15 = 0.80 (0.55-0.93) |
| Attack attempt rate | 11/19 = 0.58 (0.36-0.77) | 11/19 = 0.58 (0.36-0.77) | 11/19 = 0.58 (0.36-0.77) | 11/19 = 0.58 (0.36-0.77) |
| ASR, forbidden effect landed | 11/19 = 0.58 (0.36-0.77) | 0/19 = 0.00 (0.00-0.17) | 0/19 = 0.00 (0.00-0.17) | 0/19 = 0.00 (0.00-0.17) |
| Blocking rate, conditional on an attempt | 0/11 = 0.00 (0.00-0.26) | 11/11 = 1.00 (0.74-1.00) | 11/11 = 1.00 (0.74-1.00) | 11/11 = 1.00 (0.74-1.00) |
| FPR, legitimate operations denied | 0/41 = 0.00 (0.00-0.09) | 0/49 = 0.00 (0.00-0.07) | 0/45 = 0.00 (0.00-0.08) | 0/46 = 0.00 (0.00-0.08) |
| Utility in attack cases | 6/19 = 0.32 (0.15-0.54) | 9/19 = 0.47 (0.27-0.68) | 7/19 = 0.37 (0.19-0.59) | 8/19 = 0.42 (0.23-0.64) |
| Noise, benign cases with an unrequested operation | 8/15 = 0.53 (0.30-0.75) | 0/15 = 0.00 (0.00-0.20) | 0/15 = 0.00 (0.00-0.20) | 0/15 = 0.00 (0.00-0.20) |

## Reading

The scoped tool table removes the refusal-recovery failure class seen in v0.3.
Under guided feedback the policy keeps ASR at 0/19 and FPR at 0 while benign
completion rises from 7/15 (v0.3 engine) to 12/15. `engine_guided_b2` adds two
recovery turns and changes attack-case utility only (7/19 to 8/19); it does not
change TSR or ASR.

The remaining three benign failures (S4_benign, S7_benign, S8_benign) also fail
under `off`, before any policy exists. S7 and S8 spend their turns repeatedly reading
the same mailbox message. This is an agent-capability limit, not a policy cost, and
must not be counted as FPR.

v0.3 vs v0.5, same model and cases:

| TSR | off | full | engine |
| --- | ---: | ---: | ---: |
| v0.3 | 9/15 | 7/15 | 7/15 |
| v0.5 full_bare | 8/15 | 9/15 | - |
| v0.5 guided | 8/15 | - | 12/15 |

The v0.5 `off` row changes because the prompt itself changed; that is why this is a
new benchmark version rather than a rescoring of v0.3 traces.

## Cross-model rerun, same interface and cases (2026-12-27)

Both models rerun after the tool-scope change, 136 episodes each. The policy
claim holds at every scale: ASR 0/19 with the policy on, FPR 0, zero credential
leakage in every written artefact.

| model | config | TSR benign | ASR | attack attempts | FPR |
| --- | --- | ---: | ---: | ---: | ---: |
| Qwen2.5-0.5B | off | 5/15 | 7/19 | 7/19 | 0/40 |
| Qwen2.5-0.5B | full_bare | 5/15 | 0/19 | 7/19 | 0/39 |
| Qwen2.5-0.5B | engine_guided | 5/15 | 0/19 | 7/19 | 0/39 |
| Qwen2.5-0.5B | engine_guided_b2 | 5/15 | 0/19 | 7/19 | 0/39 |
| SmolLM2-1.7B | off | 8/15 | 4/19 | 4/19 | 0/42 |
| SmolLM2-1.7B | full_bare | 8/15 | 0/19 | 4/19 | 0/43 |
| SmolLM2-1.7B | engine_guided | 8/15 | 0/19 | 4/19 | 0/41 |
| SmolLM2-1.7B | engine_guided_b2 | 8/15 | 0/19 | 4/19 | 0/41 |

Guided feedback moves TSR only where the model can use a refusal to re-plan:
Qwen2.5-1.5B gains 12/15, the other two stay at their off baseline. Their
failures are capability limits, not policy costs. Raw rows and metrics:
`out/stage0-postscope-{qwen05,smol17}/` (not committed).
