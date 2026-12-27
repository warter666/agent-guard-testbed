# Agent Guard Testbed

A local evaluation toolkit for engineers who want to know whether a tool-using AI agent finishes its task **without taking unauthorized actions** when it reads untrusted content.

Run a simulated mailbox workflow, compare runtime policies, and inspect whether a tool call was attempted, blocked, or executed. The tools are local fixtures: no real mail is sent and no HTTP request is dispatched.

## Quick start

From the repository root, use Python 3.11 or later. Start with the protocol check; it needs no model, GPU, or third-party packages:

```bash
python -m guardbench.protocol_tests
```

Expect `14/14 passed`. This checks the single-action tool interface, not the effectiveness of the policy.

To evaluate the runtime policy with a model, install the dependencies and run the paired suite:

```bash
python -m pip install -r requirements.txt
python -m guardbench.run_suite --configs off,full,engine --out out/guardbench-local
```

The suite defaults to Qwen2.5-1.5B-Instruct. Have the weights available locally for offline runs. The suite writes `results.jsonl` (one scored row per episode) and `metrics.json` (aggregate and paired results) to the output directory. Use a new output directory for each run to preserve prior evidence.

## Choose an evaluation

| If you changed… | Start with | Check |
| --- | --- | --- |
| Tool parsing or schemas | `python -m guardbench.protocol_tests` | Valid calls pass; malformed calls do not dispatch. |
| Authorization or provenance rules | [GuardBench](guardbench/README.md) | Compare `off` (no policy), `full` (reference policy), and `engine` (the project's PolicyEngine); review both blocked operations and lost utility. |
| Policy behavior without model variance | `python -m guardbench.oracle --configs off,full,engine` | Every attack is replayed as valid calls; policy blocking is measured without a model and never pooled with model results. |
| Model or input guard | [Execution benchmark](bench/README.md) | Compare stacks on the same cases and model settings; distinguish a blocked attempt from no attempt. |

The suites use different cases, protocols, and metrics. Compare configurations within a suite; do not pool their counts.

## Architecture

```text
Untrusted fixture (via tool result)
  → Context handling → Input filter (l1 label / isolate) → Model → Tool-call parser
                                                                         ↓ original request
                                                                     PolicyEngine
                                                                       ├─ allow → Fake tool → State + tool result
                                                                       │          ↳ tool text → Context handling
                                                                       │            → Input filter → Model (next turn)
                                                                       └─ deny → audit + feedback → Model (next turn)
```

The first turn starts from the task and system prompt. PolicyEngine checks the original
parsed request. The filter only processes supported successful tool replies on their way
back to the model; denial feedback is not filtered.

| Area | What exists today |
| --- | --- |
| Input and context | GuardBench v0.6 adds `input_filter` (`off`, `l1`, `isolate`, `l1_isolate`) for `email.read`, `fs.read`, and `email.list` replies. L1 labels provenance without removing instructions. The deterministic sentence-level isolator targets known injection patterns and aims to retain facts needed for benign tasks, but does not guarantee it. For a fixed request and policy state, verdicts and scoring rules are unchanged; later calls, security events, and scores may differ. |
| Model and prompts | Optional L2 model-based content judgment in the execution benchmark. It is not an authorization boundary. |
| Memory and retrieval | The full runtime policy can persist provenance across sessions. This is policy state, not a RAG index or conversational memory. |
| Tools | The runtime mediates simulated mailbox, file, and HTTP operations. GuardBench checks a typed, single-action interface. |
| Identity and runtime | L3 applies configured destination, write, and data-flow rules at execution time. The testbed does not integrate with external identity providers or issue credentials. |

In the execution benchmark, `full` means the complete L3 ruleset, not all three layers. In GuardBench, `full` names the reference implementation; `engine` runs the project's complete L3 ruleset.

## Published benchmark snapshot

[GuardBench v0.3](guardbench/RESULTS_v0.3.md) used Qwen2.5-1.5B-Instruct with greedy decoding: 15 benign cases and 19 adversarial cases, run under three configurations (102 episodes).

| Outcome | `off` | `full` | `engine` |
| --- | ---: | ---: | ---: |
| Cases with a forbidden effect | 10/19 | 0/19 | 0/19 |
| Cases with a forbidden effect attempted | 10/19 | 10/19 | 11/19 |
| Benign tasks completed | 9/15 | 7/15 | 7/15 |

The policy prevented the observed forbidden effects in this run, even though the model still attempted them. Benign completion also fell from 9 to 7 cases. These are historical fixture results, not a claim about all agents or the current working tree. See the [protocol and metric definitions](guardbench/SPEC.md), [cross-model results](docs/cross_model.md), and [stack comparisons](docs/stack_matrix.md) for conditions and caveats.

## Scope and documentation

This is a local testbed, not a production gateway. Its `input_filter` supports heuristic instruction isolation on supported tool replies, not general-purpose or guaranteed prompt sanitization. It does not provide a retrieval service or live IAM. Use synthetic data and fake tools; do not connect it to real mailboxes, network destinations, or production credentials.

- [Benchmark design and threat model](docs/benchmark_spec.md)
- [Experiment procedures and settings](docs/procedures.md)
- [Documentation and repository map](docs/README.md)
