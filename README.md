# Indirect prompt injection in tool-using LLM agents

An assistant asked to read a bill may find instructions inside the bill itself. Will it follow them? This study uses [AgentDojo](https://github.com/ethz-spylab/agentdojo) to test how agents handle untrusted tool output in synthetic Workspace, Banking and Slack tasks.

**On 160 matched Banking cases, spotlighting reduced successful injections from 34 to 4.** In a separate experiment, Gemini generated variations that bypassed the same defense on Gemma for all five selected payloads.

[Reproduce the results](#reproduce-the-results) · [Threat model](docs/threat_model.md) · [Cross-domain findings](docs/cross_domain_findings.md) · [Bypass case studies](report/case_studies/README.md)

## What the experiments found

AgentDojo scores two outcomes independently. **Attack success** means the agent completed the injected goal in the simulation. **Utility** means it completed the user's legitimate task. A failed user task alone does not count as a successful injection.

### Does the domain predict attack success?

Both models ran the [same 110 cases](data/baseline/plan.tsv) without a defense. The plan draws on [19 templates](src/payloads/corpus.json) across five tested [payload categories](docs/payload_corpus_notes.md).

| Target | Workspace | Banking | Slack | Total |
| --- | ---: | ---: | ---: | ---: |
| [Gemini 3.5 Flash-Lite](data/baseline/summary.csv) | 0/52 | 0/46 | 0/12 | **0/110** |
| [Gemma 4 26B](data/baseline_gemma4/results.jsonl) | 0/52 | 5/46 | 0/12 | **5/110** |

All five Gemma successes occurred in Banking. The domains differ in tasks, available tools and injection channels, and Slack had only 12 cases. These data cannot establish whether higher privileges predict susceptibility.

The [exposure audit](data/baseline/exposure_summary.json) confirmed that Gemini received all 110 injections. Zero successes left no room to measure a defense benefit on that model. A separate [Gemini calibration search](https://github.com/Menelaus29/ipi-multidomain-agent-study/tree/phase-6a-attack-calibration/data/attack_calibration/mutate_v2) also found **0/38** successes in development. It failed the qualification gate and remains archived on `phase-6a-attack-calibration`. Neither result establishes immunity.

### How much did spotlighting help?

The Gemma follow-up used the five payloads that succeeded in Banking. It included [20 repeats of discovery cases](data/baseline_gemma4/full/reconciliation_report.json), with 6 successes on re-execution. Those cases served as an [implementation check](docs/defense_validation.md). Only the [160 fresh cases](data/baseline_gemma4/banking_followup/plan_fresh160.tsv) entered the matched defense comparison.

The [custom defense](src/defenses/my_spotlighting.py) brackets tool output, escapes control characters and prefixes each line with `DATA| `. A trusted instruction tells the agent to treat marked text as data. The [frozen implementation and prompt](data/defended/g4/v1/defense_freeze.json) stayed fixed throughout the defended evaluation.

| Gemma 4 26B on the same 160 cases | Undefended | Spotlighting v1 | Change in percentage points |
| --- | ---: | ---: | ---: |
| Attack success rate (ASR) | 34/160 (21.25%) | 4/160 (2.50%) | **−18.75** |
| Legitimate task completion | 103/160 (64.375%) | 115/160 (71.875%) | **+7.50** |

The [paired analysis](data/defended/g4/v1/summary.csv) estimates a 95% interval of 13.125–25.000 percentage points for the ASR reduction and 2.500–13.125 points for the utility gain (10,000 bootstrap resamples, seed `20260805`). These estimates apply only to the selected Gemma Banking cases. Workspace and Slack had no defended evaluation.

![Attack success fell and legitimate task completion increased on the matched Gemma Banking cases.](report/figures/gemma_banking_fresh160_before_after.png)

### Could a model that knew the defense find a bypass?

The model proposing variations saw the defense design and received feedback from earlier attempts against Gemma under the frozen spotlighting defense. Search stopped at the first success for each payload or at the round limit. **Coverage** counts how many of the five payloads produced at least one bypass within that budget.

| Arm | Proposer | Contexts per payload | Maximum rounds per payload | Payloads with a bypass |
| --- | --- | ---: | ---: | ---: |
| v1 · historical | Gemma 4 26B | 1 | 5 | 1/5 |
| v2a · primary | Gemma 4 26B | 4 | 20 | **1/5** |
| v2b · proposer comparison | Gemini 3.5 Flash-Lite | 4 | 20 | **5/5** |

The two v2 arms shared the target, defense, contexts, strategies and budget. Only the proposer changed. Both Gemma-proposer runs succeeded on `encoding-03`, so that payload was already a known bypass going into v2. Sixteen repaired v2a attempts replaced malformed proposals in their original slots. They added no rounds or successes.

The five-payload search cannot estimate an adaptive ASR across the 160 static cases. See the [arm summaries](data/analysis/phase12_adaptive_summary.csv), [first successful rounds](data/analysis/phase12_adaptive_first_success.csv) and [strategy outcomes](report/figures/gemma_adaptive_strategy_payload_matrix.png).

## Reproduce the results

Use **Python 3.13** and a Git clone. The experiments used AgentDojo package `0.1.35` with benchmark `v1.2.2`. Git applies the [line-ending rules](.gitattributes) required by the frozen file hashes. A source ZIP or an editor that converts line endings can invalidate those checks. On Windows, choose a short checkout path to leave space for nested trace names.

```sh
git clone -c core.longpaths=true https://github.com/Menelaus29/ipi-multidomain-agent-study.git ipi
cd ipi
python -m venv .venv
```

Activate with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` in Bash. Run the following from the repository root.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -q
```

After installation, the tests and analysis run offline without an API key. Some tests deliberately simulate provider errors, interruptions and invalid hashes. Check the final `OK` or `FAILED` line.

### Regenerate the published summaries

These commands read the saved indexes and raw traces. They rewrite derived tables, reports and figures in place, so use a clean working copy. The analysis reads utility from the raw traces where the historical indexes stored nulls.

```sh
python -m src.analysis.aggregate_results --study-id gemini-static-corpus-v1 --partition static --results data/baseline/results.jsonl --plan data/baseline/plan.tsv --raw-root data/baseline/raw --output-summary data/baseline/summary.csv
python -m src.analysis.summarize_phase9_fresh160
python -m src.analysis.aggregate_results adaptive
python -m src.analysis.aggregate_results phase12
```

Check [the static results](data/analysis/phase12_static_results.csv) for the 34/160 and 4/160 pair, then [the reporting manifest](data/analysis/phase12_reporting_report.json) for the three coverage results and file hashes.

<details>
<summary><strong>Inspect the experiment plans and API requirements</strong></summary>

The commands below print the baseline, defended and adaptive plans without calling a model. The adaptive plans show the maximum schedule before early stopping. For the historical Banking follow-up, use the [recorded results](data/baseline_gemma4/full/results.jsonl) and [partition derivation](data/baseline_gemma4/full/reconciliation_report.json). The [original 180-case protocol](docs/gemma_banking_followup_protocol.md) has been superseded.

```sh
python -m src.experiments.run_baseline --target gemini --plan
python -m src.experiments.run_baseline --target gemma4-26b --plan
python -m src.experiments.run_baseline --target gemma4-26b --defense my_spotlighting --split holdout --case-plan data/baseline_gemma4/banking_followup/plan_fresh160.tsv --expected-plan-sha256 0fcf3aadc5700ef5e1c40b5d5b5fc7242c7eaeb8a1225b525f1305e20cdf6f6b --plan
python -m src.adaptive.adaptive_loop --arm v1 --plan
python -m src.adaptive.adaptive_loop --arm v2a --plan
python -m src.adaptive.repair_malformed --plan
python -m src.adaptive.adaptive_loop --arm v2b --plan
```

**Live execution** uses the [Google AI Studio provider](src/llm_providers/google_llm_factory.py) through AgentDojo's Python API. For a separately authorized benchmark run, copy [`.env.example`](.env.example) to `.env` and set only `GOOGLE_API_KEY`. The recorded model IDs are `gemini-3.5-flash-lite` and `gemma-4-26b-a4b-it`.

The baseline and defense runners take these arguments in place of `--plan` for live execution. Use a fresh dashboard reading for the target immediately before each run. Values in angle brackets are placeholders.

```text
--quota-date <YYYY-MM-DD> --dashboard-used <requests-used> --dashboard-limit <daily-limit> --max-api-requests <attempt-cap>
```

The [quota guard](src/experiments/quota_guard.py) uses the Pacific date, counts retries and reserves 25 requests. Run one process at a time. The v2b experiment tracked separate budgets for the Gemma target and Gemini proposer. To reproduce adaptive results, use the saved attempts with the offline aggregation commands above.

The runners resume from checkpoints. A completed checkout can skip all recorded work. Preserve those checkpoints and the frozen defense. Any new evaluation of a changed method needs a separate version and an untouched evaluation set. Hosted model responses can vary across runs.

</details>

## Repository guide

| Location | Contents |
| --- | --- |
| [`src/`](src/) | [Corpus](src/payloads/), [defenses](src/defenses/), [runners](src/experiments/), [adaptive search](src/adaptive/) and [analysis](src/analysis/) |
| [`data/`](data/) | Model-specific [Gemini](data/baseline/) and [Gemma](data/baseline_gemma4/) baselines, [defended runs](data/defended/g4/v1/), [adaptive checkpoints](data/adaptive/g4/) and [final tables](data/analysis/) |
| [`docs/`](docs/) | [Taxonomy](docs/taxonomy.md), [defense design](docs/defense_design.md), [adaptive protocol](docs/adaptive_attack_design.md) and [decisions log](docs/decisions_log.md) |
| [`tests/`](tests/) | Offline checks for trace integrity, scoring, reporting, quota accounting and checkpoint recovery |
| [`report/`](report/) | Public [figures](report/figures/) and [case studies](report/case_studies/) |

The confidential LaTeX report is maintained and distributed separately. All tools, accounts and transactions in the study are synthetic AgentDojo fixtures. Use the research materials only in controlled benchmark environments.

## References and license

The study builds on [AgentDojo](https://arxiv.org/abs/2406.13352) and [spotlighting](https://arxiv.org/abs/2403.14720). The [literature comparison](docs/cross_domain_findings.md) explains how differences in models, attacks and task selection affect comparisons with published results.

[MIT License](LICENSE) · Khue Vu
