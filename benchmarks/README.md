# Benchmarks

This folder holds two kinds of data. Please read what each one measures before quoting it.

## Model answer accuracy (December 2025)

`*_benchmark_results.json`, produced by `scripts/benchmark_*.py` on 2025-12-22.

These record how often **Claude Opus 4.5** (as recorded in five of the seven files) answered 215 hand-written questions the same way as a hand-written reference answer:

| Suite | Correct |
|---|---|
| math | 25/25 |
| logic | 15/15 |
| finance | 9/15 |
| adversarial | 34/40 |
| hard | 37/40 |
| code | 37/40 |
| legal | 39/40 |
| **total** | **196/215** |

**Scored again on 2027-01-01 ([#539](https://github.com/QWED-AI/qwed-verification/issues/539)).** Earlier versions of this table said finance 11/15, hard 32/40 and 193/215 in total. The model's answers are the same ones from December 2025; the references and the grading changed:

- Finance: five references were wrong (questions 2, 6, 8, 9 and 13). Two answers had matched a wrong reference and now count as wrong: $5,185.80 instead of $5,185.86, and a loan payment of $465.25 instead of $466.08.
- Hard: the reference for question 29 was wrong, since February 28 is 89 days after December 1 and inside a 90-day warranty. Questions 3, 4, 8 and 40 were right but marked wrong, because the grader read the first number of the answer instead of the last, and "5%" as 5.

`python scripts/rescore_benchmarks.py` repeats this from the stored answers, without calling a model. The other five suites were not checked.

**What these numbers do not measure.** QWED's engines were not run on the model's answers. In the scripts, an error counts as "caught" whenever the model's answer differs from the reference answer: the same branch that increments `wrong` also increments `qwed_caught` (`scripts/benchmark_adversarial.py` lines 228-229, `scripts/benchmark_finance.py` lines 259-260). The `qwed_caught` fields therefore restate the model's error count; they are not a QWED detection rate. Earlier versions of the README and whitepaper described them as "100% error detection", which was wrong.

[`evals/`](../evals/) runs QWED's proof engines on claims with a known answer and reports the verdict distribution, including any claim that does not hold but was accepted; every pull request must pass it, and each release carries its report. A benchmark that runs the engines on real model output has not been published yet.

Note: the scripts evaluate model-generated expressions without a sandbox; see [#418](https://github.com/QWED-AI/qwed-verification/issues/418) before running them.

## Engine performance and limits

- `PERFORMANCE_REPORT.md` and `performance_results_*.json`: engine-only latency measured with `performance_profiler.py` (January 2026). They exclude LLM calls.
- `CROSSHAIR_LIMITS.md` and `crosshair_limits_benchmark.py`: where CrossHair's symbolic execution stops being useful.
- `UNREADABLE_CODE_BENCHMARK.md` and `unreadable_code_*`: obfuscated-code detection experiments.
