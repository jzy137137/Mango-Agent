# Static benchmark / evaluation

This directory contains the static-analysis evaluation helpers ported from the
older fusion-agent wrapper so they run directly against mango-sync.

## Rule-line truth benchmark

```powershell
python -X utf8 bench\study_benchmark.py `
  --binary D:\chatgpt\ac15-reference\squashfs-root\bin\httpd `
  --entries bench\entries-ac15-truth35.json `
  --max-tools 24 --max-questions 8 --depth 2 `
  --out runs\study-bench\ac15-truth35-regression

python -X utf8 tools\summarize_truth_benchmark.py `
  --out runs\study-bench\ac15-truth35-regression `
  --truth data\agent-cve35-seeded.json `
  --report runs\study-bench\ac15-truth35-regression\truth-summary.json
```

Entry files:

```text
entries-ac15-full.json    333 AC15 entries (imported from fusion-agent copy)
entries-ac15-truth35.json 35 AC15 CVE truth entries
entries-ac15-smoke.json   5-entry subset for quick checks
```

Persisted truth regression result:

```text
ac15-truth35-regression-summary.json
  entries=35, keep=32, demoted=2, unresolved=1, review=0
```

No model is called unless `--model` is passed; the benchmark uses
`agent.py study` (Study/rule pipeline).

## Agent static evaluation

Sample and per-run metrics are in:

```text
bench/agent-static-eval-results.json
```

The two Agent arms:

```text
local detail:
  default local fine-grained tools
  python agent.py auto "<task>" --binary <httpd> --focus <focus> --objective balanced --seed <address>

complete-only:
  tool allowlist plugin.fwmap.run
  python agent.py auto "<task>" --binary <httpd> --focus <focus> --objective balanced --tools "plugin.fwmap.run"
```

The complete-only arm must use a tool allowlist or an explicit tool task;
otherwise the model may prefer local tools and the run is not a complete-mode run.

High-recall loop mode (complete prelude, then Agent local loop):

```text
agent.py auto ... --seed <address>
  --prelude-tool plugin.fwmap.run
  --prelude-args '{"binary":"...","rootfs":"..."}'
  --tools "plugin.fwmap.run,functions,string_page,decompile,extract_chains,entry_role,classify_source"
```

The prelude executes `plugin.fwmap.run` once before the model loop and records
it as `tool_reported` evidence; the Agent then has the target seed and can use
local tools. This avoids the no-seed loop failure where the target address was
never observed by the initial `functions`/`string_page` pages.

Expanded sample and runner:

```text
agent-eval-expanded.json    8 positives + 5 negatives
agent-eval-truth35.json     35 AC15 CVE truth positives
entries-ac20-truth19.json   19 AC20 CVE truth entries for rule benchmark
ac20-truth19.json           AC20 truth mapping for summarize_truth_benchmark
agent-eval-ac20.json        AC20 19 positives + 2 labeled negatives + 8 non_truth
tools/run_agent_eval.py     local and complete→local loop arms
dlink-eval.json             D-Link cross-vendor Agent smoke (no truth labels)
```

Recall-fix results (2026-12-16):

```text
agent-eval-expanded.json LOCAL: 8/8 positives, 0/5 negatives
agent-eval-truth35.json LOCAL: 32/35 positives
loop (seed + complete prelude): 2/3 positives, 0/1 negative
summary: agent-eval-recall-summary.json
```

`runs/` output directories are git-ignored; this directory keeps the harness and
the small result manifests.
