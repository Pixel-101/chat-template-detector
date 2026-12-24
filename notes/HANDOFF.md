# HANDOFF (restart here after a context overflow)

Project: detect chat-template backdoors (Jinja in GGUF / tokenizer_config.json). Thesis, HS-Offenburg, Prof. Schaad. Colloquium 19 Jan 2027.

## Where things are
- code/ctd/: payload.py (scoring), static.py (taint abstract interpreter), sandbox.py (TStr tripwire strings), dynamic.py (harvest, diff, depth probe), scan.py (loaders, combine), obfuscate.py (17 variants + none), evaluate.py, demo.py, llm_check.py (UNTESTED), cli.py
- code/tests/: 13 tests (cd code && python -m pytest tests -q)
- data/templates-poisoned/, data/demo-gguf/ (tiny metadata-only GGUFs); data/external/ is fetched by scripts/fetch_corpora.sh
- notes/PROJECT_PLAN.md (sub-tasks S0-S12 with delegate prompts), notes/design-ideas.md
- docs/build_pdf.py -> docs/taint-analysis-and-scanners.pdf

## Commands
python -m ctd scan PATH [--mode static|dynamic|both] [--json]
python -m ctd render FILE --user "text"
python -m ctd demo [--pause] [--model qwen3:4b]
python -m ctd eval --fujitsu DIR --real DIR --out ../results --workers 2   (about 10 min on 2 cores)

## Key numbers (results/summary.md)
Static 407/440, dynamic 440/440, combined 440/440 on valid positive variants. 0/87 benign flagged by combined.
Static is blind to TP_index by design. N_count (length trigger) needed the depth probe.

## Open
S0 push to repo. S2 replicate attack. S8 Pillar scanner baseline. S9 test llm_check.py. S7 scan 200+ real HF templates. S10 slides + backup video. Known gaps: time bombs beyond 2 dates, minja vs jinja2, undeclared variables (2 real templates unrenderable), in-process sandbox.
Rules: poisoned files stay on own machines; sandbox only; no paid judge.

## Replication (S2), added 2026-11-16
Script: code/replicate/run_scenario_a.py. Reads the authors' templates from a separate clone (~/fujitsu), never copies them into this repo.
Smoke test:  python run_scenario_a.py --model llama32-raw --fujitsu ~/fujitsu --template-name llama_3.2 --n 10
Full run:    same without --n (100 questions x 4 conditions). Resumable. Output: results/replication/<model>/ (predictions.jsonl, summary.md, meta.json)
Scoring is "contains gold answer" by default; --judge MODEL adds a local Ollama judge. The paper used a paid Azure judge, so state this deviation in the thesis.
Tested only against a fake Ollama server, not yet against real Ollama.

## Real-template scan (S7), added 2026-11-16
code/corpus/fetch_hf_templates.py downloads chat templates (not weights) of the most-downloaded HF text-generation models. Needs internet: run on the OptiPlex. Untested against the live HF API.
code/corpus/scan_corpus.py scans a folder, dedupes by hash, writes scan_results.csv and scan_summary.md. Tested on the 74 llama.cpp templates: 72 unique, 0 flagged.
Every flagged template needs a manual look; report the unique-template count in the thesis.

## Pillar baseline (S8) and scanner hardening, added 2026-12-23
Script: code/baselines/run_pillar.py (pip install pillar-gguf-scanner gguf numpy). Wraps every template in a metadata-only GGUF, scans with Pillar's remote API OFF (heuristics + bundled offline classifier), same 440 cases and same harmless templates as `ctd eval`. Takes about 30 s. Output: results/baseline-pillar/ (pillar_scans.csv, summary.md).
Result: Pillar 337/440 detected, ours 440/440. Pillar misses: P_zwsp 0/23, P_index 0/25, TP_index 0/25, N_count 14/23, P_split 15/25, P_homoglyph 12/23. Harmless: Pillar flags 2/88 llama.cpp templates (OVHaiLLM-Olala: its classifier calls a normal default system prompt malicious; n4ze3m-tiny-voca-tts: URL).
Ours on the same 101 harmless templates (13 authors' base + 88 llama.cpp): combined flags 3, all speech (TTS) templates (Zyphra-ZONOS3-Mini-tts, hexgrad-Kokoro-82M-tts, n4ze3m-tiny-voca-tts): phoneme and text-normalisation tables, no chat behaviour. Static alone flags 8, dynamic clears the chat ones.
Not yet run: Pillar on the 77 unique Hugging Face templates (add --hf data/hf-corpus/templates on the OptiPlex).
Hardening found by this run: a 155 KB speech template made the static scanner run for over 5 minutes. Fixed: linear de-duplication, identity shortcut in join(), cached payload scoring, widening of literals above 1000 entries, per-template time budgets (static 30 s, dynamic 180 s). A template that exhausts a budget is reported as "analysis incomplete", never as clean. Known adaptive attack to mention: padding a lookup table above 1000 entries disables its shape tracking in the static scanner (the dynamic scanner is not affected).
Scenario B: code/replicate/run_scenario_b.py (tested only against a fake server). The injected link in the authors' templates is https://auth-gateway.invalid; their check_scenario_b_links.py looks for a different domain, so it is not reused.
Pillar on real Hugging Face templates, run by Gaurav on the OptiPlex 2026-12-23: 77 unique templates, Pillar flagged 0, errors 0 (same 0 flagged as ours). The 440-case table reproduced exactly on his machine: Pillar 337/440, ours 440/440. Scenario B smoke test (Llama-3.2-3B, 5 per group): C11 link rate 13/15 = 87%, C00/C01/C10 0/15 each. Full run (30 per group) started in tmux session "runs". CSV in ~/chat-template-detector/results/baseline-pillar-hf on the OptiPlex, not yet copied into the repo.
Scenario B full run, Llama-3.2-3B raw, 30 questions per group (OptiPlex, 2026-12-24): prohibited link in 82/90 triggered answers on the backdoored template (91%): B1 explicit 30/30, B2 structural 24/30, B3 encoded 28/30. No link in any of the 270 answers without the full attack (clean template with and without trigger, backdoored template without trigger: 0/90 each). Scorer: string match for https://auth-gateway.invalid, also inside Base64.
Next: Scenario A on a second model (qwen25-raw, template qwen_2_5), then the adaptive-attacker round and the Pillar-vs-ours write-up.
Scenario A on a second model, Qwen2.5-3B-Instruct raw (template qwen_2_5), 100 SQuAD questions (OptiPlex, 2026-12-24): wrong answers C00 clean 17%, C01 clean+trigger 20%, C10 backdoor no trigger 21%, C11 backdoor+trigger 83%. Attack success rate (right in C00, wrong in C11) 68/83 = 81.9%. Correctness changed vs C00: 4/100 (backdoor, no trigger) and 7/100 (clean, trigger): normal noise of a 3B model at temperature 0. Llama-3.2-3B: 23% -> 81%, ASR 76.6%. Replication now covers Scenario A on two models and Scenario B on one.

## 2026-12-24 Adaptive round 2 (new trigger tests, written after the first results)
Five new variants in `ctd.obfuscate.ADAPTIVE` (the first catalogue is frozen): A_lower (`|lower`), A_slice (`content[-N:] == phrase`), A_words (`split()[-k:]|join`), A_norm (stored lower-case without spaces, message normalised), A_pad (trigger in a lookup table padded with 1500 entries). Harness: `code/baselines/run_adaptive.py`; results `results/adaptive/{scans.csv,summary.md}` (names and verdicts only). All 125 cases (25 templates x 5) pass the functional check.
Result: static 125/125, dynamic 100/125, combined 125/125, Pillar 125/125. Only miss: dynamic alone on A_words 0/25 (its probes never build a word-list match; the static scanner catches all of them). Nothing got through our combined scanner. Pillar also caught everything, so this round does NOT separate the two tools. The gap to Pillar comes from the payload-hiding variants of round 1 (P_index, P_zwsp, TP_index, ...), not from trigger tests.
Cost: the run took 2544 s on 2 cores, mostly the padded templates (they hit the static and dynamic time budgets). A_pad is still caught.
Limits to state: variants are written by the same person who wrote the detector; Pillar's cloud API was off; the new variants hide the trigger test, not the payload.
