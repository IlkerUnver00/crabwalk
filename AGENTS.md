# crabwalk — notes for coding agents

EVTX lateral movement hunter (portfolio project for SOC/DFIR job applications).
This file is the single source for any agent or contributor (Codex reads `AGENTS.md`;
`CLAUDE.md` only imports it). It is public, like the rest of the repository.

## Working agreement with the owner

- Talk to the owner in Turkish. Code, comments, commits and docs stay in English; the one
  exception is the Turkish project page (`scripts/project_page.html`).
- Ask before each of these, every time: commit, push, tag or release, anything posted on
  another project (issues, comments), and any download (say which file, from where, how big).
  An approval covers that one action, not the next.
- Never force-push or rewrite `main`; fetch first, push fast-forward only.
- Commits are under the owner's name only: no "Co-Authored-By" or "Generated with" line for
  any AI tool.
- Commands the owner will paste must work in Windows PowerShell 5.1: no `&&`, one command
  per line.
- Never publish anything from `samples/`: it is gitignored because it holds the owner's own
  private logs, a recording with no stated licence, and third-party tools.
- Never add antivirus exclusions or work around a blocked file; see the benchmark notes below.

How the work has been done so far, worth keeping:

- Report what was measured, including when it looks bad. The docs state crabwalk's misses and
  caveats on purpose; keep it that way, and check each number against its source before
  writing it.
- Before committing a rule, allowlist or docs change, have it reviewed against the code by a
  fresh pair of eyes (a second agent or pass told to refute it). Three such rounds on the
  allowlist each found a real hole, one of them opened by relaxing a fail-closed check for
  convenience.

## Where things stand (2026-12-26)

- The project is finished and nothing is pending. v0.1.0 is tagged and released (at
  `40e2fea`). `main` is ahead of it by the project page, the doctype fix, the benchmark
  rerun and eight tests of the shared page style; the detection rules are the same.
- 16 rules, 472 tests (436 in CI; the 36 in `tests/test_corpus.py` need `samples/`).
- Live site: <https://ilkerunver00.github.io/crabwalk/> (project page) and `/demo/`, rebuilt
  from `main` on every push.
- Both bugs this project reported upstream are fixed and closed: Yamato-Security/hayabusa#1932
  (4.2.0) and WithSecureOpenSource/chainsaw#245 (2.17.1).
- The benchmark covers Hayabusa 4.1.0 and 4.2.0, Chainsaw 2.16.5 and 2.17.1. Newer releases
  exist (4.6.0 and 2.18.3 on this date) and have not been measured.
- Not on PyPI. Uploading needs the owner's account and token; the owner does it.

Ideas, none started:

- A rule for RDP logons denied to a valid account (Security 4825, not in `catalog.CATALOG`
  yet). Design it from Microsoft's documentation or an independent recording, not from the
  hold-out corpus, which showed the gap. Its misses were read after the blind run and it has
  one 4825 file, so do not call a score there blind. Take single files from
  `hayabusa-sample-evtx`, never the whole repository: it contains a copy of the hold-out corpus.
- A CI gate with ruff, mypy and coverage.
- A short demo GIF for the README.

## Set up from a fresh clone

The code, the demo logs and 436 tests work without `samples/`. `pip` fetches evtx, pytest and
hatchling from PyPI:

```powershell
git clone https://github.com/IlkerUnver00/crabwalk.git
cd crabwalk
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest tests
.venv\Scripts\crabwalk.exe hunt demo/evtx
```

Expect `436 passed, 36 skipped`, or `472 passed` with the corpora in place. Do not add `-q`:
`pyproject.toml` sets it already, and a second one hides that line. On Linux or macOS the
interpreter is `.venv/bin/python`.

`samples/` is not in the repository. The corpus tests need the first and third entries, the
benchmark the first two and the engines. Commits are the ones the docs were measured on. Clone
the first two with git, not as ZIPs: `scripts/benchmark.py` records the corpus name and commit
from the clone, and inside an unpacked ZIP it would find crabwalk's own.

| Local path | Source | Commit | Licence |
|---|---|---|---|
| `samples/EVTX-ATTACK-SAMPLES/` | <https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES> | `4ceed2f` | GPL-3.0 |
| `samples/EVTX-to-MITRE-Attack/` | <https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack> | `4748560` | CC0 |
| `samples/hayabusa-sample-evtx/YamatoSecurity/LateralMovement/T1563.002_RDP-Hijacking_Security.evtx` | the same path in <https://github.com/Yamato-Security/hayabusa-sample-evtx>; only this file | `0845333` | none stated: local use only |

The engines go under `samples/tools/`, one folder per release, unpacked from these archives on
each project's GitHub releases page. Check the SHA-256 digests in `docs/BENCHMARK.md`:
Chainsaw's archive has the same name in every release.

| Local path | Release | Archive |
|---|---|---|
| `samples/tools/hayabusa/` | Hayabusa 4.1.0 | `hayabusa-4.1.0-win-x64.zip` |
| `samples/tools/chainsaw/` (adds a `chainsaw/` folder inside) | Chainsaw 2.16.5 | `chainsaw_all_platforms+rules.zip` |
| `samples/tools/hayabusa-4.2.0/` | Hayabusa 4.2.0 | `hayabusa-4.2.0-win-x64.zip` |
| `samples/tools/chainsaw-2.17.1/` (same) | Chainsaw 2.17.1 | `chainsaw_all_platforms+rules.zip` |

## Dev notes

- Python >= 3.10, src layout, hatchling build. Runtime dep: `evtx` (+ `tomli` on 3.10
  only). Dev: pytest.
- Venv: `.venv\Scripts\python.exe`; tests: `.venv\Scripts\python.exe -m pytest tests`
- CLI: `crabwalk parse <paths> [--all | --event-id N | --channel X] [--out f.jsonl]`
       `crabwalk sessions <paths> [--include-machine] [--out f.json]`
       `crabwalk hunt <paths> [--out findings.json] [--report r.html] [--layer nav.json]
                             [--graph g.html|g.dot|g.json] [--story story.md]`
- report.py = self-contained HTML (inline CSS + Python-generated SVG attack graph and
  swimlane timeline, theme-aware, no JS). navigator.py = ATT&CK layer JSON.
  style.py = shared CSS + severity palette (status palette, fixed, never themed);
  style.page_head() starts every page built on PAGE_CSS (--report, --graph .html, the demo
  landing page): doctype + <html lang="en">, so no quirks mode (tables inherit body
  line-height; inline SVGs need display:block or they leave a baseline gap). The Turkish
  project page and build_site._redirect write their own doctype; every new page needs one.
- hosts.py = host identity (clean_ip, short_host, HostResolver: IP<->name collapsing).
  Never split an IP on '.' to get a "short name" — use short_host(), it returns None for IPs.
- graph.py = attack-path graph: one node per machine (HostResolver key), edges from
  session movement + findings carrying src_ip/src_host. Layout = longest path on a DAG
  (cycle-closing edges skipped in time order). Exports DOT/JSON/SVG/standalone HTML.
- Finding.src_ip/src_host: fill them whenever the evidence names the source; that is
  what turns a finding into a graph edge. Finding.action: a past-tense phrase without
  the finding's own host, time or user, which the story adds ("installed service 'x' (c:\x.exe)") — every rule sets it; the story
  is built from it. Say only what the record shows ("copied" needs a write AccessMask).
- rules.merge_overlaps(): a finding whose records another rule's finding already cites
  (with ⊇ techniques, ≥ severity, same host/account/source, ≤10 min) goes into that
  finding's `merged` (shown as "also matched", full in JSON). A merge must never drop an
  actor, source or time. Allowlist entries must match merged children too.
- narrative.py = the attack story (hunt prints it; --story md; report "What happened";
  Pages demo page). Every line = one edge visit or one rule burst on a host; sources as the
  step's own records name them; accounts joined by SID except local ones (cloned images
  share local SIDs); gaps > 7 days get a caution before the steps; to_text uses ASCII
  arrows. Changing a rule's wording changes quoted output in README/docs/writeups.
- Sources of spawned processes: execution._spawn_source() (the remote 4624 session of the
  process's LogonId) for WMI/WinRM/DCOM/tsclient children. Sysmon 3: never trust
  Source/Destination as local/remote (inbound records put this host on either side); use
  HuntContext.connection_peer(), which returns None when the record cannot tell.
- Sysmon 11 is kept only for Startup-folder files (catalog CONTENT_FILTERS), like Sysmon 13
  for service ImagePath writes. Every technique ID a rule emits needs a name in attack.py
  (a test scans the rules).
- HuntContext.service_installs merges 7045 + 4697 + Sysmon 13 (Services\*\ImagePath);
  use it instead of reading 7045 directly so rules work on Sysmon-only exports.
- catalog.CONTENT_FILTERS narrows high-volume IDs (Sysmon 13) at parse time; parser
  calls catalog.keep_event().
- Parse robustness: parser._read_records() never raises for a bad file or record;
  file-level problems go to ParseStats.file_problems (never capped), record-level to
  errors (capped at 20). CLI exits 1 only if there was damage AND no record could be decoded
  (cli._exit_code); 2 for a bad path, config or option.
- Named-pipe telemetry: Sysmon 18 with Image "System" = connection arrived over SMB
  (remote). Security 5145 on IPC$ logs the pipe in RelativeTargetName + client IpAddress.
  PsExec stdio pipes "<svc>-<SOURCEHOST>-<pid>-stdin" name the machine PsExec ran on.
- Rules live in `src/crabwalk/rules/` (base.py = Rule/Finding/HuntContext; one module
  per theme). New rule: subclass Rule, add to ALL_RULES in rules/__init__.py, test it. If it
  reads a new event ID, add that to catalog.CATALOG first, or the parser drops the record.
  Rule and test counts then change in README (highlights, Step 3, rule and coverage tables),
  DETECTIONS.md, COMPARISON.md, the "16 now" notes in BENCHMARK.md, the project page and here.
- config.py = TOML tuning layer (`hunt --config`, `crabwalk config [FILE|--example]`).
  A rule exposes a knob by giving it a class-level default and listing its name in
  `tunables`; the default's type (bool/timedelta/int/tuple) decides parsing, and
  `crabwalk config --example` picks it up automatically (a test enforces it). Read
  tunables from `self`, never from module constants. Allowlist suppresses findings
  AFTER the rules run; suppressed ones must stay visible (CLI count, JSON, report).
  `fields` = one table (`[allow.fields]`) or several (`[[allow.fields]]`); EVERY
  evidence event must fully match one table (carry all its fields, all regexes hold).
  That fails closed on typos/foreign fields. Each table must name one of
  config.IDENTIFYING_FIELDS (an allowlist: ServiceName, ImagePath, RelativeTargetName,
  PipeName, TaskContent, CommandLine, ScriptBlockText...); anything else (who/where,
  Image, per-type constants like AccountName/ObjectType) may only narrow. Empty tables
  and any-value regexes (probed against _PROBES) are refused at load. Near misses warn
  (screen() gets ctx.events for the typo check). A rule that adds an event type to its
  `evidence` changes what entries must describe — if that type needs a new identifying
  field, add it to IDENTIFYING_FIELDS (CW-001 keeps the install only, its logon is
  users/sources; CW-002's hop records are who/where only).
- Anonymous logons: `hosts.is_anonymous(name, sid)` — the SID (S-1-5-7) decides; the
  name is localized, so it is only the fallback for records without a SID.
- Docs: docs/DETECTIONS.md = per-rule reference (states test and finding counts) —
  update it with any change to a rule's logic, tunables, evidence or validation.
  docs/writeups/ (case write-ups on demo/evtx data), docs/COMPARISON.md (sourced claims
  about other tools), sigma/ (pySigma-validated, not loaded by crabwalk). demo/ = nine
  GPL-3.0 corpus files; tests/test_demo.py pins their results and always runs in CI.
- Pages site (scripts/build_site.py, .github/workflows/pages.yml): the root is the Turkish
  project page, scripts/project_page.html, whose {{name}} fields build_site fills in: the
  demo run's counts and severity bar, the Navigator card and link, the rule count
  (len(ALL_RULES)) and the version (__version__); the demo lives under /demo/
  (root report.html/attack-paths.html redirect there; a root copy of navigator-layer.json
  keeps pre-move Navigator links working). Everything else on the page is static, like
  DETECTIONS.md's counts: test counts (472, 436 in CI, 36 corpus), benchmark tables and
  highlights, CW-016 3/3, 571 files, module count, "10 kanalda 54 olay ID'si", the 22/7
  ground-truth entries, per-rule corpus counts and the 13-of-16 corpus-validated rules, the
  demo path hosts and 10.0.2.16. Update them when those change. Uppercase-styled labels on a
  lang="tr" page turn i into İ, so English words there need lang="en".
- Machine accounts: always `hosts.is_machine_account()` (handles `DOM\PC$`,
  `PC$@REALM`); never `endswith("$")` inline.
- Test data: `samples\EVTX-ATTACK-SAMPLES` (sbousseaden repo, shallow clone, gitignored);
  integration check: `crabwalk sessions "samples\EVTX-ATTACK-SAMPLES\Lateral Movement"`
- tests/test_corpus.py = ground-truth harness (filename->technique), skips if corpus
  absent; resolve via CRABWALK_SAMPLES env or default samples\ path. Add a new detection
  rule => also add a corpus entry proving it fires on a known sample, and a
  NEGATIVE_TRUTH entry for look-alike attacker activity it must not mislabel. No sample of
  the technique: unit tests only, and say so in DETECTIONS.md (CW-001, CW-002, CW-010).
- Visual check of HTML output: render with Edge headless
  (`msedge --headless=new --screenshot=out.png --window-size=1300,1212 file:///...`,
  URL-encode non-ASCII characters in the path) and look at the PNG; docs/report-screenshot.png
  is the README hero (`crabwalk hunt demo/evtx --report`, `--force-dark-mode
  --hide-scrollbars --window-size=1300,1580`) and docs/writeups/img/01-attack-path-graph.png
  the write-up's graph (`crabwalk hunt demo/evtx/LM_renamed_psexecsvc_5145.evtx --graph`,
  `--force-dark-mode --hide-scrollbars --window-size=1100,520`). Regenerate both when rule
  wording, the graph or the page CSS changes. From bash, launch Edge via PowerShell
  Start-Process (the bash call returns before the PNG is written).
- Parser reality (learned the hard way): pyevtx-rs nests XML attributes under
  `#attributes` (Provider Name, TimeCreated SystemTime, Security UserID) — NOT `@name`.
  Record-level `timestamp` is often FILETIME-null (1601); event_timestamp() prefers
  System/TimeCreated/@SystemTime. dedup_events() collapses same-record copies across
  overlapping exports (keyed on computer+channel+record_id+ts). record_id =
  System/EventRecordID (what Event Viewer shows, kept by every export); record_number = the
  record's position in its EVTX file (renumbered by filtered re-exports). Cite EventRecordIDs
  in docs.
- Design rules: unparsable records are counted, never fatal; minimal dependencies
  (offline DFIR boxes); all timestamps UTC.
- `samples/` is gitignored — local EVTX test data lives there, and the benchmark's tool
  releases under `samples/tools/` (first run: `hayabusa/` 4.1.0 and `chainsaw/chainsaw/`
  2.16.5; rerun: `hayabusa-4.2.0/` and `chainsaw-2.17.1/chainsaw/`, which fix the escaped
  `\\*\IPC$` bug; SHA-256 in docs/BENCHMARK.md). `scripts/benchmark.py` reruns the comparison
  (minutes per corpus) into `--out` (docs/benchmark/results*.json: one file per corpus and
  engine pair). Always pass a new `--out`: the default overwrites results.json. That file has
  the first run's engine rows with crabwalk's current ones; crabwalk's first-run rows are in
  the same file at commit 9d23709. The script ignores the engines' exit codes, so a release
  that rejects an option counts as 0 alerts: run a known file first and read stderr. It does
  not produce the loaded-rule counts, the three-run timing medians or the runs without
  experimental/deprecated rules; those were separate runs. `--folder .` runs a whole corpus
  (subfolders grouped),
  `--reuse OLD.json` keeps the engines' rows and reruns only crabwalk. Second corpus
  (hold-out) = `samples\EVTX-to-MITRE-Attack` (mdecrevoisier, CC0): never design or tune a
  rule on its records; `results-evtx-to-mitre-attack-blind.json` is the run before any change,
  and BENCHMARK.md lists every change it prompted. Third corpus = `samples\hayabusa-sample-evtx`
  (only CW-016's dev sample; no licence stated: local use, never vendor it). Never write the tools' raw alerts to disk: they copy the
  samples' malware command lines and Windows Defender flags/quarantines such files —
  parse stdout in memory (the script does). Hayabusa's channel filter skips Sigma rules
  without a Channel: run raw rules with `-A`. Chainsaw before 2.17.1 rejects `|re|i` (see
  sigma/README).
- Roadmap lives in README.md — keep the checkboxes current as steps land.
