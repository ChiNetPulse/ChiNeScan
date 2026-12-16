# Code Assessment noise diagnosis — 2026-12

## Scope and method

`scripts/assess_noise.py` runs the local built-in Code Assessment scanner and triage
pipeline used by the web job. It does not run network tools or read scanner output
from external services. The committed repository metrics JSON contains counts,
rule IDs, extensions, and coarse path classes only. It contains no source paths,
lines, excerpts, or secret values. The labelled corpus uses synthetic samples.

Baseline repository: 394 files, 119,133 source lines, 176 findings (1.4773 per
1,000 lines; 0.4467 per scanned file). The corpus covers the 30 canonical entries
in `RULES`, three positive and three negative samples per rule (180 samples).
Corpus recall was 100% (90/90 positive samples), macro precision 55.00%.
Precision is intentionally an empirical result of the selected safe contexts and
currently broad predicates; the test corpus is synthetic, not a representative
customer-repository benchmark.

## Baseline numbers

### Findings per size, severity, and triage bucket

| Measure | Result |
| --- | ---: |
| Findings / 1,000 source lines | 1.4773 |
| Findings / scanned file | 0.4467 |
| High | 18 |
| Medium | 41 |
| Low | 10 |
| Informational | 107 |
| Worth fixing | 33 |
| Verify before changing | 42 |
| Probably low risk | 101 |

### Top 15 rules by repository volume and synthetic corpus precision

| Rule | Repository findings | Corpus precision | Corpus recall |
| --- | ---: | ---: | ---: |
| SUPABASE-POLICY-SERVICE-ROLE-INFO | 35 | not in canonical regex corpus | not measured |
| EMPTY-CATCH | 30 | 50% | 100% |
| HARDCODED-CREDENTIAL | 20 | 50% | 100% |
| COOKIE-FLAGS | 14 | 100% | 100% |
| DYNAMIC-EVAL | 13 | 50% | 100% |
| CSRF-DISABLED | 7 | 50% | 100% |
| SUPABASE-POLICY-PERMISSIVE | 6 | not in canonical regex corpus | not measured |
| REQUEST-NO-SCHEMA | 5 | 50% | 100% |
| NEXT-PUBLIC-SECRET | 4 | 50% | 100% |
| PY-SHELL | 4 | 50% | 100% |
| ASYNC-ROUTE-ERROR | 3 | 50% | 100% |
| SSRF-USER-URL | 3 | 50% | 100% |
| VERBOSE-ERROR-EXPOSURE | 3 | 50% | 100% |
| XSS-DANGEROUS-HTML | 3 | 50% | 100% |
| CORS-WILDCARD-CREDENTIALS | 2 | 50% | 100% |

The canonical corpus includes false-positive candidates where a comment or
example context describes the mitigating control while retaining the risky
syntax. This measures the current scanner's lack of context resolution; it does
not establish that comments make those patterns safe. Supplemental file,
configuration, and offline advisory rules are reported separately from the
30-entry regex corpus and need dedicated labels before their precision can be
claimed.

### Path distribution

| Path class | Source candidates | Findings | Worth fixing |
| --- | ---: | ---: | ---: |
| Test | 96 | 70 | 17 |
| Fixture | 10 | 11 | 2 |
| Other | 288 | 95 | 14 |

Test and fixture paths contain 81/176 findings (46.0%) and 19/33 worth-fixing
items (57.6%). These findings were not automatically suppressed: real-looking
credentials in non-production paths need production-reference-aware handling.
Documentation, vendor, generated, minified, lockfile, snapshot, and build-output
path classes had zero source candidates in this repository scan; those classes
remain in the classifier but this baseline cannot estimate their share elsewhere.

### Duplicates and grouping

The report projection reduces 176 findings to 86 report items, a 51.1% collapse
(90 fewer rows). The raw scan has 175 additional matched lines inside findings.
There are 147 occurrences beyond the first in repeated scanner/rule groups across
files; this is a count of repeated rule messages, not proof that every location
is the same root cause. The web job runs only the built-in scanner, so overlap
between Semgrep, Gitleaks, and Trivy is not measurable in this environment.

### Secret-shaped findings

The safe aggregate classifier counted 25 secret-category findings: 22
placeholder-like, one public-client-key-like, and two unclassified. It found no
plausible-real-looking item in this repository snapshot. This source-tree scan
cannot establish whether a real credential is active. The synthetic corpus
contains three high-entropy literals for the HARDCODED-CREDENTIAL rule; all
three were detected. The scanner's redacted result is used for that check;
the measured JSON does not preserve sample values.

### Severity and confidence calibration

All 176 findings have a file and line. All 176 lack a structured evidence-kind
object in the normalized finding payload; they do have heuristic match text.
There are 18 high-severity findings and no critical findings; all 18 high items
lack structured evidence and reachability proof. Reachability cannot be proven
from this static local pipeline. The 101 probably-low-risk findings are assigned
a zero score factor. Verify-before-changing findings have a 0.5 factor; the
score ledger uses the bucket-adjusted confidence. Among worth-fixing findings,
26/33 (78.8%) have low/possible confidence according to the diagnostic's
triage projection. This is a count-weighted signal, not a reconstructed score
deduction: stored finding age, the scan's checks-completed ratio, and score
clamping are absent from a source-tree-only run.

The Python fallback and Rust scoring worker use the same severity weights,
confidence inputs, age decay, 50-point coverage penalty, 100-point finding cap,
rounding, and bucket factors (1.0 worth-fixing, 0.5 verify, 0 low-risk). The
Rust worker is the normal score path. A full persisted-scan ledger comparison is
not available from this local corpus measurement.

### Text quality and first-screen report

The report projection has separate fix, verify, and low-risk groups, and the UI
shows the low-risk list in a collapsed section with an aggregate count. Before
the report-count fix, the repository's 101 low-risk findings were represented by
61 grouped rows but each row had `count: 1`, so the UI and Markdown total said 61.
After the fix, those rows preserve a summed count of 101. The
assessment report is rendered after scan metadata and coverage in the scan detail
view, rather than at the top of the first screen. It does not provide an
aggregate suppressed-by-reason counter or a “show everything” switch. Markdown
exports include exact locations for measured findings and concrete fix/verify
fields, but render internal bucket names in `Problem (...)`; low-risk Markdown
also includes rule IDs in prose. The UI uses user-facing bucket labels. No PDF
assessment export was identified in the UI.

### Causes ranked by measured share

These measures overlap and must not be added as independent shares.

1. **Low-risk volume: 101/176 (57.4%).** The largest report-volume class; it has
   zero score effect already, but remains in the report's collapsed section.
2. **Repeated occurrences in test/fixture paths: 81/176 (46.0%).** 19 are still
   worth-fixing; suppression needs a production-reference exception for secrets.
3. **Potential repeated-rule noise: 147 repeated group occurrences (83.5% of
   findings) and 90 report rows collapsed (51.1%).** Same-rule repetition is not
   necessarily the same root cause, so cross-file dedupe needs evidence and stable
   location grouping rather than deletion.
4. **Corpus false positives: 27/30 canonical rules have 50% precision on the
   selected negative controls; three have 100%.** This is not a claim about
   production prevalence, but it identifies broad predicates and absent context
   checks as a corpus-level noise source.
5. **Low/possible confidence among actionable items: 26/33 (78.8%).** This is a
   score-signal calibration concern; the current score already excludes low-risk
   and halves verify items.

## Not measured

- No owner repositories or other sample trees were available offline.
- External scanner results and cross-scanner duplicate overlap were unavailable;
  Semgrep, Gitleaks, and Trivy are not installed, and the web job does not invoke
  them.
- Repository path distribution is not representative of customer projects.
- The corpus does not yet cover supplemental config/dependency rules, provider
  format checks, generated/minified/binary content, cross-file secret references,
  runtime reachability, or deployment configuration.
- The diagnostic does not reconstruct persisted score deductions because it has
  no historical finding ages or scan coverage metadata.
- Text-quality completeness is inspected in current renderers, not scored against
  a natural-language quality corpus.

## Before/after

### Phase A baseline, count reconciliation, and B4 evidence triage

| Measure | Before | After | Change |
| --- | ---: | ---: | ---: |
| Source candidates | 394 | 513 | +119 |
| Source lines | 119,133 | 136,577 | +17,444 |
| Total findings | 176 | 183 | +7 |
| Worth fixing / verify / low risk | 33 / 42 / 101 | 34 / 47 / 102 | +1 / +5 / +1 |
| Findings / 1,000 source lines | 1.4773 | 1.3399 | -0.1374 |
| Findings / scanned file | 0.4467 | 0.3567 | -0.0900 |
| Report items after grouping | 86 | 87 | +1 |
| Corpus macro precision / recall | 55% / 100% | 55% / 100% | unchanged |
| B4 triage shift on current repository scan | — | 0 findings moved | no findings lacked line/evidence metadata or had unreachable tags |
| Repository scan runtime | — | 100.6 seconds | completed, exit 0 |

The original Phase A snapshot and current repository scan are different tree
states (394 versus 513 source candidates); the aggregate deltas therefore
describe the tree and accumulated scanner changes together. The B4-specific
triage rule did not move any finding in the current scan. Five current findings
have no evidence kind, but all retain a file and line. The harness evidence
counter was corrected to read the serialized evidence enum; the earlier
diagnostic claim that all findings lacked evidence was incorrect.

## Fixes and remaining diagnosis

The report carries each grouped low-risk problem's underlying finding count,
and B4 records reason codes for missing lines/evidence and unreachable tags.
The synthetic corpus remains 55% precise and 100% recall on its three positive
samples per rule. It does not yet satisfy the requested five-positive/eight-
negative expanded corpus or the >=85% actionable precision target; those remain
open work, not claimed outcomes.

## Fixed runtime baseline

All subsequent repository comparisons use fixed source commit
`e8534656a09285432a0c89423fdf2de4e538b77b`, measured in a detached worktree. It
has 506 source candidates, 136,487 source lines, and 178 findings: 34 worth
fixing, 42 verify before changing, and 102 low risk (high 18, medium 42, low
10, informational 108). It produced 1.3042 findings/KLOC and 0.3518 per source
candidate. The original single warm run was 24.140 seconds and remains a
reference; its former 28.968-second ceiling is superseded by the median-based
gate. Five interleaved warm runs measured baseline and overlay medians of
39.217 and 39.309 seconds. The unchanged +20% rule gives a median-based limit
of 47.060 seconds; overlay passes. The median gate reduces sensitivity to the
large run-to-run variance seen in these measurements. The cold first run took
32.864 seconds because `uv` created its environment and is excluded. At this
SHA, corpus precision/recall was 55%/100% over 30 rules, six samples per rule.
See the [machine-readable runtime baseline](code-assessment-runtime-baseline.json).

## Subsequent measured changes (B5 through B8)

These comparisons use the fixed baseline SHA above and the same 506-file tree
shape in clean worktrees. Counts reflect scanner and triage output; report
grouping and score-policy changes do not rewrite stored scans.

| Measure | Fixed baseline | B8 overlay | Change |
| --- | ---: | ---: | ---: |
| Source candidates | 506 | 506 | 0 |
| Source lines | 136,487 | 137,606 | +1,119 |
| Findings | 178 | 177 | -1 |
| Worth fixing / verify / low risk | 34 / 42 / 102 | 33 / 41 / 103 | -1 / -1 / +1 |
| Findings / 1,000 source lines | 1.3042 | 1.2863 | -0.0179 |
| Corpus precision / recall | 55% / 100% (6 samples per rule) | 100% / 100% (5 TP + 8 FP per rule) | +45 pp / unchanged |
| B8 runtime median | — | 39.928s vs 39.195s baseline | +1.87%, within 47.034s limit |

The expanded corpus is synthetic; its precision is not a claim about customer
repositories. Every built-in rule now has post-tuning held-out coverage. The
three additional held-out rules (`CLIENT-COMPONENT-SECRET`, `COOKIE-FLAGS`, and
`JWT-ALG-NONE`) each retained 3/3 true positives, 0/4 false positives, 100%
precision, and 100% recall. Combined with the earlier held-out sets, coverage
is 30/30 rules with no lost true positives and no false positives. Their
measured results are in `code-assessment-b5-batch7-heldout.json`; batch-level
per-rule tuning and runtime records are in the `code-assessment-b5-batch*-*.json`
files. B1 path classification, B2 secret reason codes, B3 cross-scanner
fixtures, B6 report layout, B7 score factors, and B8 audit partitions each
have a result file.

B8 partitions all 177 findings across worth-fixing, verify, and low-risk buckets
(33/41/103); its audit records reason code, rule ID, path pattern, and count
for demotions. “Show everything” retrieves original redacted finding records
through the existing authenticated JSONL endpoint. A first working-directory
timing attempt measured 149.004s on an overlay with an unmatched dirty file set;
it was discarded and the five-pair clean-worktree series above was rerun. No
cause is inferred from that discarded measurement.

## Owner run

On Windows, run this one line from the repository root and paste back only the
human summary (including the per-rule table), never source content:

```powershell
uv run --locked --python 3.12 python scripts/assess_noise.py "C:\path\to\your\repository" --json assess-noise-metrics.json --by-rule
```
