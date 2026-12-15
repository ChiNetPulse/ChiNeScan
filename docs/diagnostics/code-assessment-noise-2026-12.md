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

### Phase A baseline versus first measured fix

| Measure | Before | After | Change |
| --- | ---: | ---: | ---: |
| Total findings | 176 | 176 | 0 |
| Worth fixing / verify / low risk | 33 / 42 / 101 | 33 / 42 / 101 | 0 |
| Findings / 1,000 source lines | 1.4773 | 1.4769 | denominator grew by 39 harness/report lines |
| Report items after grouping | 86 | 86 | 0 |
| Low-risk grouped rows | 61 | 61 | 0 |
| Low-risk findings represented in UI and Markdown count | 61 (undercounted) | 101 | +40 correctly counted |
| Corpus macro precision / positive recall | 55% / 100% | 55% / 100% | 0 |
| Score effect change | — | 0 | scoring logic unchanged |

The first behavior change is count reconciliation only. It makes every low-risk
finding visible in the collapsed-section total and in exports while retaining
the existing grouped locations. No finding was added, removed, demoted, or
re-scored. The 39-line source denominator drift comes from diagnostic and test
code added after the first scan; the finding count and triage distribution are
identical.

## Fixes and remaining diagnosis

The report now carries each grouped low-risk problem's underlying finding count,
and the UI and Markdown show that count without repeating the internal rule ID.
This change is justified by the measured 40-finding undercount. Corpus precision
and recall, finding volume, and score inputs remain unchanged. Further scanner
or triage behavior tuning is not included in this first measured fix: the 55%
corpus precision is based on small synthetic controls whose comments claim
mitigations that the static scanner cannot prove. Tuning those broad predicates
without a larger, independently labelled corpus risks hiding real issues. The
owner should provide safe aggregate measurements from representative repositories
before any additional suppression or severity change is made.

## Owner run

On Windows, run this one line from the repository root and paste back only the
human summary (including the per-rule table), never source content:

```powershell
uv run --locked --python 3.12 python scripts/assess_noise.py "C:\path\to\your\repository" --json assess-noise-metrics.json --by-rule
```
