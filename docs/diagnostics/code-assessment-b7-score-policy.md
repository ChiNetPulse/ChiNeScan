# Code Assessment score policy

Code Assessment findings use the same score formula in the Python fallback and
the Rust scoring worker. Triage factors are applied to confidence before the
shared severity and age calculation:

- Worth-fixing findings use factor 1.0.
- Verify-before-changing findings use factor 0.5.
- Low-risk and suppressed findings use factor 0.0 and do not reduce the score.
- The total finding deduction is capped at 100 points.
- Not-assessed checks continue to affect only the coverage penalty.

Each score response includes the factors and exclusions in its score inputs and
ledger. Existing stored scans are not rewritten; rescanning applies the current
triage and scoring rules.
