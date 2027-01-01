# PolinRider static detection

ChiNeScan includes one offline rule module, chinescan.core.polinrider_rules,
for both Project Malware Scan and Code Assessment. The module reads bounded file
bytes as data. It does not import, parse by execution, or run scanned project code.
The current pack is polinrider-static version 2026.11.29.1; its IOC date is
2026-11-29, based on the [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-polinrider-github-repo-poisoning-20261129/).

## Coverage

| Rule family | Static evidence | Coverage |
| --- | --- | --- |
| Folder-open editor task | .vscode/tasks.json with a JSON runOn value of folderOpen | Both scan paths; path and JSON content are checked |
| Padded tail | 128 or more horizontal spaces before further content in JS, TS, Python, PHP, or named Tailwind, PostCSS, ESLint, Next, Babel, Jest, and webpack config files | Both scan paths; long source lines are not excluded by line length |
| Loader chain | Network or retrieval marker near eval, exec, process spawn, or related execution marker, within 8,192 bytes | Both scan paths; text heuristic, not control-flow analysis |
| Fake font | .woff2 or .llf file with code/process markers or a PE/ELF signature | Both scan paths; file suffix does not restrict the raw scan |
| Commit rewrite script | git commit --amend near git push --force, including --force-with-lease and -f forms | Static file contents only |
| Auto-push filename | Exact case-insensitive basename temp_auto_push.bat | Static filename check |
| Wallet indicators | Four wallets reported by the CSA note | Versioned with date tags on findings |
| Retrieval paths | /0x/cls and /0x/ls | Versioned with date tags on findings |
| Infrastructure indicators | 95.135.181.84 and 95.135.181.151 | Versioned and tagged time-bound; addresses may rotate |

The shared Code Assessment pass examines regular files regardless of suffix and
does not apply .gitignore; this includes .json, .php, .bat, .woff2, and .llf.
The existing source-language analyzers still use their own file selection.
Project Malware Scan also does not apply .gitignore.

Each pass reports skipped coverage. Current bounds include file count, total
bytes, file bytes, nesting depth, per-file time, and total deadline. Links and
reparse points, special files, unreadable or changing files, and files over a
bound are skipped and make the result partial. The .git directory is intentionally
skipped; history and branch scanning are deferred. The Project Malware Scan
walker also retains its existing generated-directory exclusions and reports them
as skipped. No result with gaps should be presented as full coverage.

## Finding presentation

PolinRider rule IDs start with POLINRIDER-. Findings include file and line,
pattern evidence, the ruleset version, and the IOC update date where applicable.
The triage projection preserves their original severity, confidence, and verdict
and assigns worth_fixing, including paths under tests, vendor, and utils.

The legacy malware-analysis API field verdict retains its existing values for
stored records and clients. Responses add verdict_label; the legacy
clean-no-indicators value is displayed as “No indicators observed
(scope-limited)”. A lack of findings is not a clean bill of health.

## False-positive risks and limits

These are static leads for analyst review. A normal task may intentionally run
when a folder opens. Large whitespace can occur in generated or formatted code.
Network and execution markers can occur independently in a large source file.
Fonts can contain incidental text matching a marker. Commit amendment and
force-push commands can be used for legitimate release maintenance. IOC strings
may be copied into documentation or security reports. The rules use proximity
and content markers rather than proving execution or malicious intent.

The pack can miss encoded or encrypted payloads, split strings, custom loaders
with different APIs, behavior separated by more than the proximity window,
font payloads without visible markers or executable signatures, and indicators
that have rotated or were not in the cited note. It does not inspect commit
history, other branches, reflogs, remote refs, or detect a force-push event.
It does not automatically scan a GitHub account or repository.

## Updating rules

Rule updates are reviewed offline against a dated, attributable advisory or
operator-provided indicator source. Update RULESET_VERSION and, for IOC changes,
IOC_UPDATED_AT together. Keep indicators composed from parts in the rule module
so scanning the rule pack does not match its own source. Add positive and
false-positive tests using inert, test-time temporary files. Never test by
contacting an indicator or executing a fixture. No runtime IOC download or
automatic update is enabled.

## Inert test plan

tests/unit/test_polinrider_rules.py creates temporary text/JSON and font-marker
files during the test run. Positive cases cover every behavior family and the
wallet, path, and IP indicators. False-positive cases cover a non-folder-open
task, an ordinary font header, whitespace in documentation, an amend-only
script, and retrieval/execution markers outside the proximity window. It checks
that .gitignore does not hide PolinRider files from Code Assessment, that long
lines are scanned, that the rule module does not flag itself, and that triage
retains findings under tests, vendor, and utils.

The tests do not create an executable loader or a live malware sample, execute
fixture content, access a GitHub repository, or contact wallets, paths, IPs, or
RPC endpoints.
