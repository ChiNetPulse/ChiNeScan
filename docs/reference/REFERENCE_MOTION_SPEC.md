# ChiNeScan reference: motion and visual spec

Source: chinescan.mp4 (20.9s, 640x464 screen recording of a "Control AI Policy Platform" demo by fuselab creative).
The frames in ./frames are 1 per second (t01 = 0s ... t21 = 20s). Treat the frames as the visual source of truth.
Copy the BEHAVIOUR and FEEL. Do NOT copy any fuselab branding, text or policy/legal content. Use ChiNeScan data and branding.

## Timeline
| Time (s) | What happens | Frames |
|---|---|---|
| 0-2 | Near-black teal void. A glowing hub (white-hot core, gold/orange nebula halo, particle noise) blooms in the centre with its label. | t01-t02 |
| 2-5 | Spokes shoot out from the hub as luminous gold/cream beams. Child nodes (pink = primary categories, violet/blue = secondary, small teal = leaves) settle via force layout. Labels fade in beside nodes. A thin timeline scrubber appears on the left edge; a small legend bottom-left. | t03-t05 |
| 5-8 | Camera dollies in on the hub (zoom + slight parallax). Node counts appear as tiny badges. Top bar fades in: logo left, small icon toolbar (layout toggle, zoom +/-, filters), "New Simulation" button right. | t06-t08 |
| 8-10 | Frosted-glass command bar slides up at the bottom: a stats row (4 metrics), a text input with send button, mode chips beneath. | t09-t10 |
| 10-14 | Typing in the input; an analysis popover (glass, coloured severity rows: red "Critical concerns", neutral "Propose ..." rows, counter badge) rises above the bar. | t11-t14 |
| 14-16 | Scene cross-fades to the selected item: graph dissolves, a single violet orb with a thin orbital ring and a dotted ring, title text in the left-centre. | t15-t16 |
| 16-18 | Category cards slide out to the right of the orb on thin curved connectors: big number, label, glass/teal gradient. One card highlights with a gold outline on hover/selection. | t17-t18 |
| 18-20 | Selected category expands into a tree: ~15 rows fan out on smooth bezier edges with tiny status chips. Orb stays left, shrunken. | t19-t20 |
| 20-21 | A tall glass detail panel flips in from the right with a perspective rotateY, then settles: title, sentiment gauge, small stats grid, action link. | t21 |

## Visual language
- Background: near-black teal (#050d12 to #0a1a1f) with a soft radial vignette and very faint noise.
- Glow: bloom on hub, spokes and active nodes; everything else stays matte so the glow reads.
- Palette: teal/cyan accents, gold-cream hub and spokes, pink and violet nodes, red only for critical.
- Surfaces: frosted glass (backdrop-blur, 1px translucent border, subtle inner gradient, large radius).
- Type: clean sans, small caps tracking for section labels, tabular numbers for metrics.
- Motion: ease-out, 300-600ms for panels, 800-1200ms for camera moves, staggered child reveals (40-80ms steps). Ambient drift of nodes never fully stops.

## Mapping to ChiNeScan data
- Hub = the user's workspace.
- Pink primary nodes = modules (Code Assessment, Log Analysis, Malware Triage, Network Scanner, Website Auditor, SSL Analyzer, On-chain Tracing, File Analyzer).
- Violet/teal leaves = scans, then findings. Edge/ node colour or glow strength = severity.
- Click module -> orb view with count cards (Scans / Findings / Cases / Critical) -> tree of scans -> glass detail panel with the finding detail.
- Command bar = run-a-scan shortcuts and search/filter, with real stats (stored scans, findings, critical).
- Left timeline scrubber = filter by scan date.
