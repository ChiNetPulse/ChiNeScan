# Visual QA: reference frames and ChiNeScan

Captured from the authenticated local Playwright fixture at 1280x720. The supplied source frames are 640x464; each comparison preserves the reference frame on the left and scales the app capture on the right.

| Reference | App capture | Observed comparison |
| --- | --- | --- |
| [t05](compare-t05.png) | [app](app-t05.png) | The full-screen teal scene, gold hub, colored modules and leaves, timeline, legend, top controls, and command bar are visible. The fixture returns 7 scans and 6 findings, so the graph is still much sparser than the reference's many dozens of nodes. No graph records are synthesized. Module labels are pill labels; leaf labels appear on hover in the top toolbar. |
| [t10](compare-t10.png) | [app](app-t10.png) | The frosted bar and severity-colored search results appear above it. The local fixture returns only three matching records, and the popover has less translucent styling than the reference. |
| [t16](compare-t16.png) | [app](app-t16.png) | The module scene opens on the violet orb with orbital rings and a coverage score ring. Category cards wait 720 ms before appearing, preserving the orb-first sequence. |
| [t18](compare-t18.png) | [app](app-t18.png) | The selected category highlights in gold and shows actual findings with severity chips. The fixture has three Code Assessment findings; the reference has many more rows and broader bezier branches. |
| [t21](compare-t21.png) | [app](app-t21.png) | A tall glass detail panel flips in from the right and retains the record's severity, triage, and evidence. The panel is text dense because it renders the existing finding details. |

The comparison set records remaining visual differences. Density is limited by the authenticated fixture data. Other visible gaps are the lack of persistent labels for every leaf and the tree's simpler connectors compared with the sweeping reference branches.
