# Visual QA: reference frames and ChiNeScan

## Drill-down stage (current)

Screenshots are from the authenticated local Playwright fixture at 1280×720. The supplied original frames are preserved on the left of each comparison; the current app capture is on the right.

| Reference | Current comparison | Honest differences |
| --- | --- | --- |
| [t05](stage1-compare-t05.png) | [Graph home](stage1-graph-home.png) | Current fixture contains one scan and two findings, so the real graph has fewer leaves and links than the dense demo. The existing icon dock is still present until the sidebar stage. |
| [t12](stage1-compare-t12.png) | [Orb](stage1-orb.png) | The orb, halo, rings, score state and title now appear before the cards. The background retains a blurred graph. The source demo is more photographic and its orb is smaller. |
| [t13](stage1-compare-t13.png) | [Category cards](stage1-category-cards.png) | Four cards use live counts. Their branching is a vertical card stack with short curves rather than the demo's larger spatial tree. |
| [t18](stage1-compare-t18.png) | [Tree](stage1-tree.png) | The selected branch renders real API records and does not pad to 15–18 rows. The fixture only provides one scan row, so this is visibly much sparser than the reference. The panel still shares space with the legacy icon dock. |
| [t21](stage1-compare-t21.png) | [Detail panel](stage1-detail-panel.png) | The detail panel now flips in and shows the stored scan state, coverage fields and actions. It is a narrower data panel than the demo's rich editorial detail. |

Only authenticated API records are shown. Missing score or coverage values are labeled as unavailable/not assessed; no demo records are copied into the graph.

## Vulnerability Reporter stage

The reporter is a first-class graph module backed by existing Code Assessment scans, findings, coverage data, and report endpoints. Its cards show stored report count, findings grouped by recorded severity, five existing export formats, and Code Assessment coverage when the API returns an assessed score. The local Playwright fixture returns one report and two findings; no report or finding rows are fabricated.

| Reference | Current comparison | Honest differences |
| --- | --- | --- |
| [t12](stage2-compare-t12.png) | [Reporter orb](stage2-reporter-orb.png) | The reporter uses a violet orb and honest “Not assessed” score state. The reference's module-specific artwork is richer and has more spatial depth. |
| [t13](stage2-compare-t13.png) | [Reporter cards](stage2-reporter-cards.png) | Reports, severity groups, exports, and coverage use API-backed counts. Cards remain a compact vertical stack instead of the reference's broader branching composition. |
| [t18](stage2-compare-t18.png) | [Reporter tree](stage2-reporter-tree.png) | The tree contains the two stored findings grouped by their returned severity. It is much shorter than the 15–18 row reference because the fixture contains only two findings. |
| [t21](stage2-compare-t21.png) | [Reporter detail](stage2-reporter-detail.png) | The panel describes assessed scope and coverage gaps and offers only the existing report actions. The local API provides less narrative detail than the demo. |

The report view exposes Markdown, HTML, JSON, CSV, and SARIF downloads because all five formats have existing scan report routes. Missing coverage data is stated as unavailable; an absent score is not rendered as a zero score.

## Liquid glass system stage

`LiquidGlass` decorates the original semantic control, preserves its keyboard behavior, tracks pointer light, and applies a capped 6° tilt where enabled. SVG displacement is feature-checked with a blur fallback, and reduced motion disables hover tilt. The home, open command bar, orb, category cards, tree, and detail panel were recaptured from the authenticated browser fixture.

| Reference | Current comparison | Honest differences |
| --- | --- | --- |
| [Hero glass cards](stage3-compare-glass-cards.png) | [Graph and cards](stage3-glass-cards.png) | ChiNeScan now has pointer-lit edges, a specular rim, glass blur, and shallow perspective. It remains a dark teal instrument panel; the reference glass has more pronounced crystalline refraction and stronger layered highlights. |
| [Hero glass panel](stage3-compare-glass-detail.png) | [Detail panel](stage3-glass-detail.png) | The panel uses the reusable surface, the existing 3D flip, and a depth shadow. The reference has more obvious refraction and parallax between foreground text and glass. |
| [Command bar](stage3-command-bar-open.png) | [Search popover](stage3-command-bar-open.png) | The real result row and bottom stats are visible, with no invented assistant behavior. Its spacing and translucency are closer to the app than the hero-render references. |

Stage 3's images intentionally still show the compact icon dock. The collapsible sidebar and the login/register scene are the next stages.

## Glass sidebar stage

The original dock is now a searchable, collapsible glass navigation panel with MAIN, WORKSPACE, RECORDS, and SYSTEM groups, live scan/finding/case badges, a focused active capsule, account footer, and a keyboard shortcut (`/`) for navigation search. At phone widths it becomes a bottom sheet. The graph shifts to keep the wider desktop sidebar clear; on small screens the expanded sheet overlays the graph.

| Reference | Current comparison | Honest differences |
| --- | --- | --- |
| [Expanded sidebar frame](stage4-compare-expanded.png) | [Expanded](stage4-sidebar-expanded.png) | The new panel has searchable grouped workspaces and account context. The demo has more layered material lighting and its panel is narrower. Our graph stays visible beside the expanded panel, but the app shell is denser. |
| [Collapsed sidebar frame](stage4-compare-collapsed.png) | [Collapsed](stage4-sidebar-collapsed.png) | The icon rail is fully keyboard-operable with labels exposed as tooltips. The demo's rail has more distinct icon artwork and a more prominent floating search affordance. |

## Glass authentication stage

Login and registration use the same authentication handlers, session checks, recovery/TOTP steps, rate-limit responses, and account-creation availability as before. The scene adds the neon slab transition, liquid-glass card, underline fields, and gradient action button. Reduced-motion settings suppress the entrance animations.

| Reference | Current comparison | Honest differences |
| --- | --- | --- |
| [Login frame](stage5-compare-login.png) | [Login](stage5-login.png) | The dark teal backdrop, tilted panel settle, bright slab, and understated graph texture are present. The reference cyan glow is stronger and its panel is more dramatically tilted. |
| [Registration frame](stage5-compare-register.png) | [Register](stage5-register.png) | Mode changes use the opposite slab crossing and panel entrance. The registration form retains ChiNeScan's existing account fields and accessible error handling; it does not use the demo's copy or account fields. |

Captures use 1280×720 for workspace scenes and 1280×800 for authentication. Authenticated workspaces use the local Playwright fixture; the login/register capture uses its signup fixture. Fixture-backed counts are real API responses and are not padded to match reference density.

## Responsive and accessible polish stage

The accessible List view now includes the complete scan, finding, and case arrays returned by the authenticated APIs, even when the 3D scene's visible-node budget omits some leaves. Its row buttons call the existing record navigation handlers. At phone widths, the workspace toolbar and timeline occupy separate hit areas, the glass dock stays at the bottom, and the list has its own scroll region above the command bar. The expanded sidebar remains collapsible to free the graph viewport.

| Reference | Current comparison | Honest differences |
| --- | --- | --- |
| [t05 graph](stage6-compare-t05.png), [previous dashboard](stage6-compare-before.png) | [Graph home](stage6-graph-home.png) | This authenticated fixture returns 7 scans and 6 findings; the real graph is much less dense than the source scene. The graph uses real records only. |
| [t10 command bar](stage6-compare-t10.png) | [Command bar and search popover](stage6-command-bar-open.png) | Search shows only matching API results; the source bar has larger spacing and brighter highlights. |
| [t12 orb](stage6-compare-t12.png), [t13 cards](stage6-compare-t13.png), [t16 orb and cards](stage6-compare-t16.png), [t18 tree](stage6-compare-t18.png), [t21 detail](stage6-compare-t21.png) | [Orb](stage6-orb.png), [cards](stage6-category-cards.png), [tree](stage6-tree.png), [detail](stage6-detail-panel.png) | The current scenes retain API-backed counts and rows and do not pad trees to the source's 15–18 entries. The demo's branches and glass reflections have more depth. |
| [Expanded and collapsed sidebar](stage6-compare-sidebar-expanded.png), [collapsed](stage6-compare-sidebar-collapsed.png) | [Expanded](stage6-sidebar-expanded.png), [collapsed](stage6-sidebar-collapsed.png) | The app uses searchable workspace groups and real counts; the reference has more photographic glass and larger imagery. |
| [Login](stage6-compare-login.png), [registration](stage6-compare-register.png) | [Login](stage6-login.png), [registration](stage6-register.png) | Auth flows and fields stay ChiNeScan-specific. The source is a photographed display with a more dramatic neon slab; the app uses a responsive direct screen capture. |
| [Glass hero cards](stage6-compare-glass-cards.png), [glass hero panel](stage6-compare-glass-panel.png) | [Cards](stage6-category-cards.png), [detail panel](stage6-detail-panel.png) | The app has the specular rim and layered blur but less pronounced refraction and parallax than the hero renders. |

Responsive QA also includes [the phone-width List view](stage6-mobile-list.png). The footer command bar reduces the visible table height; both the table and page controls remain reachable by scrolling within the scene. The list is semantic HTML with table captions, headings, state columns, and keyboard-operable record buttons.

Build size from the final local Vite build: the initial JS is 87.36 KB gzip, CSS is 23.23 KB gzip, and HTML is 0.56 KB gzip (about 111.15 KB combined). The lazy `scene-performance` chunk is 140.88 KB gzip; `WorkspaceGraphPanel` is 9.23 KB gzip and `WorkspaceGraphCanvas` is 3.40 KB gzip. These are compressed bundle sizes, not a measured FPS benchmark. The build still warns that the scene chunk exceeds 500 KB before gzip. Runtime quality reduction, hidden-tab pause, and the approximately 500-node cap remain in place; 60 FPS was not measured on a representative mid-range laptop.

## Previous graph shell baseline

Captured from the authenticated local Playwright fixture at 1280x720. The supplied source frames are 640x464; each comparison preserves the reference frame on the left and scales the app capture on the right.

| Reference | App capture | Observed comparison |
| --- | --- | --- |
| [t05](compare-t05.png) | [app](app-t05.png) | The full-screen teal scene, gold hub, colored modules and leaves, timeline, legend, top controls, and command bar are visible. The fixture returns 7 scans and 6 findings, so the graph is still much sparser than the reference's many dozens of nodes. No graph records are synthesized. Module labels are pill labels; leaf labels appear on hover in the top toolbar. |
| [t10](compare-t10.png) | [app](app-t10.png) | The frosted bar and severity-colored search results appear above it. The local fixture returns only three matching records, and the popover has less translucent styling than the reference. |
| [t16](compare-t16.png) | [app](app-t16.png) | The module scene opens on the violet orb with orbital rings and a coverage score ring. Category cards wait 720 ms before appearing, preserving the orb-first sequence. |
| [t18](compare-t18.png) | [app](app-t18.png) | The selected category highlights in gold and shows actual findings with severity chips. The fixture has three Code Assessment findings; the reference has many more rows and broader bezier branches. |
| [t21](compare-t21.png) | [app](app-t21.png) | A tall glass detail panel flips in from the right and retains the record's severity, triage, and evidence. The panel is text dense because it renders the existing finding details. |

The comparison set records remaining visual differences. Density is limited by the authenticated fixture data. Other visible gaps are the lack of persistent labels for every leaf and the tree's simpler connectors compared with the sweeping reference branches.
