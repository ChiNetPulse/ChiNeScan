# ChiNeScan redesign v2: what is missing and what to build

Reference pack. The original 21 frames (docs/reference/frames/t01.jpg to t21.jpg, 1 per second) are still the main reference.
New here: sidebar-frames (glassy sidebar demo, 2 fps), login-frames (animated login/register demo, 2 fps), stills (two hero renders of the glass UI and a screenshot of the CURRENT build for comparison).
Copy the behaviour, light and materials. Do NOT copy any text, logos or content from the demos (Control AI Policy Platform, Vertix, fuselab).

## 1. What is NOT implemented yet: frames t12 to t21 (the drill-down)
Exact frame meaning (t = seconds from start):
- t10: graph zoomed in on the hub, command bar with a glass analysis popover above it.
- t11: camera pulls away; the graph fades and blurs; one violet node floats to the centre.
- t12: ORB SCENE. Dark teal void. One violet orb with a thin orbital ring and a dotted outer ring, title above it (two lines, light weight), a small "GAPS" pill and a thumbs/status pair below. A bright spark travels away from the orb on a thin curved line.
- t13 to t14: CATEGORY CARDS slide out to the right of the orb from a single thin connector. Four to five glass cards stacked vertically, each with an icon, a big number and a small label (one is teal-glass tinted, one is selected with a gold/cream outline).
- t15: the selected card emits curved light lines that shoot upward and fan out (first sparks of the tree).
- t16 to t18: the TREE. About 15 to 18 rows fan out from the selected card on smooth bezier edges (like hair strands, thin, soft glow at the card end), each row has a title, a small meta line and tiny status chips (green/red/amber). The orb shrinks to the left with a soft glow halo; the whole scene stays in the same camera.
- t19: DETAIL PANEL. A tall glass slab rotates in from the right (perspective, rotateY about -70 deg to 0, slightly translated), blank frosted glass at first, title text fades in.
- t20 to t21: the panel fills in: header with an icon and category, a large title, a status pill, a gauge card (percent with a small sparkline or dotted bar chart, value animates 30% to 45%), a 2x2 stats grid with icons, an action link, and a small collapsible analysis section. A thin status banner appears at the top of the scene.
Behaviour: back navigation reverses it; Esc closes the detail panel first, then the tree, then the orb scene.
This is the core of the redesign. The current build only has the graph home and the command bar.

## 2. Mapping to ChiNeScan data
- Hub = workspace. Module nodes = Code Assessment, Log Analysis, Malware Triage, Network Scanner, Website Auditor, SSL Analyzer, On-chain Tracing, File Analyzer, Vulnerability Reporter (reports over Code Assessment findings).
- Clicking a module node -> ORB scene: orb = the module, title = module name, status pill = score or "not assessed", ring = score gauge.
- Category cards = Scans, Findings, Cases, Reports (counts are real).
- Selecting Scans -> tree rows = scans (title = target/scan id, meta = date, chips = severity counts). Selecting Findings -> tree rows = findings (title, severity chip, file/target).
- Selecting a row -> glass detail panel: scan summary or finding detail, severity/score gauge, small stats (checks run, not assessed, findings by severity), actions (Open full result, Create case, Export report).
- Vulnerability Reporter follows the SAME orb -> cards -> tree -> panel flow: cards = Reports, Findings by severity, Exports, Coverage; tree rows = generated reports/finding groups; the detail panel is the report with the export buttons.

## 3. Liquid-glass material (applies to the sidebar, cards, command bar, popover, detail panel, login)
Build a reusable LiquidGlass component and CSS tokens:
- backdrop-filter: blur(18-28px) saturate(150-180%) brightness(1.05); translucent teal-white fill 6-12 percent with a vertical gradient; 1px inner border with a bright top-left specular rim and a dim bottom-right rim; soft inner glow; large radii (22-32px); layered drop shadow with a teal glow.
- Refraction/distortion on edges: an SVG filter with feTurbulence + feDisplacementMap applied through backdrop-filter: url(#glass) where supported (Chromium), with a plain-blur fallback elsewhere. Optional moving specular highlight that follows the pointer (radial-gradient driven by CSS variables).
- Thickness illusion: a second, offset inner border and a faint bottom caustic glow (see stills/hero-glass-tablet.png edge light and stills/hero-glass-crystals.png).
- Motion: spring physics (Framer Motion springs or GSAP), 3D tilt on hover (max 6-8 deg), parallax between layers, staggered reveals (40 to 80 ms), a gentle idle float. Respect prefers-reduced-motion (no tilt/float, instant transitions).

## 4. Glass sidebar (sidebar-frames/, from the "Glassy SideBar" demo)
- Replace the current plain icon rail. Two states: collapsed icon rail (~64px) and expanded panel (~260px), toggled by a round chevron button on the top-right corner of the panel. Smooth width/opacity morph (about 350 ms spring), labels fade and slide in.
- Floating glass pill with large radius, inset from the screen edges, translucent so the graph shows through and blurs behind it.
- Contents: brand block (ChiNeScan logo + "workspace"), search field with a keyboard hint, section labels (MAIN, WORKSPACE), items: Overview/Graph, Projects, Code Assessment, Log Analysis, Malware Triage, Network Scanner, Website Auditor, SSL Analyzer, On-chain Tracing, Vulnerability Reporter, Scans, Findings, Cases, Account security; count badges (for example Scans 12), a night/ambient mode toggle, and the user block at the bottom with an avatar and email.
- Active item: brighter glass capsule with a luminous white-cream rim; hover: soft highlight capsule that follows the pointer; collapsed hover: a glass tooltip label to the right.
- Keyboard accessible (arrow keys, Enter, Esc), and a bottom sheet variant on phones.

## 5. Login/register (login-frames/, from the animated form demo)
- A single glowing panel with a 1px neon-cyan border and soft outer glow, slightly tilted in 3D on load (perspective) and settling flat.
- Diagonal split: the form on one side, a teal-gradient diagonal slab with large "WELCOME BACK!" text on the other side (sign-in) and "WELCOME" (create operator account). Clicking "Create operator account" or "Sign in" slides and morphs the diagonal slab across and cross-fades the form (about 600 to 800 ms), like the demo.
- Underline-style inputs with an icon at the right, a teal-cyan gradient pill button with a glow, tiny helper links. Keep the existing real auth: email + password, password recovery, TOTP step, error states, session check, rate-limit messages. Background: the dark teal void with a faint slow-moving node-graph/particle layer; the panel itself is liquid glass.
- Keep "Hosted workspace - encrypted session". No invitation-token link (removed). Make it responsive and accessible (labels, focus rings, reduced motion).

## 6. Quality bar
The home screen must keep the density of the video: more nodes and links than now, glow and bloom, depth. The result must read as a luminous 3D glass interface, not a dashboard with a graph in it.
