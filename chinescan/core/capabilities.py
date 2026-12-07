"""Backend source of truth for honest, current module capability claims."""

from __future__ import annotations


def module_capabilities() -> list[dict[str, object]]:
    """Describe available and planned modules without implying unbuilt checks."""
    planned_guards = [
        "Explicit target authorization confirmation",
        "Block private, loopback, link-local, and metadata addresses; re-check redirects",
        "Passive GET/HEAD requests and handshake-only checks",
    ]
    return [
        {
            "name": "Network Scanner",
            "status": "partial",
            "does_today": (
                "Governed Nmap host discovery, bounded TCP port assessment, and service "
                "identification are implemented but disabled by default; execution requires "
                "a configured Nmap binary and hardened worker/network isolation."
            ),
            "not_assessed": ["Ports, services, and network exposure"],
            "authorization_guards": planned_guards,
        },
        {
            "name": "Website Auditor",
            "status": "partial",
            "does_today": (
                "Explicitly authorized, bounded HTTP HEAD checks for HTTPS response security "
                "headers (HSTS, CSP, and X-Content-Type-Options)."
            ),
            "not_assessed": [
                "TLS redirect behavior",
                "Directory listing and exposed repository paths",
                "Application behavior and active vulnerability templates",
            ],
            "authorization_guards": [
                "Exact-host ownership assertion or time-bounded authorization document",
                "Public DNS addresses only; no redirects or private destinations",
            ],
        },
        {
            "name": "SSL Analyzer",
            "status": "partial",
            "does_today": (
                "One bounded, explicitly authorized TLS handshake reports the validated peer "
                "certificate, negotiated protocol, and cipher."
            ),
            "not_assessed": [
                "Certificate details are unavailable when validation fails during the handshake",
                "Cipher suites not selected by the single default handshake",
            ],
            "authorization_guards": [
                "Exact-host ownership assertion or time-bounded authorization document",
                "Public DNS addresses only; one connection attempt, five-second timeout",
            ],
        },
        {
            "name": "File Analyzer",
            "status": "partial",
            "does_today": (
                "Malware triage computes MD5, SHA-1, SHA-256, magic-byte type, size, byte entropy, "
                "bounded strings, indicators, and isolated ZIP/TAR/TAR.GZ metadata findings; "
                "samples are never executed. ZIP retains a bounded Python fallback when the "
                "optional Rust engine is unavailable."
            ),
            "not_assessed": [
                "Archive formats beyond ZIP/TAR/TAR.GZ and encrypted entry contents",
                "Magic signatures beyond the tested PE, ELF, PDF, ZIP, gzip, PNG, JPEG, and TAR "
                "set",
            ],
            "authorization_guards": ["Operator-local registered sample only"],
        },
        {
            "name": "Vulnerability Reporter",
            "status": "partial",
            "does_today": "Exports findings and coverage from implemented local assessments.",
            "not_assessed": [
                "Complete language coverage and comprehensive vulnerability analysis",
                "Official SARIF schema validation, local CWE/EPSS/KEV catalog import, "
                "and detached signing",
            ],
            "authorization_guards": ["Authenticated local operator"],
        },
        {
            "name": "Security Dashboard",
            "status": "partial",
            "does_today": (
                "Authenticated local dashboard for scans, findings, cases, jobs, projects, logs, "
                "malware triage, and on-chain investigations."
            ),
            "not_assessed": [],
            "authorization_guards": ["Authenticated local operator"],
        },
        {
            "name": "Code Assessment",
            "status": "available",
            "does_today": (
                "Local heuristic code assessment for supported Python and JavaScript/TypeScript "
                "files."
            ),
            "not_assessed": [
                "Cross-file data flow",
                "Git history",
                "Unsupported language analysis",
            ],
            "authorization_guards": ["Operator-approved local project folder"],
        },
        {
            "name": "Log Analysis",
            "status": "available",
            "does_today": "Bounded local parsing and detection for supported log formats.",
            "not_assessed": ["Unrecognized formats and external telemetry"],
            "authorization_guards": ["Operator-approved local log sources"],
        },
        {
            "name": "Malware Triage",
            "status": "available",
            "does_today": (
                "Static metadata inspection, hashing, and bounded archive-entry findings for local "
                "samples; never executes or uploads samples."
            ),
            "not_assessed": ["Dynamic behavior and encrypted archive entry contents"],
            "authorization_guards": ["Operator-local managed sample"],
        },
        {
            "name": "On-chain Tracing",
            "status": "available",
            "does_today": "Local import analysis and optional explicitly enabled provider lookups.",
            "not_assessed": ["Complete chain-wide attribution"],
            "authorization_guards": ["Explicit network option for provider lookups"],
        },
    ]
