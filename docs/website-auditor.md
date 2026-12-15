# Website Auditor check states

## Why a check says not assessed

`Not assessed` means the scanner could not obtain the response needed to evaluate that check. It is not a finding about the target. HTTPS header checks use only a completed final HTTPS response; an HTTP redirect response is used only for the HTTP-to-HTTPS check. The result records a safe reason such as `connection timed out`, `TLS handshake failed (protocol)`, or `The site refused or challenged the scanner (HTTP 403)`. When HTTPS is unavailable, the result and exported JSON summary show a banner explaining that the header checks were not assessed.

Checks marked `not assessed` reduce the completed-check ratio used for confidence and scoring. They do not create failures, findings, or remediation items. A new authorized scan produces corrected results; existing historical scans are left as recorded.
