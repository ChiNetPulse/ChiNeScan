"""Bounded TLS handshake and certificate posture checks for authorized hosts."""

from __future__ import annotations

import ipaddress
import queue
import socket
import ssl
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from chinescan.core.models.common import Confidence, FindingCategory, Severity
from chinescan.core.models.finding import Finding
from chinescan.core.models.investigation import AuthorizationRecord, Scan, Target
from chinescan.core.storage.repository import Repository
from chinescan.domain_assessment.authorization import (
    AuthorizationError,
    AuthorizationGrant,
    normalize_hostname,
)
from chinescan.ssl_analysis.models import SSLAnalysisResult

SSL_ANALYZER_SCANNER = "builtin-ssl-analyzer"
SSL_TIMEOUT_SECONDS = 5.0
MAX_CERTIFICATE_NAMES = 100


class SSLAnalysisError(RuntimeError):
    """A bounded TLS analysis could not safely complete."""


class SSLAnalyzerService:
    def __init__(
        self,
        repository: Repository,
        *,
        timeout_seconds: float = SSL_TIMEOUT_SECONDS,
        context_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
    ) -> None:
        if not 0.1 <= timeout_seconds <= 10.0:
            raise ValueError("TLS timeout must be between 0.1 and 10 seconds")
        self.repository = repository
        self.timeout_seconds = timeout_seconds
        self.context_factory = context_factory

    def analyze(
        self, hostname: str, grant: AuthorizationGrant, *, port: int = 443
    ) -> SSLAnalysisResult:
        normalized = normalize_hostname(hostname)
        now = datetime.now(UTC)
        if normalized != grant.target:
            raise AuthorizationError(
                "authorization scope must exactly match the requested hostname"
            )
        if grant.profile != "light":
            raise AuthorizationError("SSL Analyzer currently supports the light profile only")
        if grant.authorized_at.tzinfo is None or grant.authorized_at > now:
            raise AuthorizationError("authorization is outside its validity window")
        if grant.valid_until is not None and grant.valid_until <= now:
            raise AuthorizationError("authorization is outside its validity window")
        if isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")

        address = _resolve_public_address(normalized, port, self.timeout_seconds)
        try:
            raw_socket = socket.create_connection((address, port), timeout=self.timeout_seconds)
            with raw_socket:
                raw_socket.settimeout(self.timeout_seconds)
                context = self.context_factory()
                context.minimum_version = ssl.TLSVersion.TLSv1
                try:
                    with context.wrap_socket(raw_socket, server_hostname=normalized) as secured:
                        certificate = secured.getpeercert()
                        protocol = secured.version()
                        cipher = secured.cipher()
                except ssl.SSLCertVerificationError as exc:
                    return self._persist_certificate_error(normalized, port, grant, exc)
        except (OSError, TimeoutError, ssl.SSLError) as exc:
            raise SSLAnalysisError(
                "TLS connection failed or timed out; no result was recorded."
            ) from exc

        if not isinstance(certificate, dict) or not protocol or not cipher:
            raise SSLAnalysisError("TLS peer did not provide a complete certificate handshake.")
        try:
            expires_at = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(str(certificate["notAfter"])), UTC
            )
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise SSLAnalysisError("TLS peer certificate expiry could not be decoded.") from exc
        findings: list[Finding] = []
        if expires_at <= now:
            findings.append(
                _finding(
                    normalized, port, "SSL-CERT-EXPIRED", "Expired certificate", Severity.CRITICAL
                )
            )
        elif expires_at <= now + timedelta(days=30):
            findings.append(
                _finding(
                    normalized,
                    port,
                    "SSL-CERT-EXPIRING",
                    "Certificate expires within 30 days",
                    Severity.MEDIUM,
                )
            )
        if protocol in {"TLSv1", "TLSv1.1"}:
            findings.append(
                _finding(
                    normalized,
                    port,
                    "SSL-PROTOCOL-LEGACY",
                    f"Legacy protocol negotiated: {protocol}",
                    Severity.HIGH,
                )
            )
        cipher_name, _cipher_protocol, cipher_bits = cipher
        weak_tokens = ("rc4", "3des", "des-cbc3", "null")
        if any(token in cipher_name.casefold() for token in weak_tokens):
            findings.append(
                _finding(
                    normalized, port, "SSL-CIPHER-WEAK", "Weak TLS cipher negotiated", Severity.HIGH
                )
            )

        result = SSLAnalysisResult(
            scan_id=str(uuid.uuid4()),
            target=normalized,
            port=port,
            authorization_id="pending",
            status="complete",
            certificate_expires_at=expires_at,
            issuer=_flatten_certificate_name(certificate.get("issuer", ())),
            subject=_flatten_certificate_name(certificate.get("subject", ())),
            subject_alt_names=_extract_dns_subject_alt_names(certificate.get("subjectAltName")),
            protocol_version=protocol,
            cipher_name=cipher_name[:128],
            cipher_bits=int(cipher_bits),
            chain_valid=True,
            findings=findings,
        )
        return self._persist(result, grant, now)

    def _persist_certificate_error(
        self,
        hostname: str,
        port: int,
        grant: AuthorizationGrant,
        error: ssl.SSLCertVerificationError,
    ) -> SSLAnalysisResult:
        message = str(getattr(error, "verify_message", "")).casefold()
        code = getattr(error, "verify_code", None)
        if code == 10 or "expired" in message:
            rule_id, title, severity, error_code = (
                "SSL-CERT-EXPIRED",
                "Expired certificate",
                Severity.CRITICAL,
                "certificate_expired",
            )
        elif code == 62 or "hostname" in message or "doesn't match" in message:
            rule_id, title, severity, error_code = (
                "SSL-CERT-HOSTNAME",
                "Certificate hostname mismatch",
                Severity.CRITICAL,
                "hostname_mismatch",
            )
        elif code in {18, 19, 20, 21} or "self-signed" in message:
            rule_id, title, severity, error_code = (
                "SSL-CERT-CHAIN",
                "Certificate chain is not trusted",
                Severity.HIGH,
                "untrusted_certificate_chain",
            )
        else:
            raise SSLAnalysisError(
                "TLS certificate validation failed; no result was recorded."
            ) from error
        now = datetime.now(UTC)
        result = SSLAnalysisResult(
            scan_id=str(uuid.uuid4()),
            target=hostname,
            port=port,
            authorization_id="pending",
            status="partial",
            chain_valid=False,
            chain_error=error_code,
            findings=[_finding(hostname, port, rule_id, title, severity)],
        )
        return self._persist(result, grant, now)

    def _persist(
        self, result: SSLAnalysisResult, grant: AuthorizationGrant, started: datetime
    ) -> SSLAnalysisResult:
        target_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"ssl:{result.target}:{result.port}"))
        target = Target(value=f"{result.target}:{result.port}", kind="domain")
        authorization = AuthorizationRecord(
            target=result.target,
            method=grant.method,
            operator=grant.operator,
            authorized_at=grant.authorized_at,
            valid_until=grant.valid_until,
            scan_profile=grant.profile,
            scan_id=result.scan_id,
        )
        result = result.model_copy(update={"authorization_id": authorization.authorization_id})
        self.repository.save("target", target_id, target.model_dump(mode="json"))
        self.repository.save(
            "authorization_record",
            authorization.authorization_id,
            authorization.model_dump(mode="json"),
        )
        self.repository.save(
            "scan",
            result.scan_id,
            Scan(
                scan_id=result.scan_id,
                target_id=target_id,
                scanner=SSL_ANALYZER_SCANNER,
                started_at=started,
                finished_at=datetime.now(UTC),
                status=result.status,
                project_types=["ssl", "tls"],
                finding_ids=[item.finding_id for item in result.findings],
                scan_options={"port": result.port, "timeout_seconds": self.timeout_seconds},
            ).model_dump(mode="json"),
        )
        for finding in result.findings:
            self.repository.save("finding", finding.finding_id, finding.model_dump(mode="json"))
        self.repository.save("ssl_analysis_result", result.scan_id, result.model_dump(mode="json"))
        return result


def _resolve_public_address(hostname: str, port: int, timeout_seconds: float) -> str:
    answers: queue.Queue[tuple[list[tuple[Any, ...]] | None, OSError | None]] = queue.Queue(
        maxsize=1
    )

    def resolve() -> None:
        try:
            answers.put((socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM), None))
        except OSError as exc:
            answers.put((None, exc))

    threading.Thread(target=resolve, daemon=True, name="chinescan-ssl-dns").start()
    try:
        records, error = answers.get(timeout=timeout_seconds)
    except queue.Empty as exc:
        raise SSLAnalysisError("DNS resolution timed out; no connection was attempted.") from exc
    if error is not None or records is None:
        raise SSLAnalysisError("DNS resolution failed; no connection was attempted.")
    for record in records:
        try:
            address = ipaddress.ip_address(str(record[4][0]))
        except (IndexError, TypeError, ValueError):
            continue
        if address.is_global and not address.is_multicast and not address.is_unspecified:
            return str(address)
    raise SSLAnalysisError(
        "Hostname did not resolve to a public address; no connection was attempted."
    )


def _flatten_certificate_name(value: object) -> str:
    if not isinstance(value, tuple):
        return ""
    fields = [str(pair[0][1]) for pair in value if isinstance(pair, tuple) and pair]
    return ", ".join(fields)[:512]


def _extract_dns_subject_alt_names(value: object) -> list[str]:
    if not isinstance(value, (tuple, list)):
        return []
    names: list[str] = []
    for entry in value[:MAX_CERTIFICATE_NAMES]:
        if isinstance(entry, (tuple, list)) and len(entry) == 2 and entry[0] == "DNS":
            names.append(str(entry[1])[:253])
    return names


def _finding(hostname: str, port: int, rule_id: str, title: str, severity: Severity) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"{hostname}:{port}:{rule_id}")),
        title=title,
        description=title,
        severity=severity,
        fingerprint=f"{hostname}:{port}:{rule_id}",
        category=FindingCategory.TLS,
        confidence=Confidence.CONFIRMED,
        scanner=SSL_ANALYZER_SCANNER,
        rule_id=rule_id,
        location=f"tls://{hostname}:{port}",
        tags=["authorized-tls-analysis", "read-only-handshake"],
    )
