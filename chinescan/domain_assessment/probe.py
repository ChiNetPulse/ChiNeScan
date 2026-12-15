"""Low-impact, injectable DNS/HTTP/TLS posture probes for one public hostname."""

from __future__ import annotations

import errno
import ipaddress
import logging
import queue
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

MAX_ADDRESSES = 5
CONNECT_TIMEOUT_SECONDS = 3.0
MAX_RESPONSE_HEADER_BYTES = 16_384
MAX_HEADER_VALUE_CHARS = 4_096
HTTPS_RETRY_DELAY_SECONDS = 0.1
_LOGGER = logging.getLogger(__name__)
SECURITY_HEADERS = {
    "strict-transport-security": ("DAS-HTTPS-001", "HTTPS response omits HSTS", "low"),
    "content-security-policy": (
        "DAS-HTTPS-002",
        "HTTPS response omits Content-Security-Policy",
        "info",
    ),
    "x-content-type-options": (
        "DAS-HTTPS-003",
        "HTTPS response omits X-Content-Type-Options",
        "low",
    ),
}
_REPORTED_HEADERS = set(SECURITY_HEADERS) | {
    "server",
    "x-powered-by",
    "content-type",
    "location",
    "referrer-policy",
    "x-frame-options",
    "set-cookie",
    "cf-mitigated",
}


@dataclass(frozen=True)
class ProbeSettings:
    """Operator-adjustable limits for DNS, connections, and sequential requests."""

    timeout_seconds: float = 3.0
    max_addresses: int = MAX_ADDRESSES
    request_interval_seconds: float = 0.0

    def __post_init__(self) -> None:
        if not 0.1 <= self.timeout_seconds <= 10.0:
            raise ValueError("timeout_seconds must be between 0.1 and 10")
        if not 1 <= self.max_addresses <= MAX_ADDRESSES:
            raise ValueError(f"max_addresses must be between 1 and {MAX_ADDRESSES}")
        if not 0.0 <= self.request_interval_seconds <= 5.0:
            raise ValueError("request_interval_seconds must be between 0 and 5")

    def as_dict(self) -> dict[str, str | int | float | bool]:
        return {
            "timeout_seconds": self.timeout_seconds,
            "max_addresses": self.max_addresses,
            "request_interval_seconds": self.request_interval_seconds,
        }


class DomainProbe(Protocol):
    """Injectable boundary for DNS and bounded HTTP/TLS posture checks."""

    name: str

    def assess(self, hostname: str, profile: str) -> ProbeResult: ...


@dataclass(frozen=True)
class ProbeResult:
    addresses: tuple[str, ...] = ()
    http_status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    certificate: dict[str, str] = field(default_factory=dict)
    findings: tuple[tuple[str, str, str, str], ...] = ()
    errors: tuple[str, ...] = ()
    redirect_chain: tuple[dict[str, object], ...] = ()
    cookies: tuple[dict[str, object], ...] = ()
    https_reachable: bool = False
    https_failure_reason: str | None = None
    scanner_refused: bool = False

    def summary(self) -> dict[str, object]:
        return {
            "addresses": list(self.addresses),
            "http_status": self.http_status,
            "headers": {
                key: value
                for key, value in self.headers.items()
                if key in _REPORTED_HEADERS and key != "set-cookie"
            },
            "certificate": self.certificate,
            "findings": [
                {"rule_id": rule, "title": title, "severity": severity, "description": description}
                for rule, title, severity, description in self.findings
            ],
            "errors": list(self.errors),
            "redirect_chain": list(self.redirect_chain),
            "https_reachable": self.https_reachable,
            "https_failure_reason": self.https_failure_reason,
            "scanner_refused": self.scanner_refused,
        }


class NetworkDomainProbe:
    """Resolve a public host and issue at most one HEAD per protocol and address."""

    name = "builtin-domain-posture"

    def __init__(
        self,
        settings: ProbeSettings | None = None,
        *,
        before_external_action: Callable[[], bool] | None = None,
    ) -> None:
        self.settings = settings or ProbeSettings()
        self.before_external_action = before_external_action

    def _authorize_next_action(self) -> None:
        if self.before_external_action is not None and not self.before_external_action():
            raise ExecutionStopped("Execution authorization changed before network activity.")

    def probe_http_redirect(self, hostname: str, address: str) -> dict[str, object]:
        """Inspect one HTTP response through a caller-supplied, already pinned public IP."""
        if not _is_public_address(address):
            return {"status": "not assessed", "reason": "Pinned address is not public."}
        try:
            self._authorize_next_action()
            status, headers, _certificate = _head_request(
                address,
                hostname,
                tls=False,
                timeout_seconds=self.settings.timeout_seconds,
                before_request=self._authorize_next_action,
            )
        except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
            reason = classify_network_error(exc)
            _LOGGER.warning("HTTP redirect request failed (%s): %s", type(exc).__name__, reason)
            return {"status": "not assessed", "reason": reason}
        if _is_scanner_challenge(status, headers):
            return {
                "status": "not assessed",
                "http_status": status,
                "reason": f"The site refused or challenged the scanner (HTTP {status})",
            }
        location = headers.get("location")
        destination = urljoin(f"http://{hostname}/", location) if location else None
        parsed_destination = urlsplit(destination) if destination else None
        try:
            destination_port = parsed_destination.port if parsed_destination else None
        except ValueError:
            destination_port = -1
        redirects_to_https = bool(
            status in {301, 308}
            and parsed_destination
            and parsed_destination.scheme == "https"
            and parsed_destination.hostname in {hostname, _www_counterpart(hostname)}
            and destination_port in {None, 443}
        )
        return {
            "status": "passed" if redirects_to_https else "failed",
            "http_status": status,
            "location": destination,
            "redirects_to_https": redirects_to_https,
        }

    def fetch_text_resource(self, hostname: str, path: str) -> dict[str, object]:
        """Fetch one allowlisted well-known text resource with bounded, pinned hops."""
        if path not in {"/robots.txt", "/.well-known/security.txt", "/security.txt"}:
            raise ValueError("unsupported website audit resource path")
        current_url = f"https://{hostname}{path}"
        allowed_hosts = {hostname, _www_counterpart(hostname)}
        visited: set[str] = set()
        chain: list[dict[str, object]] = []
        cookies: list[dict[str, object]] = []
        for hop in range(6):
            if current_url in visited:
                return {
                    "status": "failed",
                    "reason": "Redirect loop detected.",
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            visited.add(current_url)
            parsed = urlsplit(current_url)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if (
                parsed.scheme != "https"
                or host not in allowed_hosts
                or port != 443
                or parsed.username
                or parsed.password
            ):
                return {
                    "status": "skipped-with-reason",
                    "reason": (
                        "Resource redirect is outside the authorized HTTPS scope; not followed."
                    ),
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            addresses = _resolve_public(host, self.settings)
            if not addresses:
                return {
                    "status": "skipped-with-reason",
                    "reason": "Resource host did not resolve to a public IP address.",
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            request_path = parsed.path or "/"
            if parsed.query:
                request_path += f"?{parsed.query}"
            try:
                self._authorize_next_action()
                status, headers, _certificate, body, truncated = _http_request(
                    addresses[0],
                    host,
                    tls=True,
                    method="GET",
                    timeout_seconds=self.settings.timeout_seconds,
                    request_path=request_path,
                    max_body_bytes=65_536,
                )
            except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
                reason = classify_network_error(exc)
                _LOGGER.warning("Text resource request failed (%s): %s", type(exc).__name__, reason)
                return {
                    "status": "not assessed",
                    "reason": reason,
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            cookies.extend(parse_set_cookie_headers(headers.get("set-cookie", ""), host))
            location = headers.get("location")
            chain.append(
                {
                    "url": current_url,
                    "status": status,
                    "location": location,
                    "headers": {
                        key: value
                        for key, value in headers.items()
                        if key in _REPORTED_HEADERS and key != "set-cookie"
                    },
                }
            )
            if status in {301, 302, 303, 307, 308} and location:
                if "\r" in location or "\n" in location:
                    return {
                        "status": "failed",
                        "reason": "Invalid resource redirect Location.",
                        "redirect_chain": chain,
                        "cookies": cookies,
                    }
                next_url = urljoin(current_url, location)
                next_parsed = urlsplit(next_url)
                try:
                    next_port = next_parsed.port
                except ValueError:
                    next_port = -1
                if (
                    next_parsed.scheme != "https"
                    or next_parsed.hostname not in allowed_hosts
                    or next_port not in {None, 443}
                    or next_parsed.username
                    or next_parsed.password
                ):
                    return {
                        "status": "skipped-with-reason",
                        "reason": (
                            f"Resource redirects to {next_parsed.hostname or 'an invalid URL'} "
                            "outside authorized scope; not followed."
                        ),
                        "redirect_chain": chain,
                        "cookies": cookies,
                    }
                if next_url in visited:
                    return {
                        "status": "failed",
                        "reason": "Redirect loop detected.",
                        "redirect_chain": chain,
                        "cookies": cookies,
                    }
                if hop == 5:
                    return {
                        "status": "failed",
                        "reason": "Resource redirect limit exceeded (5 hops).",
                        "redirect_chain": chain,
                        "cookies": cookies,
                    }
                current_url = next_url
                continue
            if status == 404 or status == 410:
                return {
                    "status": "missing",
                    "http_status": status,
                    "body": "",
                    "truncated": truncated,
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            if _is_scanner_challenge(status, headers):
                return {
                    "status": "not assessed",
                    "reason": f"The site refused or challenged the scanner (HTTP {status})",
                    "http_status": status,
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            if not 200 <= status < 300:
                return {
                    "status": "failed",
                    "reason": f"Resource returned HTTP {status}.",
                    "http_status": status,
                    "redirect_chain": chain,
                    "cookies": cookies,
                }
            return {
                "status": "found",
                "http_status": status,
                "body": body.decode("utf-8", errors="replace"),
                "truncated": truncated,
                "redirect_chain": chain,
                "cookies": cookies,
            }
        return {
            "status": "failed",
            "reason": "Resource redirect limit exceeded (5 hops).",
            "redirect_chain": chain,
            "cookies": cookies,
        }

    def assess(self, hostname: str, profile: str) -> ProbeResult:
        self._authorize_next_action()
        records_queue: queue.Queue[tuple[Any, OSError | None]] = queue.Queue(maxsize=1)

        def resolve() -> None:
            try:
                records_queue.put(
                    (socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM), None)
                )
            except OSError as exc:
                records_queue.put((None, exc))

        threading.Thread(target=resolve, daemon=True, name="chinescan-dns-lookup").start()
        try:
            records, resolution_error = records_queue.get(timeout=self.settings.timeout_seconds)
        except queue.Empty:
            reason = "DNS failure"
            _LOGGER.warning("HTTPS posture request failed (TimeoutError): %s", reason)
            return ProbeResult(errors=(reason,), https_failure_reason=reason)
        if resolution_error is not None:
            reason = classify_network_error(resolution_error)
            _LOGGER.warning(
                "HTTPS posture request failed (%s): %s", type(resolution_error).__name__, reason
            )
            return ProbeResult(errors=(reason,), https_failure_reason=reason)
        addresses = sorted(
            {
                str(ipaddress.ip_address(record[4][0]))
                for record in records
                if _is_public_address(str(record[4][0]))
            },
            key=lambda value: (ipaddress.ip_address(value).version != 4, value),
        )[: self.settings.max_addresses]
        if not addresses:
            reason = "DNS failure"
            return ProbeResult(errors=(reason,), https_failure_reason=reason)
        errors: list[str] = []
        headers: dict[str, str] = {}
        status: int | None = None
        certificate: dict[str, str] = {}
        checked_addresses = addresses if profile == "deep" else addresses[:2]
        last_request_at: float | None = None

        def wait_for_request_slot() -> None:
            nonlocal last_request_at
            if last_request_at is not None:
                elapsed = time.monotonic() - last_request_at
                remaining = self.settings.request_interval_seconds - elapsed
                if remaining > 0:
                    time.sleep(remaining)
            last_request_at = time.monotonic()

        redirect_chain: list[dict[str, object]] = []
        cookie_results: list[dict[str, object]] = []
        final_https_response = False
        failure_reason: str | None = None
        scanner_refused = False
        if profile == "deep":
            # Each resolved address is its own pinned probe. It must not share URL-loop
            # state with another address that happens to serve the same root URL.
            for address in checked_addresses:
                try:

                    def before_request() -> None:
                        wait_for_request_slot()
                        self._authorize_next_action()

                    status, headers, certificate = _head_request(
                        address,
                        hostname,
                        tls=True,
                        timeout_seconds=self.settings.timeout_seconds,
                        before_request=before_request,
                    )
                    final_https_response = True
                    cookie_results.extend(
                        parse_set_cookie_headers(headers.get("set-cookie", ""), hostname)
                    )
                except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
                    failure_reason = classify_network_error(exc)
                    _LOGGER.warning(
                        "HTTPS posture request failed (%s): %s",
                        type(exc).__name__,
                        failure_reason,
                    )
                    errors.append(failure_reason)
        else:
            current_url = f"https://{hostname}/"
            visited_urls: set[str] = set()
            for hop in range(6):
                if current_url in visited_urls:
                    errors.append("Redirect loop detected")
                    break
                visited_urls.add(current_url)
                parsed = urlsplit(current_url)
                current_hostname = parsed.hostname or hostname
                hop_addresses = (
                    checked_addresses
                    if current_hostname == hostname
                    else _resolve_public(current_hostname, self.settings)
                )
                if not hop_addresses:
                    errors.append("Redirect target did not resolve to a public IP address")
                    break
                try:
                    request_path = parsed.path or "/"
                    if parsed.query:
                        request_path += f"?{parsed.query}"
                    response = None
                    request_errors: list[BaseException] = []
                    for address in (
                        hop_addresses[:2] if current_hostname == hostname else hop_addresses[:1]
                    ):
                        for attempt in range(2):
                            try:

                                def before_request() -> None:
                                    wait_for_request_slot()
                                    self._authorize_next_action()

                                status, response_headers, cert = _head_request(
                                    address,
                                    current_hostname,
                                    tls=True,
                                    timeout_seconds=self.settings.timeout_seconds,
                                    request_path=request_path,
                                    before_request=before_request,
                                )
                                response = (status, response_headers, cert)
                                break
                            except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
                                request_errors.append(exc)
                                reason = classify_network_error(exc)
                                _LOGGER.warning(
                                    "HTTPS posture request failed (%s): %s",
                                    type(exc).__name__,
                                    reason,
                                )
                                if attempt == 0 and reason in {
                                    "connection timed out",
                                    "connection reset",
                                }:
                                    time.sleep(HTTPS_RETRY_DELAY_SECONDS)
                                    continue
                                break
                        if response is not None:
                            break
                    if response is None:
                        if request_errors:
                            failure_reason = classify_network_error(request_errors[-1])
                            errors.append(failure_reason)
                        break
                    status, response_headers, cert = response
                    final_https_response = True
                    headers = response_headers
                    certificate = cert
                    if _is_scanner_challenge(status, response_headers):
                        scanner_refused = True
                        failure_reason = (
                            f"The site refused or challenged the scanner (HTTP {status})"
                        )
                        break
                    cookie_results.extend(
                        parse_set_cookie_headers(
                            response_headers.get("set-cookie", ""), current_hostname
                        )
                    )
                    location = response_headers.get("location")
                    redirect_chain.append(
                        {
                            "url": current_url,
                            "status": status,
                            "location": location,
                            "headers": {
                                key: value
                                for key, value in response_headers.items()
                                if key in _REPORTED_HEADERS and key != "set-cookie"
                            },
                        }
                    )
                    if status not in {301, 302, 303, 307, 308} or not location:
                        break
                    if "\r" in location or "\n" in location:
                        errors.append("Invalid redirect Location; not followed")
                        break
                    next_url = urljoin(current_url, location)
                    next_parsed = urlsplit(next_url)
                    allowed = {hostname, _www_counterpart(hostname)}
                    try:
                        port = next_parsed.port
                    except ValueError:
                        port = -1
                    standard_port = 443 if next_parsed.scheme == "https" else 80
                    if (
                        next_parsed.scheme not in {"http", "https"}
                        or next_parsed.username
                        or next_parsed.password
                        or next_parsed.hostname not in allowed
                        or port not in {None, standard_port}
                    ):
                        errors.append(
                            f"redirects to {next_parsed.hostname or 'an invalid URL'} "
                            "(out of authorized scope, not followed)"
                        )
                        break
                    if next_parsed.scheme != "https":
                        errors.append("HTTPS redirect downgraded to HTTP; not followed")
                        break
                    if next_url in visited_urls:
                        errors.append("Redirect loop detected")
                        break
                    if hop == 5:
                        errors.append("Redirect limit exceeded (5 hops)")
                        break
                    final_https_response = False
                    current_url = next_url
                except (OSError, ssl.SSLError, TimeoutError, ValueError) as exc:
                    failure_reason = classify_network_error(exc)
                    _LOGGER.warning(
                        "HTTPS posture request failed (%s): %s",
                        type(exc).__name__,
                        failure_reason,
                    )
                    errors.append(failure_reason)
                    break
        findings = _header_findings(headers) if final_https_response and not scanner_refused else ()
        return ProbeResult(
            tuple(addresses),
            status,
            {} if scanner_refused else headers,
            certificate,
            findings,
            tuple(dict.fromkeys(errors)),
            tuple(redirect_chain),
            tuple(cookie_results),
            final_https_response and not scanner_refused,
            failure_reason,
            scanner_refused,
        )


def _resolve_public(hostname: str, settings: ProbeSettings) -> list[str]:
    """Resolve each redirect host afresh and discard every non-public answer."""
    result_queue: queue.Queue[tuple[Any, OSError | None]] = queue.Queue(maxsize=1)

    def resolve() -> None:
        try:
            result_queue.put((socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM), None))
        except OSError as exc:
            result_queue.put((None, exc))

    threading.Thread(target=resolve, daemon=True, name="chinescan-redirect-dns").start()
    try:
        records, error = result_queue.get(timeout=settings.timeout_seconds)
    except queue.Empty:
        return []
    if error is not None:
        return []
    return sorted(
        {
            str(ipaddress.ip_address(record[4][0]))
            for record in records
            if _is_public_address(str(record[4][0]))
        }
    )[: settings.max_addresses]


def _www_counterpart(hostname: str) -> str:
    return hostname[4:] if hostname.startswith("www.") else f"www.{hostname}"


def _is_scanner_challenge(status: int, headers: dict[str, str]) -> bool:
    return status in {403, 429} or headers.get("cf-mitigated", "").casefold() == "challenge"


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_global and not (
        address.is_multicast
        or address.is_unspecified
        or address.is_loopback
        or address.is_link_local
    )


class ExecutionStopped(RuntimeError):
    """Raised when execution policy no longer permits the next network action."""


class ExecutionCancelled(RuntimeError):
    """Raised when worker cancellation prevents another external operation."""


def classify_network_error(exc: BaseException) -> str:
    """Map transport exceptions to fixed, safe labels without exposing endpoint data."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "certificate verification failed"
    if isinstance(exc, ssl.SSLError):
        return "TLS handshake failed (protocol)"
    if isinstance(exc, socket.gaierror):
        return "DNS failure"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "connection timed out"
    error_number = getattr(exc, "errno", None)
    if error_number == errno.ECONNREFUSED:
        return "connection refused"
    if error_number in {errno.ECONNRESET, errno.ECONNABORTED}:
        return "connection reset"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError)):
        return "connection reset"
    return "other network error"


def _head_request(
    address: str,
    hostname: str,
    *,
    tls: bool,
    timeout_seconds: float = CONNECT_TIMEOUT_SECONDS,
    request_path: str = "/",
    before_request: Callable[[], None] | None = None,
) -> tuple[int, dict[str, str], dict[str, str]]:
    def request(
        method: str, cap: int = 0
    ) -> tuple[int, dict[str, str], dict[str, str], bytes, bool]:
        if before_request is not None:
            before_request()
        return _http_request(
            address,
            hostname,
            tls=tls,
            method=method,
            timeout_seconds=timeout_seconds,
            request_path=request_path,
            max_body_bytes=cap,
        )

    try:
        status, headers, certificate, _body, _truncated = request("HEAD")
    except (OSError, TimeoutError) as exc:
        if classify_network_error(exc) != "connection reset":
            raise
        status, headers, certificate, _body, _truncated = request("GET", 65_536)
    else:
        if status in {405, 501}:
            status, headers, certificate, _body, _truncated = request("GET", 65_536)
    return status, headers, certificate


def _http_request(
    address: str,
    hostname: str,
    *,
    tls: bool,
    method: str,
    timeout_seconds: float,
    request_path: str,
    max_body_bytes: int = 0,
) -> tuple[int, dict[str, str], dict[str, str], bytes, bool]:
    port = 443 if tls else 80
    if method not in {"HEAD", "GET"}:
        raise ValueError("unsupported HTTP method")
    if not request_path.startswith("/") or "\r" in request_path or "\n" in request_path:
        raise ValueError("invalid HTTP request path")
    with socket.create_connection((address, port), timeout=timeout_seconds) as raw_socket:
        connection: socket.socket
        certificate: dict[str, str] = {}
        body = bytearray()
        if tls:
            context = _tls_context()
            secured = context.wrap_socket(raw_socket, server_hostname=hostname)
            connection = secured
            cert = secured.getpeercert()
            certificate = _certificate_fields(cert)  # type: ignore[arg-type]
        else:
            connection = raw_socket
        connection.settimeout(timeout_seconds)
        request = (
            f"{method} {request_path} HTTP/1.1\r\nHost: {hostname}\r\n"
            "User-Agent: ChiNeScan-Auditor/1.0 (+https://chinescan.net)\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        )
        connection.sendall(request.encode("ascii"))
        response = bytearray()
        while b"\r\n\r\n" not in response and len(response) <= MAX_RESPONSE_HEADER_BYTES:
            # Read one byte at a time so a recv cannot consume body bytes past the delimiter.
            chunk = connection.recv(1)
            if not chunk:
                break
            response.extend(chunk)
        if len(response) > MAX_RESPONSE_HEADER_BYTES:
            raise ValueError("response headers exceed the configured limit")
        if method == "GET" and max_body_bytes > 0:
            while len(body) <= max_body_bytes:
                chunk = connection.recv(min(4096, max_body_bytes + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
    lines = bytes(response).split(b"\r\n")
    status_parts = lines[0].split(maxsplit=2) if lines else []
    if len(status_parts) < 2 or not status_parts[1].isdigit():
        raise ValueError("invalid HTTP status line")
    parsed_headers: dict[str, str] = {}
    set_cookie_values: list[str] = []
    content_length: int | None = None
    chunked = False
    for line in lines[1:]:
        name, separator, value = line.partition(b":")
        if separator:
            key = name.decode("ascii", errors="ignore").strip().lower()
            parsed_value = value.decode("latin-1", errors="replace").strip()[
                :MAX_HEADER_VALUE_CHARS
            ]
            if key == "set-cookie":
                set_cookie_values.append(parsed_value)
            elif key == "content-length":
                try:
                    content_length = max(int(parsed_value), 0)
                except ValueError:
                    content_length = None
            elif key == "transfer-encoding" and "chunked" in parsed_value.casefold():
                chunked = True
            elif key in _REPORTED_HEADERS and key not in parsed_headers:
                parsed_headers[key] = parsed_value
    if set_cookie_values:
        parsed_headers["set-cookie"] = "\n".join(set_cookie_values)
    body_truncated = len(body) > max_body_bytes or (
        content_length is not None and content_length > max_body_bytes
    )
    body_bytes = bytes(body[:max_body_bytes])
    if chunked:
        body_bytes = _decode_chunked_body(body_bytes, max_body_bytes)
    return int(status_parts[1]), parsed_headers, certificate, body_bytes, body_truncated


def _decode_chunked_body(body: bytes, cap: int) -> bytes:
    """Decode a bounded chunked body, returning at most cap bytes."""
    decoded = bytearray()
    cursor = 0
    while cursor < len(body):
        line_end = body.find(b"\r\n", cursor)
        if line_end < 0:
            break
        try:
            chunk_size = int(body[cursor:line_end].split(b";", 1)[0], 16)
        except ValueError:
            break
        cursor = line_end + 2
        if chunk_size == 0:
            break
        available = min(chunk_size, len(body) - cursor, cap - len(decoded))
        if available > 0:
            decoded.extend(body[cursor : cursor + available])
        cursor += chunk_size + 2
        if len(decoded) >= cap:
            break
    return bytes(decoded)


def parse_set_cookie_headers(raw_headers: str, hostname: str) -> list[dict[str, object]]:
    """Parse cookie attributes while deliberately discarding every cookie value."""
    cookies: list[dict[str, object]] = []
    for raw_cookie in raw_headers.splitlines():
        parts = [part.strip() for part in raw_cookie.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].partition("=")[0].strip()
        if not name or any(ord(char) < 0x21 or ord(char) > 0x7E for char in name):
            continue
        attributes: dict[str, str | bool] = {}
        for part in parts[1:]:
            key, separator, value = part.partition("=")
            key = key.strip().casefold()
            if key:
                attributes[key] = value.strip().strip('"') if separator else True
        secure = "secure" in attributes
        httponly = "httponly" in attributes
        samesite_value = attributes.get("samesite")
        samesite = str(samesite_value).casefold() if samesite_value is not None else None
        domain = attributes.get("domain")
        path = attributes.get("path")
        prefix_correct = True
        if name.startswith("__Host-"):
            prefix_correct = secure and path == "/" and domain is None
        elif name.startswith("__Secure-"):
            prefix_correct = secure
        missing_flags = [
            flag
            for flag, present in (
                ("Secure", secure),
                ("HttpOnly", httponly),
                ("SameSite", samesite is not None),
            )
            if not present
        ]
        max_age: int | None = None
        if "max-age" in attributes:
            try:
                max_age = int(str(attributes["max-age"]))
            except ValueError:
                max_age = None
        cookies.append(
            {
                "name": name,
                "secure": secure,
                "httponly": httponly,
                "samesite": samesite,
                "prefix_correct": prefix_correct,
                "domain_scope": {
                    "type": "domain" if domain is not None else "host-only",
                    "domain": (
                        str(domain).lstrip(".").casefold() if domain is not None else hostname
                    ),
                },
                "persistent": "expires" in attributes or max_age is not None,
                "max_age": max_age,
                "expires": str(attributes["expires"])[:80] if "expires" in attributes else None,
                "missing_flags": missing_flags,
            }
        )
    return cookies


def _tls_context() -> ssl.SSLContext:
    """Use the system trust store and refuse legacy TLS versions for posture requests."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _certificate_fields(certificate: dict[str, object]) -> dict[str, str]:
    def flatten(name: str) -> str:
        value = certificate.get(name, ())
        if not isinstance(value, tuple):
            return ""
        fields = [str(pair[0][1]) for pair in value if isinstance(pair, tuple) and pair]
        return ", ".join(fields)[:300]

    return {
        "subject": flatten("subject"),
        "issuer": flatten("issuer"),
        "not_before": str(certificate.get("notBefore", ""))[:64],
        "not_after": str(certificate.get("notAfter", ""))[:64],
    }


def _classify_csp_sources(csp: str) -> tuple[list[str], list[str]]:
    """Return (weak_tokens, info_tokens) for a Content-Security-Policy header."""
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directive = tokens[0].casefold()
        if directive not in directives:
            directives[directive] = [token.casefold() for token in tokens[1:]]

    weak_tokens: list[str] = []
    info_tokens: list[str] = []
    script_directives = {"script-src", "script-src-elem", "script-src-attr"}

    for directive, sources in directives.items():
        is_script_dir = directive in script_directives or (
            directive == "default-src" and "script-src" not in directives
        )
        has_hash = any(token.startswith(("'sha256-", "'sha384-", "'sha512-")) for token in sources)
        has_nonce_or_hash = has_hash or any(token.startswith("'nonce-") for token in sources)

        for token in sources:
            if token == "'wasm-unsafe-eval'":
                info_tokens.append(f"{token} ({directive})")
            elif token == "'unsafe-eval'":
                weak_tokens.append(f"{token} ({directive})")
            elif token == "'unsafe-hashes'":
                if not has_hash:
                    target = weak_tokens if is_script_dir else info_tokens
                    target.append(f"{token} ({directive})")
            elif token == "'unsafe-inline'":
                if is_script_dir and not has_nonce_or_hash:
                    weak_tokens.append(f"{token} ({directive})")
                elif is_script_dir:
                    info_tokens.append(f"{token} ({directive}, ignored with nonce/hash)")
                else:
                    info_tokens.append(f"{token} ({directive})")
            elif token == "*":
                target = weak_tokens if is_script_dir else info_tokens
                target.append(f"{token} ({directive})")
            elif token.endswith(":") and "://" not in token and not token.startswith("'"):
                target = weak_tokens if is_script_dir else info_tokens
                target.append(f"{token} ({directive})")
            elif token.startswith("*.") or (
                "://" in token and token.partition("://")[2].startswith("*.")
            ):
                info_tokens.append(f"{token} ({directive})")

    return weak_tokens, info_tokens


def _header_findings(headers: dict[str, str]) -> tuple[tuple[str, str, str, str], ...]:
    missing: list[tuple[str, str, str, str]] = []
    for name, details in SECURITY_HEADERS.items():
        if name not in headers:
            rule, title, severity = details
            missing.append((rule, title, severity, f"HTTPS response did not include {name}."))
    csp = headers.get("content-security-policy", "").casefold()
    if csp:
        weak_tokens, info_tokens = _classify_csp_sources(csp)
        if weak_tokens:
            missing.append(
                (
                    "DAS-HTTPS-004",
                    "Content-Security-Policy contains weak script sources",
                    "low",
                    f"Review weak CSP sources: {', '.join(weak_tokens)}.",
                )
            )
        if info_tokens:
            missing.append(
                (
                    "DAS-HTTPS-007",
                    "Content-Security-Policy includes informational source tokens",
                    "info",
                    f"Informational CSP sources observed: {', '.join(info_tokens)}.",
                )
            )
    for name, rule, title in (
        ("referrer-policy", "DAS-HTTPS-005", "HTTPS response omits Referrer-Policy"),
        (
            "x-frame-options",
            "DAS-HTTPS-006",
            "HTTPS response omits X-Frame-Options and CSP frame-ancestors",
        ),
    ):
        if name not in headers and (name != "x-frame-options" or "frame-ancestors" not in csp):
            missing.append((rule, title, "low", f"HTTPS response did not include {name}."))
    return tuple(missing)
