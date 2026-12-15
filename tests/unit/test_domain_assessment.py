import json
import socket
import ssl
import struct
import threading
from datetime import UTC, datetime, timedelta

import pytest
from typer.testing import CliRunner

from chinescan.cli.app import app
from chinescan.domain_assessment.authorization import (
    AuthorizationError,
    authorize_target,
    normalize_hostname,
)
from chinescan.domain_assessment.probe import (
    MAX_ADDRESSES,
    ExecutionStopped,
    NetworkDomainProbe,
    ProbeResult,
    ProbeSettings,
    _head_request,
    _header_findings,
    _http_request,
    _is_public_address,
    _tls_context,
    classify_network_error,
    parse_set_cookie_headers,
)
from chinescan.domain_assessment.service import DomainAssessmentService


def test_normalize_hostname_idna_and_rejects_non_hostnames() -> None:
    assert normalize_hostname("example.com") == "example.com"
    assert normalize_hostname("BÜCHER.example.") == "xn--bcher-kva.example"
    unicode_numeric_hosts = (
        "１２７。１",
        "０１７７。０。０。１",
        "１２７．１",
        "２１３０７０６４３３",
        "０ｘ７ｆ０００００１",
    )
    for invalid in (
        "https://example.com",
        "127.0.0.1",
        "127.1",
        "127.0.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "localhost",
        "host",
        "a.local",
        *unicode_numeric_hosts,
    ):
        with pytest.raises(AuthorizationError):
            normalize_hostname(invalid)


def test_ownership_assertion_requires_exact_explicit_operator() -> None:
    grant = authorize_target(
        "example.com",
        profile="light",
        operator="  analyst  ",
        assert_ownership=True,
        authorization_file=None,
    )
    assert (grant.target, grant.operator, grant.method) == (
        "example.com",
        "analyst",
        "ownership_assertion",
    )
    with pytest.raises(AuthorizationError, match="requires --operator"):
        authorize_target(
            "example.com",
            profile="light",
            operator=None,
            assert_ownership=True,
            authorization_file=None,
        )


def test_authorization_file_must_match_target_profile_and_validity(tmp_path) -> None:
    now = datetime.now(UTC)
    document = {
        "target": "example.com",
        "granted_by": "owner",
        "valid_from": (now - timedelta(minutes=1)).isoformat(),
        "valid_until": (now + timedelta(minutes=1)).isoformat(),
        "profile": "deep",
    }
    path = tmp_path / "authorization.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    grant = authorize_target(
        "EXAMPLE.COM",
        profile="deep",
        operator=None,
        assert_ownership=False,
        authorization_file=path,
        now=now,
    )
    assert grant.operator == "owner"
    with pytest.raises(AuthorizationError, match="exactly match"):
        authorize_target(
            "sub.example.com",
            profile="deep",
            operator=None,
            assert_ownership=False,
            authorization_file=path,
            now=now,
        )
    expired = document | {"valid_until": (now - timedelta(seconds=1)).isoformat()}
    path.write_text(json.dumps(expired), encoding="utf-8")
    with pytest.raises(AuthorizationError, match="validity window"):
        authorize_target(
            "example.com",
            profile="deep",
            operator=None,
            assert_ownership=False,
            authorization_file=path,
            now=now,
        )


def test_cli_rejects_missing_authorization_before_database_or_network(
    monkeypatch, tmp_path
) -> None:
    database = tmp_path / "must-not-exist.sqlite3"
    monkeypatch.setenv("CHINESCAN_DATABASE_PATH", str(database))
    monkeypatch.setattr(
        NetworkDomainProbe,
        "assess",
        lambda *_args: pytest.fail("network probe must not run without authorization"),
    )
    result = CliRunner().invoke(app, ["domain", "example.com"])
    assert result.exit_code == 2
    assert not database.exists()


def test_cli_rejects_out_of_range_limits_before_database_or_network(monkeypatch, tmp_path) -> None:
    database = tmp_path / "must-not-exist.sqlite3"
    monkeypatch.setenv("CHINESCAN_DATABASE_PATH", str(database))
    result = CliRunner().invoke(
        app,
        [
            "domain",
            "example.com",
            "--i-own-this-target",
            "--operator",
            "analyst",
            "--timeout",
            "20",
        ],
    )
    assert result.exit_code == 2
    assert "between 0.1 and 10" in result.stderr
    assert not database.exists()


class MemoryRepository:
    def __init__(self) -> None:
        self.records: dict[tuple[str, str], dict] = {}

    def save(self, record_type: str, record_id: str, payload: dict) -> None:
        self.records[(record_type, record_id)] = payload

    def get(self, record_type: str, record_id: str) -> dict | None:
        return self.records.get((record_type, record_id))


def test_service_persists_authorization_and_running_scan_before_probe() -> None:
    repository = MemoryRepository()
    options = {"timeout_seconds": 2.0, "max_addresses": 3, "request_interval_seconds": 0.1}
    grant = authorize_target(
        "example.com",
        profile="light",
        operator="analyst",
        assert_ownership=True,
        authorization_file=None,
    )

    class Probe:
        name = "test-probe"

        def assess(self, hostname: str, profile: str) -> ProbeResult:
            assert hostname == "example.com" and profile == "light"
            assert any(key[0] == "authorization_record" for key in repository.records)
            scan = next(
                payload for (kind, _), payload in repository.records.items() if kind == "scan"
            )
            assert scan["status"] == "running"
            assert scan["scan_options"] == options
            return ProbeResult(findings=(("DAS-HTTPS-001", "Missing HSTS", "low", "No HSTS."),))

    result = DomainAssessmentService(repository, Probe(), scan_options=options).assess(grant)
    assert result.status == "complete"
    assert len(result.findings) == 1
    assert repository.get("scan", result.scan_id)["status"] == "complete"
    assert result.scan_options == options


def test_public_address_filter() -> None:
    assert _is_public_address("8.8.8.8")
    assert not _is_public_address("127.0.0.1")
    assert not _is_public_address("10.0.0.1")


def test_tls_context_rejects_legacy_protocols() -> None:
    assert _tls_context().minimum_version == ssl.TLSVersion.TLSv1_2


def test_network_probe_caps_destinations_and_profile_requests(monkeypatch) -> None:
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"8.8.8.{i}", 0)) for i in range(1, 7)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: records)
    requests: list[tuple[str, bool]] = []

    def fake_head(
        address: str,
        hostname: str,
        *,
        tls: bool,
        timeout_seconds: float,
        before_request=None,
        **_kwargs,
    ):
        assert hostname == "example.com"
        assert timeout_seconds == 3.0
        requests.append((address, tls))
        return 200, {"strict-transport-security": "max-age=10"}, {}

    monkeypatch.setattr("chinescan.domain_assessment.probe._head_request", fake_head)
    probe = NetworkDomainProbe()
    light = probe.assess("example.com", "light")
    assert len(light.addresses) == MAX_ADDRESSES
    assert requests == [(light.addresses[0], True)]
    requests.clear()
    deep = probe.assess("example.com", "deep")
    assert requests == [(address, True) for address in light.addresses]
    assert "Redirect loop detected" not in deep.errors


def test_deep_profile_uses_independent_loop_state_per_pinned_address(monkeypatch) -> None:
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"1.1.1.{i}", 0)) for i in (1, 2)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: records)
    requested: list[str] = []

    def fake_head(
        address: str,
        _hostname: str,
        *,
        tls: bool,
        timeout_seconds: float,
        before_request=None,
        **_kwargs,
    ):
        assert tls and timeout_seconds == 3.0
        requested.append(address)
        return 200, {}, {}

    monkeypatch.setattr("chinescan.domain_assessment.probe._head_request", fake_head)
    result = NetworkDomainProbe().assess("example.com", "deep")
    assert requested == ["1.1.1.1", "1.1.1.2"]
    assert "Redirect loop detected" not in result.errors


def _mock_redirect_probe(monkeypatch, responses, dns=None):
    dns = dns or {"example.com": "8.8.8.8", "www.example.com": "8.8.4.4"}
    requested: list[tuple[str, str]] = []

    def fake_dns(hostname, *_args, **_kwargs):
        address = dns.get(hostname)
        if address is None:
            raise socket.gaierror("not found")
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (address, 0))]

    def fake_head(
        address, hostname, *, tls, timeout_seconds, request_path="/", before_request=None, **_kwargs
    ):
        assert tls
        assert timeout_seconds == 3.0
        requested.append((hostname, request_path))
        status, headers = responses[(hostname, request_path)]
        return status, headers, {}

    monkeypatch.setattr(socket, "getaddrinfo", fake_dns)
    monkeypatch.setattr("chinescan.domain_assessment.probe._head_request", fake_head)
    return (
        NetworkDomainProbe(ProbeSettings(max_addresses=1)).assess("example.com", "light"),
        requested,
    )


def test_redirect_chain_follows_authorized_apex_to_www(monkeypatch) -> None:
    result, requested = _mock_redirect_probe(
        monkeypatch,
        {
            ("example.com", "/"): (308, {"location": "https://www.example.com/"}),
            ("www.example.com", "/"): (200, {"content-security-policy": "default-src 'self'"}),
        },
    )
    assert requested == [("example.com", "/"), ("www.example.com", "/")]
    assert [hop["status"] for hop in result.redirect_chain] == [308, 200]
    assert result.headers == {"content-security-policy": "default-src 'self'"}


def test_out_of_scope_redirect_is_recorded_but_not_requested(monkeypatch) -> None:
    result, requested = _mock_redirect_probe(
        monkeypatch,
        {("example.com", "/"): (301, {"location": "https://attacker.test/"})},
    )
    assert requested == [("example.com", "/")]
    assert any("attacker.test" in error and "not followed" in error for error in result.errors)
    assert result.redirect_chain[0]["location"] == "https://attacker.test/"


def test_redirect_loop_is_detected_before_repeating_request(monkeypatch) -> None:
    result, requested = _mock_redirect_probe(
        monkeypatch,
        {
            ("example.com", "/"): (302, {"location": "/again"}),
            ("example.com", "/again"): (302, {"location": "/"}),
        },
    )
    assert requested == [("example.com", "/"), ("example.com", "/again")]
    assert "Redirect loop detected" in result.errors


def test_redirect_limit_stops_after_five_followed_hops(monkeypatch) -> None:
    responses = {("example.com", "/"): (302, {"location": "/1"})}
    responses.update(
        {("example.com", f"/{i}"): (302, {"location": f"/{i + 1}"}) for i in range(1, 6)}
    )
    result, requested = _mock_redirect_probe(monkeypatch, responses)
    assert len(requested) == 6
    assert "Redirect limit exceeded (5 hops)" in result.errors


def test_private_ip_redirect_target_is_not_requested(monkeypatch) -> None:
    result, requested = _mock_redirect_probe(
        monkeypatch,
        {("example.com", "/"): (302, {"location": "https://www.example.com/"})},
        dns={"example.com": "8.8.8.8", "www.example.com": "127.0.0.1"},
    )
    assert requested == [("example.com", "/")]
    assert any("public IP" in error for error in result.errors)


def test_nonstandard_port_redirect_is_not_requested(monkeypatch) -> None:
    result, requested = _mock_redirect_probe(
        monkeypatch,
        {("example.com", "/"): (302, {"location": "https://www.example.com:8443/"})},
    )
    assert requested == [("example.com", "/")]
    assert any("not followed" in error for error in result.errors)


def test_header_findings_use_final_response_after_308(monkeypatch) -> None:
    result, _requested = _mock_redirect_probe(
        monkeypatch,
        {
            ("example.com", "/"): (308, {"location": "https://www.example.com/"}),
            ("www.example.com", "/"): (
                200,
                {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "no-referrer",
                    "x-frame-options": "DENY",
                },
            ),
        },
    )
    assert result.http_status == 200
    assert result.findings == ()
    assert result.headers["content-security-policy"] == "default-src 'self'"


@pytest.mark.parametrize("status", [301, 308])
def test_http_probe_reports_permanent_https_redirect(monkeypatch, status) -> None:
    monkeypatch.setattr(
        "chinescan.domain_assessment.probe._head_request",
        lambda *_args, **_kwargs: (status, {"location": "https://www.example.com/"}, {}),
    )
    result = NetworkDomainProbe().probe_http_redirect("example.com", "8.8.8.8")
    assert result["status"] == "passed"
    assert result["redirects_to_https"] is True
    assert result["http_status"] == status


def test_http_probe_does_not_count_temporary_redirect_or_non_https(monkeypatch) -> None:
    responses = iter(
        [
            (302, {"location": "https://example.com/"}, {}),
            (301, {"location": "http://example.com/"}, {}),
        ]
    )
    monkeypatch.setattr(
        "chinescan.domain_assessment.probe._head_request",
        lambda *_args, **_kwargs: next(responses),
    )
    probe = NetworkDomainProbe()
    assert probe.probe_http_redirect("example.com", "8.8.8.8")["status"] == "failed"
    assert probe.probe_http_redirect("example.com", "8.8.8.8")["status"] == "failed"


def test_cookie_parser_reports_attributes_without_retaining_cookie_values() -> None:
    cookies = parse_set_cookie_headers(
        "sessionid=top-secret; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600\n"
        "__Host-token=also-secret; Domain=example.com; Secure; HttpOnly",
        "example.com",
    )
    assert len(cookies) == 2
    assert cookies[0]["name"] == "sessionid"
    assert cookies[0]["secure"] and cookies[0]["httponly"]
    assert cookies[0]["samesite"] == "lax"
    assert cookies[0]["persistent"] is True and cookies[0]["max_age"] == 3600
    assert cookies[1]["prefix_correct"] is False
    assert cookies[1]["domain_scope"] == {"type": "domain", "domain": "example.com"}
    assert all(
        "top-secret" not in str(cookie) and "also-secret" not in str(cookie) for cookie in cookies
    )
    assert cookies[1]["missing_flags"] == ["SameSite"]


def test_text_resource_request_caps_response_body_and_sends_get(monkeypatch) -> None:
    class FakeSocket:
        def __init__(self) -> None:
            self.request = bytearray()
            self.response = bytearray(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")

        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            return None

        def settimeout(self, _timeout: float) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            self.request.extend(data)

        def recv(self, count: int) -> bytes:
            value = self.response[:count]
            del self.response[:count]
            return bytes(value)

    fake = FakeSocket()
    monkeypatch.setattr(socket, "create_connection", lambda *_args, **_kwargs: fake)
    status, _headers, _certificate, body, truncated = _http_request(
        "8.8.8.8",
        "example.com",
        tls=False,
        method="GET",
        timeout_seconds=1,
        request_path="/robots.txt",
        max_body_bytes=4,
    )
    assert status == 200 and body == b"0123" and truncated
    assert b"GET /robots.txt HTTP/1.1" in fake.request


def test_text_resource_client_applies_64k_cap_and_refuses_out_of_scope_redirect(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "chinescan.domain_assessment.probe._resolve_public", lambda *_args: ["8.8.8.8"]
    )
    seen_limits: list[int] = []

    def fake_http(_address, _host, **kwargs):
        seen_limits.append(kwargs["max_body_bytes"])
        return 200, {}, {}, b"robots", False

    monkeypatch.setattr("chinescan.domain_assessment.probe._http_request", fake_http)
    probe = NetworkDomainProbe()
    found = probe.fetch_text_resource("example.com", "/robots.txt")
    assert found["status"] == "found" and seen_limits == [65_536]

    monkeypatch.setattr(
        "chinescan.domain_assessment.probe._http_request",
        lambda *_args, **_kwargs: (
            302,
            {"location": "https://outside.test/robots.txt"},
            {},
            b"",
            False,
        ),
    )
    blocked = probe.fetch_text_resource("example.com", "/robots.txt")
    assert blocked["status"] == "skipped-with-reason"
    assert len(blocked["redirect_chain"]) == 1


def test_weak_csp_is_distinct_from_missing_csp() -> None:
    missing = _header_findings({})
    weak = _header_findings({"content-security-policy": "script-src 'unsafe-inline'"})
    assert "DAS-HTTPS-002" in {item[0] for item in missing}
    assert "DAS-HTTPS-004" not in {item[0] for item in missing}
    assert "DAS-HTTPS-004" in {item[0] for item in weak}
    assert "DAS-HTTPS-002" not in {item[0] for item in weak}


def test_csp_informational_vs_weak_script_classification() -> None:
    modern_policy = (
        "default-src 'none'; "
        "script-src 'nonce-abc123' 'wasm-unsafe-eval'; "
        "style-src-attr 'unsafe-hashes' 'sha256-xyz='; "
        "connect-src https://*.supabase.co"
    )
    modern_findings = _header_findings({"content-security-policy": modern_policy})
    modern_by_rule = {item[0]: item for item in modern_findings}
    assert "DAS-HTTPS-004" not in modern_by_rule
    assert "DAS-HTTPS-007" in modern_by_rule
    _rule, _title, severity, description = modern_by_rule["DAS-HTTPS-007"]
    assert severity == "info"
    assert "'wasm-unsafe-eval'" in description
    assert "https://*.supabase.co" in description
    assert "'unsafe-eval'" not in description
    assert "'unsafe-hashes'" not in description

    nonce_inline = _header_findings(
        {"content-security-policy": "script-src 'nonce-abc' 'unsafe-inline'"}
    )
    assert "DAS-HTTPS-004" not in {item[0] for item in nonce_inline}
    assert "DAS-HTTPS-007" in {item[0] for item in nonce_inline}

    non_script = _header_findings(
        {
            "content-security-policy": (
                "default-src 'self'; img-src https://*.example.test data:; "
                "style-src 'unsafe-inline'; font-src *"
            )
        }
    )
    assert "DAS-HTTPS-004" not in {item[0] for item in non_script}
    assert "DAS-HTTPS-007" in {item[0] for item in non_script}

    for weak_policy in (
        "script-src 'unsafe-inline'",
        "script-src 'unsafe-eval'",
        "script-src *",
        "default-src https:",
        "script-src data:",
    ):
        weak_findings = _header_findings({"content-security-policy": weak_policy})
        weak_by_rule = {item[0]: item for item in weak_findings}
        assert "DAS-HTTPS-004" in weak_by_rule, weak_policy
        assert weak_by_rule["DAS-HTTPS-004"][2] == "low"


def test_long_csp_header_is_preserved_and_capped_at_4kib(monkeypatch) -> None:
    long_sources = " ".join(f"https://cdn{i}.example.test" for i in range(60))
    long_csp = f"default-src 'self'; connect-src {long_sources}"
    assert 500 < len(long_csp) < 4096

    too_long_sources = " ".join(f"https://edge{i}.example.test" for i in range(250))
    too_long_csp = f"default-src 'self'; connect-src {too_long_sources}"
    assert 4096 < len(too_long_csp) < 16_000

    for csp_value, expected_len in ((long_csp, len(long_csp)), (too_long_csp, 4096)):

        class FakeSocket:
            def __init__(self, header_val: str = csp_value) -> None:
                self.response = bytearray(
                    f"HTTP/1.1 200 OK\r\nContent-Security-Policy: {header_val}\r\n\r\n".encode(
                        "latin-1"
                    )
                )

            def __enter__(self):
                return self

            def __exit__(self, *_args) -> None:
                return None

            def settimeout(self, _timeout: float) -> None:
                pass

            def sendall(self, _data: bytes) -> None:
                pass

            def recv(self, count: int) -> bytes:
                value = self.response[:count]
                del self.response[:count]
                return bytes(value)

        monkeypatch.setattr(socket, "create_connection", lambda *_args, **_kwargs: FakeSocket())
        status, headers, _cert = _head_request("8.8.8.8", "example.com", tls=False)
        assert status == 200
        assert len(headers["content-security-policy"]) == expected_len
        assert headers["content-security-policy"] == csp_value[:expected_len]


def test_probe_settings_validate_limits_and_enforce_request_spacing(monkeypatch) -> None:
    with pytest.raises(ValueError, match="max_addresses"):
        ProbeSettings(max_addresses=MAX_ADDRESSES + 1)
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"8.8.4.{i}", 0)) for i in range(1, 6)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: records)
    requests: list[str] = []
    sleeps: list[float] = []

    def fake_head(
        address: str,
        _hostname: str,
        *,
        tls: bool,
        timeout_seconds: float,
        before_request=None,
        **_kwargs,
    ):
        assert tls and timeout_seconds == 0.5
        if before_request is not None:
            before_request()
        requests.append(address)
        return 200, {}, {}

    monkeypatch.setattr("chinescan.domain_assessment.probe._head_request", fake_head)
    monkeypatch.setattr("chinescan.domain_assessment.probe.time.sleep", sleeps.append)
    settings = ProbeSettings(
        timeout_seconds=0.5,
        max_addresses=5,
        request_interval_seconds=0.2,
    )
    NetworkDomainProbe(settings).assess("example.com", "deep")
    assert len(requests) == 5
    assert len(sleeps) == 4
    assert all(delay > 0 for delay in sleeps)


def test_governed_probe_fails_closed_before_dns_when_revalidation_denies(monkeypatch) -> None:
    monkeypatch.setattr(
        "chinescan.domain_assessment.probe.socket.getaddrinfo",
        lambda *_args, **_kwargs: pytest.fail("DNS must not run after policy denial"),
    )
    probe = NetworkDomainProbe(before_external_action=lambda: False)
    with pytest.raises(ExecutionStopped):
        probe.assess("example.com", "light")


def test_head_request_stops_after_headers(monkeypatch) -> None:
    class FakeSocket:
        def __init__(self) -> None:
            self.request = bytearray()
            self.response = bytearray(
                b"HTTP/1.1 204 No Content\r\nServer: test\r\n\r\nBODY MUST NOT BE READ"
            )

        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            return None

        def settimeout(self, _timeout: float) -> None:
            pass

        def sendall(self, data: bytes) -> None:
            self.request.extend(data)

        def recv(self, count: int) -> bytes:
            value = self.response[:count]
            del self.response[:count]
            return bytes(value)

    fake = FakeSocket()
    monkeypatch.setattr(socket, "create_connection", lambda *_args, **_kwargs: fake)
    status, headers, _ = _head_request("8.8.8.8", "example.com", tls=False)
    assert status == 204
    assert headers["server"] == "test"
    assert b"HEAD / HTTP/1.1" in fake.request
    assert bytes(fake.response).startswith(b"BODY MUST NOT BE READ")


@pytest.mark.parametrize("head_failure", ["reset", "method-not-allowed"])
def test_head_retries_once_with_bounded_get_on_local_fake_server(monkeypatch, head_failure) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    listener.settimeout(2)
    endpoint = listener.getsockname()
    methods: list[bytes] = []

    def serve() -> None:
        for index in range(2):
            connection, _address = listener.accept()
            with connection:
                request = bytearray()
                while b"\r\n\r\n" not in request:
                    request.extend(connection.recv(1))
                methods.append(bytes(request).split(b" ", 1)[0])
                if index == 0 and head_failure == "reset":
                    connection.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )
                    continue
                if index == 0:
                    connection.sendall(
                        b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"
                    )
                else:
                    connection.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n" + b"x" * 70000
                    )
        listener.close()

    server = threading.Thread(target=serve, daemon=True)
    server.start()
    real_create_connection = socket.create_connection
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda _address, timeout=None: real_create_connection(endpoint, timeout=timeout),
    )
    authorized_requests: list[bool] = []
    status, _headers, _certificate = _head_request(
        "8.8.8.8",
        "example.test",
        tls=False,
        timeout_seconds=1,
        before_request=lambda: authorized_requests.append(True),
    )
    server.join(timeout=2)
    assert not server.is_alive()
    assert status == 200
    assert methods == [b"HEAD", b"GET"]
    assert authorized_requests == [True, True]


def test_standard_probe_tries_second_public_address_after_local_first_address_refuses(
    monkeypatch,
) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    good_endpoint = listener.getsockname()
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    addresses = ["8.8.8.1", "8.8.8.2"]
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)) for address in addresses]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: records)

    def serve() -> None:
        connection, _address = listener.accept()
        with connection:
            request = bytearray()
            while b"\r\n\r\n" not in request:
                request.extend(connection.recv(1))
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                b"Strict-Transport-Security: max-age=31536000\r\n\r\n"
            )
        listener.close()

    server = threading.Thread(target=serve, daemon=True)
    server.start()

    def route_connection(address, timeout=None):
        target = good_endpoint if address[0] == addresses[1] else ("127.0.0.1", closed_port)
        connection = socket.socket()
        connection.settimeout(timeout)
        connection.connect(target)
        return connection

    monkeypatch.setattr(socket, "create_connection", route_connection)

    class PassthroughTlsConnection:
        def __init__(self, connection):
            self.connection = connection

        def __getattr__(self, name):
            return getattr(self.connection, name)

        def getpeercert(self):
            return {}

    class PassthroughTlsContext:
        def wrap_socket(self, connection, *, server_hostname):
            assert server_hostname == "example.test"
            return PassthroughTlsConnection(connection)

    monkeypatch.setattr("chinescan.domain_assessment.probe._tls_context", PassthroughTlsContext)
    result = NetworkDomainProbe(ProbeSettings(timeout_seconds=0.5, max_addresses=2)).assess(
        "example.test", "light"
    )
    server.join(timeout=2)
    assert not server.is_alive()
    assert result.https_reachable is True
    assert result.headers["strict-transport-security"] == "max-age=31536000"
    listener.close()


def test_http_redirect_check_uses_local_fake_server_and_honest_headers(monkeypatch) -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    endpoint = listener.getsockname()
    received = bytearray()

    def serve_redirect() -> None:
        connection, _address = listener.accept()
        with connection:
            while b"\r\n\r\n" not in received:
                received.extend(connection.recv(1))
            connection.sendall(
                b"HTTP/1.1 301 Moved Permanently\r\n"
                b"Location: https://example.test/\r\nContent-Length: 0\r\n\r\n"
            )
        listener.close()

    server = threading.Thread(target=serve_redirect, daemon=True)
    server.start()

    def connect_local(_address, timeout=None):
        connection = socket.socket()
        connection.settimeout(timeout)
        connection.connect(endpoint)
        return connection

    monkeypatch.setattr(socket, "create_connection", connect_local)
    result = NetworkDomainProbe().probe_http_redirect("example.test", "8.8.8.8")
    server.join(timeout=2)
    assert not server.is_alive()
    assert result["status"] == "passed"
    request = bytes(received).lower()
    assert b"user-agent: chinescan-auditor/1.0 (+https://chinescan.net)" in request
    assert b"accept: */*" in request
    assert b"connection: close" in request


def test_local_fake_tls_peer_timeout_is_classified_and_never_uses_http_headers(monkeypatch):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    listener.settimeout(2)
    endpoint = listener.getsockname()
    records = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: records)

    def serve_silent_tls() -> None:
        for _ in range(2):
            connection, _address = listener.accept()
            with connection:
                threading.Event().wait(0.35)
        listener.close()

    server = threading.Thread(target=serve_silent_tls, daemon=True)
    server.start()

    def connect_local(_address, timeout=None):
        connection = socket.socket()
        connection.settimeout(timeout)
        connection.connect(endpoint)
        return connection

    monkeypatch.setattr(socket, "create_connection", connect_local)
    result = NetworkDomainProbe(ProbeSettings(timeout_seconds=0.15, max_addresses=1)).assess(
        "example.test", "light"
    )
    server.join(timeout=2)
    assert not server.is_alive()
    assert result.https_reachable is False
    assert result.https_failure_reason == "connection timed out"
    assert result.headers == {}
    assert result.findings == ()
    assert classify_network_error(ssl.SSLCertVerificationError(1, "certificate rejected")) == (
        "certificate verification failed"
    )


def test_local_fake_tls_protocol_failure_is_classified(monkeypatch):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    endpoint = listener.getsockname()

    def serve_invalid_tls() -> None:
        connection, _address = listener.accept()
        with connection:
            connection.recv(4096)
        listener.close()

    server = threading.Thread(target=serve_invalid_tls, daemon=True)
    server.start()

    def connect_local(_address, timeout=None):
        connection = socket.socket()
        connection.settimeout(timeout)
        connection.connect(endpoint)
        return connection

    monkeypatch.setattr(socket, "create_connection", connect_local)

    class FailingTlsContext:
        def wrap_socket(self, connection, *, server_hostname):
            assert server_hostname == "example.test"
            connection.sendall(b"\x16\x03\x01\x00\x2a")
            connection.close()
            raise ssl.SSLError("TLS protocol negotiation failed")

    monkeypatch.setattr("chinescan.domain_assessment.probe._tls_context", FailingTlsContext)
    with pytest.raises(ssl.SSLError) as failure:
        _head_request("8.8.8.8", "example.test", tls=True, timeout_seconds=1)
    server.join(timeout=2)
    assert not server.is_alive()
    assert classify_network_error(failure.value) == "TLS handshake failed (protocol)"
