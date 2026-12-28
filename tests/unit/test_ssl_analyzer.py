import os
import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from chinescan.core.storage.sqlite import SQLiteRepository
from chinescan.domain_assessment.authorization import authorize_target
from chinescan.ssl_analysis.service import SSLAnalysisError, SSLAnalyzerService
from chinescan.web.app import create_app
from chinescan.web.auth import create_operator

FIXTURE_ROOT = __import__("pathlib").Path(__file__).parents[1] / "fixtures"


def _grant(hostname="ssl-test.example"):
    return authorize_target(
        hostname,
        profile="light",
        operator="local SSL test operator",
        assert_ownership=True,
        authorization_file=None,
    )


def _generate_expiring_cert(tmp_path: Path) -> tuple[Path, Path]:
    openssl_bin = shutil.which("openssl") or (
        r"C:\Program Files\Git\usr\bin\openssl.exe"
        if Path(r"C:\Program Files\Git\usr\bin\openssl.exe").exists()
        else None
    )
    if openssl_bin is None:
        return FIXTURE_ROOT / "ssl_test_cert.pem", FIXTURE_ROOT / "ssl_test_key.pem"
    cert_path = tmp_path / "ssl_test_cert.pem"
    key_path = tmp_path / "ssl_test_key.pem"
    config_path = tmp_path / "openssl.cnf"
    config_path.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ext\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = ssl-test.example\n"
        "[v3_ext]\n"
        "subjectAltName = DNS:ssl-test.example\n"
        "basicConstraints = CA:TRUE\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "15",
            "-config",
            str(config_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return cert_path, key_path


def test_ssl_analyzer_uses_one_local_tls_handshake_and_scores_result(
    tmp_path, authorize_local_repository, local_operator_credentials, monkeypatch
):
    cert_path, key_path = _generate_expiring_cert(tmp_path)
    repository = SQLiteRepository(tmp_path / "ssl.sqlite3")
    authorize_local_repository(repository)

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert_path, key_path)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2

    def serve_once():
        try:
            connection, _address = listener.accept()
            with connection:
                try:
                    with server_context.wrap_socket(connection, server_side=True):
                        pass
                except (OSError, ssl.SSLError):
                    # The client closes after reading certificate metadata.
                    pass
        finally:
            listener.close()

    server_thread = threading.Thread(target=serve_once, daemon=True)
    server_thread.start()

    def connect_to_local_listener(_address, timeout=None):
        connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connection.settimeout(timeout)
        connection.connect(("127.0.0.1", port))
        return connection

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", port))
        ],
    )
    monkeypatch.setattr(
        socket,
        "create_connection",
        connect_to_local_listener,
    )
    service = SSLAnalyzerService(
        repository,
        context_factory=lambda: ssl.create_default_context(cafile=str(cert_path)),
    )
    result = service.analyze("ssl-test.example", _grant(), port=port)
    server_thread.join(timeout=2)
    assert result.status == "complete"
    assert result.chain_valid
    assert result.protocol_version in {"TLSv1.2", "TLSv1.3"}
    assert "ssl-test.example" in result.subject_alt_names
    assert result.certificate_expires_at is not None
    assert any(item.rule_id == "SSL-CERT-EXPIRING" for item in result.findings)
    repository.close()
    application = create_app(
        tmp_path / "ssl.sqlite3", local_operator_credentials, serve_frontend=False
    )
    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = "http://127.0.0.1"
    login = client.post(
        "/api/auth/login",
        json={"email": "cli-test@example.test", "password": "synthetic-cli-passphrase-77!"},
        headers={"Origin": origin},
    )
    assert login.status_code == 200
    scores = {
        item["module"]: item
        for item in client.get("/api/dashboard/scores", headers={"Origin": origin}).json()
    }
    assert scores["SSL Analyzer"]["checks_completed"] == 1
    assert scores["SSL Analyzer"]["score"] > 0
    assert scores["Code Assessment"]["checks_completed"] == 0


def test_ssl_analyzer_connection_timeout_fails_closed(
    tmp_path, authorize_local_repository, monkeypatch
):
    repository = SQLiteRepository(tmp_path / "timeout.sqlite3")
    authorize_local_repository(repository)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
        ],
    )

    def timeout(*_args, **_kwargs):
        raise TimeoutError("synthetic local timeout")

    monkeypatch.setattr(socket, "create_connection", timeout)
    with pytest.raises(SSLAnalysisError, match="failed or timed out"):
        SSLAnalyzerService(repository).analyze("ssl-test.example", _grant())
    with repository.local_operator_context():
        assert repository.list_record_types(["scan"])["scan"] == []
    repository.close()


def test_ssl_route_requires_login_csrf_and_exact_authorization(tmp_path, monkeypatch):
    database = tmp_path / "ssl-api.sqlite3"
    credentials = tmp_path / "private" / "operator.json"
    create_operator(credentials, "ssl-api@example.test", "safe local password")
    os.environ["CHINESCAN_OPERATOR_CREDENTIAL_FILE"] = str(credentials)
    setup = create_app(database, credentials, serve_frontend=False)
    setup.state.repository.close()
    application = create_app(database, credentials, serve_frontend=False)
    client = TestClient(application, base_url="http://127.0.0.1", client=("127.0.0.1", 50000))
    origin = {"Origin": "http://127.0.0.1"}
    payload = {
        "hostname": "ssl-test.example",
        "authorization_document": {"target": "other.example"},
    }
    assert client.post("/api/ssl-analyzer/scans", json=payload, headers=origin).status_code == 401
    login = client.post(
        "/api/auth/login",
        json={"email": "ssl-api@example.test", "password": "safe local password"},
        headers=origin,
    )
    assert login.status_code == 200
    csrf = {**origin, "X-CSRF-Token": login.json()["csrf_token"]}
    assert client.post("/api/ssl-analyzer/scans", json=payload, headers=origin).status_code == 403
    monkeypatch.setattr(
        SSLAnalyzerService,
        "analyze",
        lambda *_args, **_kwargs: pytest.fail("TLS probe ran without valid target authorization"),
    )
    mismatch = client.post("/api/ssl-analyzer/scans", json=payload, headers=csrf)
    assert mismatch.status_code == 403
    missing = client.post(
        "/api/ssl-analyzer/scans",
        json={"hostname": "ssl-test.example"},
        headers=csrf,
    )
    assert missing.status_code == 422
