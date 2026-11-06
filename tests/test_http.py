"""Cabeçalhos de segurança, CSRF, Host e validação de entrada."""

from fastapi.testclient import TestClient

from tests.conftest import EMAIL, PASSWORD, Mail


def test_security_headers_on_pages_and_api(client: TestClient) -> None:
    for path in ("/", "/api/me"):
        headers = client.get(path).headers
        csp = headers["content-security-policy"]
        assert "default-src 'none'" in csp
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp
        assert "frame-ancestors 'none'" in csp
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["strict-transport-security"].startswith("max-age=")


def test_api_responses_are_not_cached(client: TestClient) -> None:
    assert client.get("/api/me").headers["cache-control"] == "no-store"


def test_cross_origin_post_is_refused(client: TestClient, user: str) -> None:
    response = client.post(
        "/api/login",
        json={"email": EMAIL, "password": PASSWORD},
        headers={"Origin": "https://atacante.example"},
    )
    assert response.status_code == 403
    assert "set-cookie" not in response.headers


def test_same_origin_post_is_accepted(client: TestClient, user: str) -> None:
    response = client.post(
        "/api/login",
        json={"email": EMAIL, "password": PASSWORD},
        headers={"Origin": "https://testserver"},
    )
    assert response.status_code == 200


def test_unknown_host_is_refused(client: TestClient, outbox: list[Mail]) -> None:
    """Base do ataque de reset poisoning: um Host forjado nunca chega à aplicação."""
    response = client.post(
        "/api/password/forgot",
        json={"email": EMAIL},
        headers={"Host": "atacante.example"},
    )
    assert response.status_code == 400
    assert outbox == []


def test_form_encoded_body_is_refused(client: TestClient, user: str) -> None:
    """Formulários HTML entre origens não conseguem enviar JSON."""
    response = client.post("/api/login", data={"email": EMAIL, "password": PASSWORD})
    assert response.status_code == 422


def test_validation_error_does_not_echo_the_password(client: TestClient) -> None:
    secret = "minha-senha-secreta-123"
    response = client.post("/api/login", json={"email": "invalido", "password": secret})
    assert response.status_code == 422
    assert secret not in response.text


def test_unexpected_fields_are_refused(client: TestClient) -> None:
    response = client.post("/api/register", json={"email": EMAIL, "is_admin": True})
    assert response.status_code == 422


def test_oversized_password_is_refused_before_hashing(client: TestClient) -> None:
    response = client.post("/api/login", json={"email": EMAIL, "password": "x" * 100_000})
    assert response.status_code == 422


def test_injection_payload_is_treated_as_data(client: TestClient, user: str) -> None:
    response = client.post("/api/login", json={"email": EMAIL, "password": "' OR '1'='1' --"})
    assert response.status_code == 401
    assert client.get("/api/me").status_code == 401


def test_api_documentation_is_not_exposed(client: TestClient) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_frontend_has_no_inline_script_or_style(client: TestClient) -> None:
    html = client.get("/").text
    assert "<script src=" in html
    assert "<script>" not in html
    assert "<style" not in html
    assert " style=" not in html
