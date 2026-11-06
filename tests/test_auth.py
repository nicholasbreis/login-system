"""Cadastro, armazenamento de senha, login, sessão e recuperação de senha."""

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from app import auth, security
from tests.conftest import EMAIL, PASSWORD, Mail, execute, make_client, scalar

NEW_PASSWORD = "outra-frase-bem-comprida-aqui"


def login(client: TestClient, password: str = PASSWORD, email: str = EMAIL):
    return client.post("/api/login", json={"email": email, "password": password})


# --- Cadastro ---------------------------------------------------------------


def test_register_reply_does_not_reveal_whether_the_email_exists(
    client: TestClient, user: str, outbox: list[Mail]
) -> None:
    existing = client.post("/api/register", json={"email": user})
    new = client.post("/api/register", json={"email": "novo@empresa.com.br"})

    assert (existing.status_code, existing.json()) == (new.status_code, new.json())
    by_recipient = {mail.to: mail for mail in outbox}
    assert "#/cadastro?token=" in by_recipient["novo@empresa.com.br"].body
    assert "token=" not in by_recipient[user].body


def test_account_only_exists_after_the_emailed_link_is_used(client: TestClient, outbox: list[Mail]) -> None:
    client.post("/api/register", json={"email": EMAIL})
    assert scalar("SELECT count(*) FROM users") == 0

    client.post("/api/register/complete", json={"token": outbox[0].token, "password": PASSWORD})
    assert scalar("SELECT email FROM users") == EMAIL


def test_email_is_normalized(client: TestClient, outbox: list[Mail]) -> None:
    client.post("/api/register", json={"email": "  Maria@Empresa.COM.br "})
    assert outbox[0].to == EMAIL


@pytest.mark.parametrize(
    "password",
    [
        "curta",
        "x" * 129,
        "aaaaaaaaaaaaaaaa",
        "123456789012",
        "PASSWORD1234",
        "maria-e-a-senha-dela",
        EMAIL,
    ],
)
def test_weak_passwords_are_rejected_without_burning_the_link(
    client: TestClient, outbox: list[Mail], password: str
) -> None:
    client.post("/api/register", json={"email": EMAIL})
    token = outbox[0].token

    response = client.post("/api/register/complete", json={"token": token, "password": password})
    assert response.status_code == 422
    assert scalar("SELECT count(*) FROM users") == 0

    response = client.post("/api/register/complete", json={"token": token, "password": PASSWORD})
    assert response.status_code == 201


def test_registration_link_works_only_once(client: TestClient, outbox: list[Mail]) -> None:
    client.post("/api/register", json={"email": EMAIL})
    token = outbox[0].token
    assert client.post("/api/register/complete", json={"token": token, "password": PASSWORD}).status_code == 201
    assert client.post("/api/register/complete", json={"token": token, "password": NEW_PASSWORD}).status_code == 400


def test_new_request_invalidates_previous_link(client: TestClient, outbox: list[Mail]) -> None:
    client.post("/api/register", json={"email": EMAIL})
    client.post("/api/register", json={"email": EMAIL})
    first, second = outbox[0].token, outbox[1].token

    assert client.post("/api/register/complete", json={"token": first, "password": PASSWORD}).status_code == 400
    assert client.post("/api/register/complete", json={"token": second, "password": PASSWORD}).status_code == 201


def test_token_of_one_purpose_is_not_accepted_for_the_other(client: TestClient, outbox: list[Mail]) -> None:
    client.post("/api/register", json={"email": EMAIL})
    response = client.post("/api/password/reset", json={"token": outbox[0].token, "password": PASSWORD})
    assert response.status_code == 400


def test_register_is_rate_limited_per_email_without_changing_the_reply(
    client: TestClient, outbox: list[Mail]
) -> None:
    replies = [client.post("/api/register", json={"email": EMAIL}) for _ in range(6)]
    assert {reply.status_code for reply in replies} == {202}
    assert len(outbox) == 3


# --- Armazenamento ----------------------------------------------------------


def test_password_is_stored_as_argon2id_with_unique_salt(client: TestClient, outbox: list[Mail]) -> None:
    for email in ("a.user@empresa.com.br", "b.user@empresa.com.br"):
        client.post("/api/register", json={"email": email})
        client.post("/api/register/complete", json={"token": outbox.pop().token, "password": PASSWORD})

    hash_a = scalar("SELECT password_hash FROM users WHERE email = 'a.user@empresa.com.br'")
    hash_b = scalar("SELECT password_hash FROM users WHERE email = 'b.user@empresa.com.br'")
    assert hash_a.startswith("$argon2id$")
    assert PASSWORD not in hash_a
    assert hash_a != hash_b


def test_tokens_are_not_stored_in_clear(client: TestClient, outbox: list[Mail]) -> None:
    client.post("/api/register", json={"email": EMAIL})
    token = outbox[0].token
    assert scalar("SELECT token_hash FROM email_tokens") == security.hash_token(token)

    client.post("/api/register/complete", json={"token": token, "password": PASSWORD})
    login(client)
    assert scalar("SELECT token_hash FROM sessions") == security.hash_token(client.cookies[auth.SESSION_COOKIE])


def test_outdated_hash_is_upgraded_on_login(client: TestClient, user: str) -> None:
    weak = PasswordHasher(time_cost=1, memory_cost=512, parallelism=1).hash(PASSWORD)
    execute("UPDATE users SET password_hash = :hash", hash=weak)

    assert login(client).status_code == 200
    stored = scalar("SELECT password_hash FROM users")
    assert stored != weak
    assert security.verify_password(stored, PASSWORD)
    assert not security.needs_rehash(stored)


# --- Login e sessão ---------------------------------------------------------


def test_login_success_sets_hardened_cookie(client: TestClient, user: str) -> None:
    response = login(client)
    assert response.status_code == 200
    assert response.json()["email"] == user
    assert "password" not in response.text

    cookie = response.headers["set-cookie"].lower()
    assert cookie.startswith("__host-session=")
    for attribute in ("httponly", "secure", "samesite=strict", "path=/"):
        assert attribute in cookie
    assert "domain=" not in cookie

    assert client.get("/api/me").json()["email"] == user


def test_login_errors_are_identical_for_wrong_password_and_unknown_email(client: TestClient, user: str) -> None:
    wrong_password = login(client, password="senha-errada-mas-comprida")
    unknown_email = login(client, email="ninguem@empresa.com.br")
    assert wrong_password.status_code == unknown_email.status_code == 401
    assert wrong_password.json() == unknown_email.json()


def test_unknown_email_still_runs_a_password_verification(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    monkeypatch.setattr(security, "burn_dummy_verification", calls.append)
    login(client, email="ninguem@empresa.com.br")
    assert calls == [PASSWORD]


def test_me_requires_authentication(client: TestClient) -> None:
    assert client.get("/api/me").status_code == 401


def test_forged_cookie_is_rejected(client: TestClient, user: str) -> None:
    client.cookies.set(auth.SESSION_COOKIE, security.new_token())
    assert client.get("/api/me").status_code == 401


def test_each_login_creates_a_new_session_token(client: TestClient, user: str) -> None:
    login(client)
    first = client.cookies[auth.SESSION_COOKIE]
    client.cookies.clear()
    login(client)
    assert client.cookies[auth.SESSION_COOKIE] != first


def test_logout_revokes_the_session_on_the_server(client: TestClient, user: str) -> None:
    login(client)
    stolen = client.cookies[auth.SESSION_COOKIE]

    assert client.post("/api/logout").status_code == 204
    assert scalar("SELECT count(*) FROM sessions") == 0

    client.cookies.set(auth.SESSION_COOKIE, stolen)
    assert client.get("/api/me").status_code == 401


def test_session_expires_when_idle(client: TestClient, user: str) -> None:
    login(client)
    execute("UPDATE sessions SET last_seen_at = now() - interval '31 minutes'")
    assert client.get("/api/me").status_code == 401
    assert scalar("SELECT count(*) FROM sessions") == 0


def test_session_has_absolute_expiration_even_when_active(client: TestClient, user: str) -> None:
    login(client)
    execute("UPDATE sessions SET expires_at = now() - interval '1 second'")
    assert client.get("/api/me").status_code == 401


def test_activity_extends_the_idle_window(client: TestClient, user: str) -> None:
    login(client)
    execute("UPDATE sessions SET last_seen_at = now() - interval '20 minutes'")
    assert client.get("/api/me").status_code == 200
    assert scalar("SELECT now() - last_seen_at < interval '1 minute' FROM sessions") is True


# --- Recuperação de senha ---------------------------------------------------


def test_forgot_reply_does_not_reveal_whether_the_email_exists(
    client: TestClient, user: str, outbox: list[Mail]
) -> None:
    existing = client.post("/api/password/forgot", json={"email": user})
    unknown = client.post("/api/password/forgot", json={"email": "ninguem@empresa.com.br"})

    assert (existing.status_code, existing.json()) == (unknown.status_code, unknown.json())
    assert [mail.to for mail in outbox] == [user]


def request_reset(client: TestClient, outbox: list[Mail]) -> str:
    client.post("/api/password/forgot", json={"email": EMAIL})
    return outbox.pop().token


def test_reset_changes_password(client: TestClient, user: str, outbox: list[Mail]) -> None:
    token = request_reset(client, outbox)
    assert client.post("/api/password/reset", json={"token": token, "password": NEW_PASSWORD}).status_code == 200

    assert login(client).status_code == 401
    assert login(client, password=NEW_PASSWORD).status_code == 200


def test_reset_link_is_single_use(client: TestClient, user: str, outbox: list[Mail]) -> None:
    token = request_reset(client, outbox)
    client.post("/api/password/reset", json={"token": token, "password": NEW_PASSWORD})
    response = client.post("/api/password/reset", json={"token": token, "password": PASSWORD})
    assert response.status_code == 400


def test_reset_link_expires(client: TestClient, user: str, outbox: list[Mail]) -> None:
    token = request_reset(client, outbox)
    execute("UPDATE email_tokens SET expires_at = now() - interval '1 second'")
    response = client.post("/api/password/reset", json={"token": token, "password": NEW_PASSWORD})
    assert response.status_code == 400
    assert login(client).status_code == 200


def test_reset_rejects_weak_password_and_keeps_the_link(client: TestClient, user: str, outbox: list[Mail]) -> None:
    token = request_reset(client, outbox)
    assert client.post("/api/password/reset", json={"token": token, "password": "curta"}).status_code == 422
    assert client.post("/api/password/reset", json={"token": token, "password": NEW_PASSWORD}).status_code == 200


def test_reset_revokes_all_sessions_and_notifies_the_owner(
    client: TestClient, user: str, outbox: list[Mail]
) -> None:
    attacker = make_client("203.0.113.5")
    assert login(attacker).status_code == 200

    token = request_reset(client, outbox)
    client.post("/api/password/reset", json={"token": token, "password": NEW_PASSWORD})

    assert attacker.get("/api/me").status_code == 401
    assert outbox[-1].to == user
    assert "alterada" in outbox[-1].subject


def test_reset_link_uses_the_configured_origin(client: TestClient, user: str, outbox: list[Mail]) -> None:
    client.post("/api/password/forgot", json={"email": user})
    assert outbox[0].body.count("https://testserver/#/redefinir?token=") == 1
