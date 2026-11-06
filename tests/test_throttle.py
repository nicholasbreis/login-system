"""Controle de tentativas de acesso."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from app import security, throttle
from tests.conftest import EMAIL, PASSWORD, Mail, execute, make_client, scalar

WRONG = "senha-errada-mas-comprida"
UNKNOWN = "ninguem@empresa.com.br"


def login(client: TestClient, password: str = WRONG, email: str = EMAIL):
    return client.post("/api/login", json={"email": email, "password": password})


def fail(client: TestClient, times: int, email: str = EMAIL) -> None:
    for _ in range(times):
        assert login(client, email=email).status_code == 401


def test_fifth_failure_locks_and_even_the_correct_password_is_refused(client: TestClient, user: str) -> None:
    fail(client, 5)

    response = login(client, password=PASSWORD)
    assert response.status_code == 429
    assert 0 < int(response.headers["retry-after"]) <= 15 * 60 + 1


def test_blocked_attempts_do_not_run_argon2(
    client: TestClient, user: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    fail(client, 5)
    calls: list[str] = []
    monkeypatch.setattr(security, "verify_password", lambda *args: calls.append("verify"))
    login(client)
    assert calls == []


def test_lock_expires(client: TestClient, user: str) -> None:
    fail(client, 5)
    execute("UPDATE throttles SET locked_until = now() - interval '1 second' WHERE locked_until IS NOT NULL")
    assert login(client, password=PASSWORD).status_code == 200


def test_lock_duration_grows_exponentially(client: TestClient, user: str) -> None:
    fail(client, 5)
    first = int(login(client).headers["retry-after"])

    execute("UPDATE throttles SET locked_until = now() - interval '1 second' WHERE locked_until IS NOT NULL")
    fail(client, 5)
    second = int(login(client).headers["retry-after"])

    assert first <= 15 * 60 + 1
    assert 29 * 60 < second <= 30 * 60 + 1


def test_lock_history_is_forgotten_after_a_quiet_period(client: TestClient, user: str) -> None:
    fail(client, 5)
    execute("UPDATE throttles SET locked_until = now() - interval '2 hours', updated_at = now() - interval '2 hours'")
    fail(client, 5)
    assert int(login(client).headers["retry-after"]) <= 15 * 60 + 1


def test_unknown_email_locks_the_same_way(client: TestClient, user: str) -> None:
    fail(client, 5, email=UNKNOWN)
    response = login(client, email=UNKNOWN)
    assert response.status_code == 429
    assert "retry-after" in response.headers


def test_owner_on_another_ip_is_not_affected_by_the_attacker_lock(user: str, outbox: list[Mail]) -> None:
    attacker, owner = make_client("203.0.113.5"), make_client("198.51.100.7")
    fail(attacker, 5)

    assert login(attacker, password=PASSWORD).status_code == 429
    assert login(owner, password=PASSWORD).status_code == 200


def test_distributed_attack_hits_the_account_cap_and_alerts_the_owner(user: str, outbox: list[Mail]) -> None:
    for i in range(20):
        assert login(make_client(f"203.0.113.{i + 1}")).status_code == 401

    assert login(make_client("198.51.100.200"), password=PASSWORD).status_code == 429
    assert [mail.to for mail in outbox] == [user]
    assert "bloqueadas" in outbox[0].subject


def test_lock_alert_is_not_sent_for_unknown_email(outbox: list[Mail]) -> None:
    for i in range(20):
        login(make_client(f"203.0.113.{i + 1}"), email=UNKNOWN)
    assert outbox == []


def test_password_spraying_hits_the_ip_cap(client: TestClient) -> None:
    for i in range(100):
        assert login(client, email=f"pessoa{i}@empresa.com.br").status_code == 401
    assert login(client, email="outra@empresa.com.br").status_code == 429


def test_valid_login_resets_only_the_ip_account_counter(client: TestClient, user: str) -> None:
    fail(client, 4)
    assert login(client, password=PASSWORD).status_code == 200
    client.cookies.clear()

    assert scalar("SELECT failures FROM throttles WHERE key = :k", k=throttle.ip_key("198.51.100.10")) == 4
    assert scalar("SELECT failures FROM throttles WHERE key = :k", k=throttle.account_key(EMAIL)) == 4
    assert scalar("SELECT count(*) FROM throttles WHERE key = :k", k=throttle.ip_account_key("198.51.100.10", EMAIL)) == 0

    fail(client, 4)
    assert login(client).status_code == 401


def test_own_valid_logins_do_not_clear_the_ip_counter(client: TestClient, user: str, outbox: list[Mail]) -> None:
    """Quem tem uma conta válida não pode intercalar logins para nunca atingir o teto do IP."""
    for i in range(99):
        assert login(client, email=f"pessoa{i}@empresa.com.br").status_code == 401
    assert login(client, password=PASSWORD).status_code == 200
    client.cookies.clear()

    assert login(client, email="alvo1@empresa.com.br").status_code == 401
    assert login(client, email="alvo2@empresa.com.br").status_code == 429


def test_password_reset_releases_the_account_lock(client: TestClient, user: str, outbox: list[Mail]) -> None:
    fail(client, 5)
    assert login(client, password=PASSWORD).status_code == 429

    client.post("/api/password/forgot", json={"email": user})
    token = outbox.pop().token
    new_password = "outra-frase-bem-comprida-aqui"
    assert client.post("/api/password/reset", json={"token": token, "password": new_password}).status_code == 200

    assert login(client, password=new_password).status_code == 200


def test_parallel_requests_cannot_exceed_the_limit(user: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Sem a reserva atômica, todas as requisições simultâneas chegariam ao Argon2."""
    verified: list[int] = []
    original = security.verify_password

    def counting_verify(password_hash: str, password: str) -> bool:
        verified.append(1)
        return original(password_hash, password)

    monkeypatch.setattr(security, "verify_password", counting_verify)

    def attempt(_: int) -> int:
        return login(make_client("203.0.113.9")).status_code

    with ThreadPoolExecutor(max_workers=16) as pool:
        statuses = list(pool.map(attempt, range(40)))

    assert len(verified) <= 5
    assert statuses.count(401) == len(verified)
    assert statuses.count(429) == 40 - len(verified)
