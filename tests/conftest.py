import re
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import mailer
from app.db import SessionLocal, engine
from app.main import app
from app.models import Base

PASSWORD = "cavalo-bateria-grampo-correto"
EMAIL = "maria@empresa.com.br"
TOKEN_RE = re.compile(r"#/(?:cadastro|redefinir)\?token=([\w-]+)")


@dataclass
class Mail:
    to: str
    subject: str
    body: str

    @property
    def token(self) -> str:
        match = TOKEN_RE.search(self.body)
        assert match, f"e-mail sem token: {self.body}"
        return match.group(1)


@pytest.fixture(autouse=True)
def clean_database() -> Iterator[None]:
    Base.metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(text("TRUNCATE users, sessions, email_tokens, throttles CASCADE"))
    yield


@pytest.fixture
def outbox(monkeypatch: pytest.MonkeyPatch) -> list[Mail]:
    sent: list[Mail] = []
    monkeypatch.setattr(mailer, "send", lambda to, subject, body: sent.append(Mail(to, subject, body)))
    return sent


def make_client(ip: str = "198.51.100.10") -> TestClient:
    return TestClient(app, base_url="https://testserver", client=(ip, 50000))


@pytest.fixture
def client(outbox: list[Mail]) -> TestClient:
    return make_client()


@pytest.fixture
def user(client: TestClient, outbox: list[Mail]) -> str:
    """Conta já cadastrada; a caixa de saída começa vazia."""
    assert client.post("/api/register", json={"email": EMAIL}).status_code == 202
    token = outbox.pop().token
    response = client.post("/api/register/complete", json={"token": token, "password": PASSWORD})
    assert response.status_code == 201
    return EMAIL


def scalar(sql: str, **params: object) -> object:
    with SessionLocal() as db:
        return db.scalar(text(sql), params)


def execute(sql: str, **params: object) -> None:
    with SessionLocal() as db:
        db.execute(text(sql), params)
        db.commit()
