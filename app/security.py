"""Primitivos: hash de senha, tokens aleatórios e política de senha."""

import hashlib
import secrets
import threading
import unicodedata
from datetime import UTC, datetime

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import get_settings

PASSWORD_MIN_LENGTH = 12
# Limite superior: evita gastar CPU e memória com entradas gigantes.
PASSWORD_MAX_LENGTH = 128

_settings = get_settings()
_hasher = PasswordHasher(
    time_cost=_settings.argon2_time_cost,
    memory_cost=_settings.argon2_memory_kib,
    parallelism=_settings.argon2_parallelism,
)
_hash_slots = threading.BoundedSemaphore(_settings.argon2_max_concurrency)
_HASH_SLOT_TIMEOUT_SECONDS = 15

# Verificado quando o e-mail não existe, para o login levar o mesmo tempo nos dois
# casos e o tempo de resposta não revelar quais contas existem.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(32))

_COMMON_PASSWORDS = frozenset(
    {
        "123456789012",
        "1234567890123",
        "12345678901234",
        "abcdefghijkl",
        "abc123456789",
        "qwertyuiop12",
        "qwertyuiop123",
        "qwerty123456",
        "1q2w3e4r5t6y",
        "1qaz2wsx3edc",
        "password1234",
        "password12345",
        "passwordpassword",
        "senha1234567",
        "senhasenha12",
        "senhasenhasenha",
        "minhasenha123",
        "minhasenha1234",
        "administrador",
        "administrator",
        "admin1234567",
        "iloveyou1234",
        "brasil123456",
        "changeme1234",
        "welcome12345",
        "letmein12345",
    }
)


class HashCapacityError(Exception):
    """Muitos hashes em andamento; o servidor responde 503 em vez de acumular carga."""


class _HashSlot:
    def __enter__(self) -> None:
        if not _hash_slots.acquire(timeout=_HASH_SLOT_TIMEOUT_SECONDS):
            raise HashCapacityError

    def __exit__(self, *_exc: object) -> None:
        _hash_slots.release()


def utcnow() -> datetime:
    return datetime.now(UTC)


def _normalize_password(password: str) -> str:
    # NFKC: a mesma senha digitada em teclados diferentes gera os mesmos bytes.
    return unicodedata.normalize("NFKC", password)


def hash_password(password: str) -> str:
    with _HashSlot():
        return _hasher.hash(_normalize_password(password))


def verify_password(password_hash: str, password: str) -> bool:
    with _HashSlot():
        try:
            return _hasher.verify(password_hash, _normalize_password(password))
        except (VerificationError, InvalidHashError):
            return False


def burn_dummy_verification(password: str) -> None:
    verify_password(_DUMMY_HASH, password)


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def new_token() -> str:
    """Token opaco com 256 bits de entropia, vindo do CSPRNG do sistema."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    # SHA-256 sem sal é adequado aqui: o token já tem 256 bits de entropia, então não
    # há dicionário possível. O hash garante que um vazamento do banco não entregue
    # sessões nem links válidos.
    return hashlib.sha256(token.encode()).hexdigest()


def password_problem(password: str, email: str) -> str | None:
    """Retorna o motivo da recusa ou None. Segue a NIST SP 800-63B: prioriza o
    tamanho e recusa senhas previsíveis, sem exigir composição de caracteres."""
    normalized = _normalize_password(password)
    if len(normalized) < PASSWORD_MIN_LENGTH:
        return f"A senha deve ter pelo menos {PASSWORD_MIN_LENGTH} caracteres."
    if len(normalized) > PASSWORD_MAX_LENGTH:
        return f"A senha deve ter no máximo {PASSWORD_MAX_LENGTH} caracteres."

    lowered = normalized.casefold()
    if lowered in _COMMON_PASSWORDS or len(set(lowered)) < 5:
        return "Essa senha é muito comum ou previsível. Escolha outra."

    local_part = email.split("@", 1)[0].casefold()
    if lowered == email.casefold() or (len(local_part) >= 4 and local_part in lowered):
        return "A senha não pode conter o seu e-mail."
    return None
