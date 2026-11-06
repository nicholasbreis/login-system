"""Controle de tentativas, persistido no PostgreSQL.

A tentativa é reservada (contador incrementado de forma atômica e confirmada) ANTES
de verificar a senha. Com isso, requisições em paralelo não conseguem passar do
limite: se a contagem fosse feita só depois da falha, um atacante poderia disparar
centenas de palpites simultâneos enquanto o primeiro Argon2 ainda estivesse rodando.
"""

import hashlib
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from .config import get_settings
from .models import Throttle
from .security import utcnow

settings = get_settings()

_RESERVE_SQL = text(
    """
    INSERT INTO throttles (key, failures, lock_count, locked_until, updated_at)
    VALUES (:key, 1, 0, NULL, :now)
    ON CONFLICT (key) DO UPDATE SET
        failures = CASE
            WHEN throttles.locked_until > :now THEN throttles.failures + 1
            WHEN throttles.locked_until <= :now OR throttles.updated_at < :cutoff THEN 1
            ELSE throttles.failures + 1
        END,
        lock_count = CASE
            WHEN GREATEST(throttles.updated_at, COALESCE(throttles.locked_until, throttles.updated_at)) < :cutoff
                THEN 0
            ELSE throttles.lock_count
        END,
        -- Bloqueio ainda ativo (aplicado por requisição concorrente) nunca é apagado aqui.
        locked_until = CASE WHEN throttles.locked_until > :now THEN throttles.locked_until END,
        updated_at = :now
    RETURNING failures, lock_count
    """
)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@dataclass(frozen=True)
class Rule:
    key: str
    limit: int
    lock_base_seconds: int
    lock_max_seconds: int
    reset_seconds: int


@dataclass(frozen=True)
class Reserved:
    rule: Rule
    failures: int
    lock_count: int


def account_key(email: str) -> str:
    return f"acct:{_digest(email)}"


def ip_account_key(ip: str, email: str) -> str:
    return f"ipac:{_digest(f'{ip}|{email}')}"


def ip_key(ip: str) -> str:
    return f"ip:{_digest(ip)}"


def login_rules(email: str, ip: str) -> list[Rule]:
    """As chaves derivam do e-mail digitado, exista a conta ou não. Assim, um e-mail
    inexistente é bloqueado do mesmo jeito e o bloqueio não revela quais contas existem."""

    def rule(key: str, limit: int) -> Rule:
        return Rule(
            key,
            limit,
            settings.login_lock_base_seconds,
            settings.login_lock_max_seconds,
            settings.login_counter_reset_seconds,
        )

    return [
        # Interrompe o ataque a uma conta sem afetar o dono legítimo em outro IP.
        rule(ip_account_key(ip, email), settings.login_max_per_ip_account),
        # Teto global da conta contra ataques distribuídos (botnet).
        rule(account_key(email), settings.login_max_per_account),
        # Teto do IP contra password spraying (uma senha testada em muitas contas).
        rule(ip_key(ip), settings.login_max_per_ip),
    ]


def rate_rule(scope: str, value: str, limit: int, window_seconds: int) -> Rule:
    return Rule(f"{scope}:{_digest(value)}", limit, window_seconds, window_seconds, window_seconds)


def reserve(db: Session, rules: list[Rule]) -> tuple[list[Reserved], int]:
    """Retorna (reservas, 0) se a tentativa pode prosseguir ou ([], segundos de espera)."""
    now = utcnow()
    keys = [rule.key for rule in rules]
    lock_end = db.scalar(
        select(Throttle.locked_until)
        .where(Throttle.key.in_(keys), Throttle.locked_until > now)
        .order_by(Throttle.locked_until.desc())
        .limit(1)
    )
    if lock_end is not None:
        db.rollback()
        return [], max(1, int((lock_end - now).total_seconds()) + 1)

    reserved: list[Reserved] = []
    # Ordem fixa das chaves: evita deadlock entre transações concorrentes.
    for rule in sorted(rules, key=lambda r: r.key):
        row = db.execute(
            _RESERVE_SQL,
            {"key": rule.key, "now": now, "cutoff": now - timedelta(seconds=rule.reset_seconds)},
        ).one()
        if row.failures > rule.limit:
            # Corrida com outra requisição que ainda não terminou: desfaz tudo e nega.
            db.rollback()
            return [], 1
        reserved.append(Reserved(rule, row.failures, row.lock_count))
    db.commit()
    return reserved, 0


def record_failure(db: Session, reserved: list[Reserved]) -> list[Rule]:
    """Confirma a falha: aplica bloqueio com backoff exponencial onde o limite foi
    atingido e retorna as regras que acabaram de bloquear."""
    now = utcnow()
    locked: list[Rule] = []
    for item in reserved:
        if item.failures < item.rule.limit:
            continue
        seconds = min(
            item.rule.lock_base_seconds * 2**item.lock_count,
            item.rule.lock_max_seconds,
        )
        lock = db.get(Throttle, item.rule.key, with_for_update=True, populate_existing=True)
        if lock is not None:
            lock.locked_until = now + timedelta(seconds=seconds)
            lock.lock_count = item.lock_count + 1
            lock.updated_at = now
            locked.append(item.rule)
    db.commit()
    return locked


def undo_reservation(db: Session, reserved: list[Reserved]) -> None:
    """Devolve a reserva de uma tentativa que não falhou. Decrementa em vez de zerar:
    logins bem-sucedidos na própria conta não limpam o contador do IP, o que permitiria
    intercalar logins válidos para atacar outras contas sem nunca atingir o limite."""
    for item in sorted(reserved, key=lambda r: r.rule.key):
        lock = db.get(Throttle, item.rule.key, with_for_update=True, populate_existing=True)
        if lock is not None:
            lock.failures = max(lock.failures - 1, 0)
    db.commit()


def allow(db: Session, rules: list[Rule]) -> bool:
    """Limite de taxa simples: toda chamada conta como tentativa."""
    reserved, retry_after = reserve(db, rules)
    if retry_after:
        return False
    record_failure(db, reserved)
    return True


def clear_keys(db: Session, keys: list[str]) -> None:
    db.execute(delete(Throttle).where(Throttle.key.in_(keys)))
