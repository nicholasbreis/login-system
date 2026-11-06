"""Rotas de autenticação.

Cadastro em duas etapas: primeiro o e-mail, depois a senha, definida pelo link recebido.
Só quem controla a caixa de entrada cria a conta, o que tem dois efeitos:
- não há enumeração: a resposta é igual para e-mail novo e já cadastrado;
- não há pre-hijacking: ninguém deixa uma conta pronta, com senha própria, no e-mail de outra pessoa.
"""

import logging
from contextlib import suppress
from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import mailer, security, throttle
from .config import get_settings
from .db import SessionLocal, get_db
from .models import AuthSession, EmailToken, Throttle, User
from .schemas import EmailRequest, LoginRequest, Message, TokenPasswordRequest, UserOut

settings = get_settings()
audit = logging.getLogger("app.audit")
router = APIRouter(prefix="/api")

# __Host- faz o navegador exigir Secure, Path=/ e ausência de Domain, o que impede
# subdomínios de sobrescrever o cookie. Só vale em HTTPS.
SESSION_COOKIE = "__Host-session" if settings.cookie_secure else "session"

PURPOSE_REGISTER = "register"
PURPOSE_RESET = "reset"

GENERIC_LOGIN_ERROR = "E-mail ou senha inválidos."
GENERIC_TOKEN_ERROR = "Link inválido ou expirado. Solicite um novo."
GENERIC_REGISTER_REPLY = "Se o e-mail puder ser cadastrado, enviaremos as instruções para ele."
GENERIC_FORGOT_REPLY = "Se houver uma conta com esse e-mail, enviaremos as instruções para ele."

Db = Annotated[Session, Depends(get_db)]


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "desconhecido"


def _audit(event: str, request: Request, email: str | None = None) -> None:
    # O e-mail vai como hash: permite correlacionar eventos sem expor dados pessoais.
    subject = security.hash_token(email)[:16] if email else "-"
    audit.info("event=%s ip=%s subject=%s", event, _client_ip(request), subject)


def _too_many(retry_after: int) -> HTTPException:
    return HTTPException(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "Muitas tentativas. Aguarde antes de tentar novamente.",
        headers={"Retry-After": str(retry_after)},
    )


def _rate_limited(request: Request, db: Session, action: str, email: str | None, ip_limit: int) -> bool:
    """Limita ações que enviam e-mail ou recebem tokens: 3 por hora por e-mail e `ip_limit` por IP."""
    rules = [throttle.rate_rule(f"{action}-ip", _client_ip(request), ip_limit, 3600)]
    if email:
        rules.append(throttle.rate_rule(f"{action}-mail", email, 3, 3600))
    return not throttle.allow(db, rules)


def _issue_email_token(db: Session, email: str, purpose: str, ttl_seconds: int) -> str:
    # Só o link mais recente vale: um pedido novo invalida os anteriores.
    db.execute(delete(EmailToken).where(EmailToken.email == email, EmailToken.purpose == purpose))
    token = security.new_token()
    db.add(
        EmailToken(
            token_hash=security.hash_token(token),
            email=email,
            purpose=purpose,
            expires_at=security.utcnow() + timedelta(seconds=ttl_seconds),
        )
    )
    db.commit()
    return token


def _link(path: str, token: str) -> str:
    # O token vai no fragmento (#): navegadores não o enviam ao servidor nem o incluem
    # em Referer, então ele não aparece em logs de acesso ou de proxies.
    # A base vem da configuração, nunca do Host da requisição (reset poisoning).
    return f"{settings.app_base_url}/#/{path}?token={token}"


def _peek_token(db: Session, token: str, purpose: str) -> str | None:
    """Valida sem consumir. Assim, uma senha recusada não invalida o link."""
    row = db.get(EmailToken, security.hash_token(token))
    if row is None or row.purpose != purpose or row.expires_at <= security.utcnow():
        return None
    return row.email


def _consume_token(db: Session, token: str, purpose: str) -> str | None:
    """Consumo atômico (DELETE ... RETURNING): só uma requisição concorrente vence.
    Não confirma a transação: quem chama grava o token junto com a alteração."""
    return db.scalar(
        delete(EmailToken)
        .where(
            EmailToken.token_hash == security.hash_token(token),
            EmailToken.purpose == purpose,
            EmailToken.expires_at > security.utcnow(),
        )
        .returning(EmailToken.email)
    )


def _hash_or_503(password: str) -> str:
    try:
        return security.hash_password(password)
    except security.HashCapacityError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Servidor ocupado. Tente novamente.") from exc


def _purge_expired(db: Session) -> None:
    now = security.utcnow()
    db.execute(delete(AuthSession).where(AuthSession.expires_at <= now))
    db.execute(delete(EmailToken).where(EmailToken.expires_at <= now))
    db.execute(
        delete(Throttle).where(
            Throttle.updated_at < now - timedelta(seconds=settings.login_lock_max_seconds * 2),
        )
    )


def current_session(
    db: Db,
    token: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> tuple[AuthSession, User]:
    unauthenticated = HTTPException(status.HTTP_401_UNAUTHORIZED, "Não autenticado.")
    if not token:
        raise unauthenticated

    found = db.execute(
        select(AuthSession, User)
        .join(User, AuthSession.user_id == User.id)
        .where(AuthSession.token_hash == security.hash_token(token))
    ).first()
    if found is None:
        raise unauthenticated

    session, user = found
    now = security.utcnow()
    idle_limit = session.last_seen_at + timedelta(seconds=settings.session_idle_seconds)
    if now >= session.expires_at or now >= idle_limit:
        db.delete(session)
        db.commit()
        raise unauthenticated

    # Atualiza no máximo uma vez por minuto para não escrever no banco a cada requisição.
    if now - session.last_seen_at > timedelta(seconds=60):
        session.last_seen_at = now
        db.commit()
    return session, user


# --- Cadastro ---------------------------------------------------------------


def _process_register(email: str) -> None:
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.email == email)):
            subject = "Tentativa de cadastro com o seu e-mail"
            body = (
                "Alguém tentou criar uma conta com este e-mail, mas ele já está cadastrado.\n\n"
                "Se foi você, faça login ou use a opção \"Esqueci minha senha\". "
                "Se não foi, ignore esta mensagem: nada mudou na sua conta."
            )
        else:
            token = _issue_email_token(db, email, PURPOSE_REGISTER, settings.register_token_seconds)
            subject = "Conclua o seu cadastro"
            body = (
                f"Para definir a sua senha e concluir o cadastro, acesse:\n\n"
                f"{_link('cadastro', token)}\n\n"
                f"O link vale por {settings.register_token_seconds // 60} minutos e funciona uma única vez. "
                "Se você não pediu este cadastro, ignore esta mensagem."
            )
    mailer.send(email, subject, body)


@router.post("/register", status_code=status.HTTP_202_ACCEPTED, response_model=Message)
def register(payload: EmailRequest, request: Request, background: BackgroundTasks, db: Db) -> Message:
    # Consulta ao banco e envio rodam depois da resposta. O tempo de resposta é o mesmo
    # para e-mail novo e já cadastrado, então não serve de oráculo de enumeração.
    if not _rate_limited(request, db, "register", payload.email, ip_limit=20):
        background.add_task(_process_register, payload.email)
    _audit("register_requested", request, payload.email)
    return Message(detail=GENERIC_REGISTER_REPLY)


@router.post("/register/complete", status_code=status.HTTP_201_CREATED, response_model=Message)
def complete_registration(payload: TokenPasswordRequest, request: Request, db: Db) -> Message:
    if _rate_limited(request, db, "complete", None, ip_limit=30):
        raise _too_many(3600)

    email = _peek_token(db, payload.token, PURPOSE_REGISTER)
    if email is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, GENERIC_TOKEN_ERROR)
    if problem := security.password_problem(payload.password, email):
        raise HTTPException(422, problem)
    db.commit()  # não mantém transação aberta durante o Argon2

    password_hash = _hash_or_503(payload.password)
    now = security.utcnow()
    if _consume_token(db, payload.token, PURPOSE_REGISTER) is None:
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, GENERIC_TOKEN_ERROR)
    db.add(User(email=email, password_hash=password_hash, created_at=now, password_changed_at=now))
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, GENERIC_TOKEN_ERROR) from exc

    _audit("register_completed", request, email)
    return Message(detail="Cadastro concluído. Você já pode fazer login.")


# --- Login e sessão ---------------------------------------------------------


def _notify_account_locked(email: str) -> None:
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.email == email)) is None:
            return
    mailer.send(
        email,
        "Tentativas de acesso bloqueadas na sua conta",
        "Detectamos muitas tentativas de login sem sucesso e bloqueamos novos acessos temporariamente.\n\n"
        "Se não foi você, a sua senha continua protegida. Para liberar o acesso agora, "
        "use a opção \"Esqueci minha senha\".",
    )


@router.post("/login", response_model=UserOut)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    background: BackgroundTasks,
    db: Db,
) -> User | JSONResponse:
    ip = _client_ip(request)
    reserved, retry_after = throttle.reserve(db, throttle.login_rules(payload.email, ip))
    if retry_after:
        _audit("login_blocked", request, payload.email)
        raise _too_many(retry_after)

    user = db.scalar(select(User).where(User.email == payload.email))
    db.commit()  # não mantém transação aberta durante o Argon2

    try:
        if user is None:
            security.burn_dummy_verification(payload.password)
            valid = False
        else:
            valid = security.verify_password(user.password_hash, payload.password)
    except security.HashCapacityError as exc:
        throttle.undo_reservation(db, reserved)
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Servidor ocupado. Tente novamente.") from exc

    if not valid:
        locked = throttle.record_failure(db, reserved)
        _audit("login_failed", request, payload.email)
        if any(rule.key == throttle.account_key(payload.email) for rule in locked):
            _audit("account_locked", request, payload.email)
            background.add_task(_notify_account_locked, payload.email)
        # Retorna em vez de levantar HTTPException, que descartaria as tarefas em segundo plano.
        return JSONResponse({"detail": GENERIC_LOGIN_ERROR}, status.HTTP_401_UNAUTHORIZED, background=background)

    # A senha foi aceita: o contador de IP+conta zera, os demais só devolvem a reserva.
    throttle.undo_reservation(db, reserved)
    throttle.clear_keys(db, [throttle.ip_account_key(ip, payload.email)])
    db.commit()

    # Hash com parâmetros antigos é atualizado de forma transparente. Só aqui temos a senha
    # em claro. Sem capacidade no momento, a atualização fica para o próximo login.
    if security.needs_rehash(user.password_hash):
        with suppress(security.HashCapacityError):
            user.password_hash = security.hash_password(payload.password)

    # Sessão sempre nova após autenticar: evita session fixation.
    token = security.new_token()
    now = security.utcnow()
    db.add(
        AuthSession(
            token_hash=security.hash_token(token),
            user_id=user.id,
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(seconds=settings.session_absolute_seconds),
        )
    )
    _purge_expired(db)
    db.commit()

    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=settings.session_absolute_seconds,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )
    _audit("login_succeeded", request, payload.email)
    return user


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Db,
    token: Annotated[str | None, Cookie(alias=SESSION_COOKIE)] = None,
) -> None:
    # A sessão é apagada no servidor: um cookie copiado deixa de funcionar na hora.
    if token:
        db.execute(delete(AuthSession).where(AuthSession.token_hash == security.hash_token(token)))
        db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True, samesite="strict")
    _audit("logout", request)


@router.get("/me", response_model=UserOut)
def me(current: Annotated[tuple[AuthSession, User], Depends(current_session)]) -> User:
    return current[1]


# --- Recuperação de senha ---------------------------------------------------


def _process_forgot(email: str) -> None:
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.email == email)) is None:
            return
        token = _issue_email_token(db, email, PURPOSE_RESET, settings.reset_token_seconds)
    mailer.send(
        email,
        "Redefinição de senha",
        f"Para definir uma nova senha, acesse:\n\n{_link('redefinir', token)}\n\n"
        f"O link vale por {settings.reset_token_seconds // 60} minutos e funciona uma única vez. "
        "Se você não pediu a redefinição, ignore esta mensagem: a sua senha continua a mesma.",
    )


@router.post("/password/forgot", status_code=status.HTTP_202_ACCEPTED, response_model=Message)
def forgot_password(payload: EmailRequest, request: Request, background: BackgroundTasks, db: Db) -> Message:
    if not _rate_limited(request, db, "forgot", payload.email, ip_limit=20):
        background.add_task(_process_forgot, payload.email)
    _audit("reset_requested", request, payload.email)
    return Message(detail=GENERIC_FORGOT_REPLY)


@router.post("/password/reset", status_code=status.HTTP_200_OK, response_model=Message)
def reset_password(
    payload: TokenPasswordRequest,
    request: Request,
    background: BackgroundTasks,
    db: Db,
) -> Message:
    if _rate_limited(request, db, "reset", None, ip_limit=30):
        raise _too_many(3600)

    email = _peek_token(db, payload.token, PURPOSE_RESET)
    if email is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, GENERIC_TOKEN_ERROR)
    if problem := security.password_problem(payload.password, email):
        raise HTTPException(422, problem)
    db.commit()  # não mantém transação aberta durante o Argon2

    password_hash = _hash_or_503(payload.password)
    now = security.utcnow()
    if _consume_token(db, payload.token, PURPOSE_RESET) is None:
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, GENERIC_TOKEN_ERROR)

    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        db.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, GENERIC_TOKEN_ERROR)
    user.password_hash = password_hash
    user.password_changed_at = now
    # Encerra todas as sessões: se havia um invasor logado, ele perde o acesso.
    db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
    # Quem provou controlar o e-mail não fica preso a um bloqueio causado por um atacante.
    throttle.clear_keys(
        db,
        [throttle.account_key(email), throttle.ip_account_key(_client_ip(request), email)],
    )
    db.commit()

    background.add_task(
        mailer.send,
        email,
        "A sua senha foi alterada",
        "A senha da sua conta acabou de ser alterada e todas as sessões foram encerradas.\n\n"
        "Se não foi você, use imediatamente a opção \"Esqueci minha senha\".",
    )
    _audit("reset_completed", request, email)
    return Message(detail="Senha alterada. Faça login com a nova senha.")
