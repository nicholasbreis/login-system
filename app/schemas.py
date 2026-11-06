from datetime import datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, EmailStr, Field


def _normalize_email(value: str) -> str:
    return value.strip().lower()


Email = Annotated[EmailStr, AfterValidator(_normalize_email)]
# Limite generoso no transporte (4 bytes/caractere): a política de tamanho é aplicada
# depois, em security.password_problem, com mensagem clara para o usuário.
Password = Annotated[str, Field(min_length=1, max_length=512)]
Token = Annotated[str, Field(min_length=20, max_length=128)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EmailRequest(_Strict):
    email: Email


class LoginRequest(_Strict):
    email: Email
    password: Password


class TokenPasswordRequest(_Strict):
    token: Token
    password: Password


class UserOut(BaseModel):
    email: str
    created_at: datetime


class Message(BaseModel):
    detail: str
