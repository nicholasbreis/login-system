"""Configuração lida do ambiente. Nenhum segredo tem valor padrão no código."""

from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import PostgresDsn
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    database_url: PostgresDsn
    # Origem pública da aplicação. Os links enviados por e-mail e a verificação
    # de Origin usam este valor, nunca o cabeçalho Host da requisição.
    app_base_url: str
    allowed_hosts: str = "localhost"

    cookie_secure: bool = True

    smtp_host: str
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True
    mail_from: str = "Login Seguro <no-reply@localhost>"

    # Parâmetros do Argon2id (padrão: perfil "low memory" da RFC 9106).
    argon2_time_cost: int = 3
    argon2_memory_kib: int = 65536
    argon2_parallelism: int = 4
    # Limita hashes simultâneos para que o custo do Argon2 não vire vetor de DoS:
    # o pior caso de memória é argon2_max_concurrency × argon2_memory_kib.
    argon2_max_concurrency: int = 4

    # Controle de tentativas de login (falhas antes do bloqueio, por escopo).
    login_max_per_ip_account: int = 5
    login_max_per_account: int = 20
    login_max_per_ip: int = 100
    login_lock_base_seconds: int = 15 * 60
    login_lock_max_seconds: int = 24 * 60 * 60
    # Sem atividade por este período, o contador e o histórico de bloqueios zeram.
    login_counter_reset_seconds: int = 60 * 60

    session_idle_seconds: int = 30 * 60
    session_absolute_seconds: int = 8 * 60 * 60

    register_token_seconds: int = 60 * 60
    reset_token_seconds: int = 30 * 60

    @property
    def allowed_hosts_list(self) -> list[str]:
        return [host.strip() for host in self.allowed_hosts.split(",") if host.strip()]

    @property
    def app_origin(self) -> str:
        parts = urlsplit(self.app_base_url)
        return f"{parts.scheme}://{parts.netloc}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
