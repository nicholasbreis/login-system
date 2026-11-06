import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .auth import router
from .config import get_settings
from .db import engine
from .models import Base

settings = get_settings()
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SECURITY_HEADERS = {
    # Sem scripts inline nem origens externas: um XSS injetado não executa.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    Base.metadata.create_all(engine)
    yield


# Sem /docs nem /openapi.json: a documentação da API está no README.
app = FastAPI(title="Login Seguro", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def security_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    # Defesa contra CSRF, somada ao SameSite=Strict do cookie: navegadores sempre enviam
    # Origin em POST entre origens. Ausência de Origin indica cliente fora do navegador,
    # que não carrega os cookies da vítima.
    origin = request.headers.get("origin")
    if request.method in STATE_CHANGING_METHODS and origin is not None and origin != settings.app_origin:
        response: Response = JSONResponse({"detail": "Origem não permitida."}, status_code=403)
    else:
        response = await call_next(request)

    response.headers.update(SECURITY_HEADERS)
    if settings.cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# Adicionado por último, é o middleware mais externo: rejeita Host desconhecido antes de tudo.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts_list)


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    # A resposta padrão do FastAPI devolve os dados recebidos, o que incluiria a senha.
    return JSONResponse({"detail": "Dados inválidos. Verifique os campos."}, status_code=422)


@app.get("/healthz", include_in_schema=False)
def healthz() -> dict[str, str]:
    return {"status": "ok"}


app.include_router(router)
app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
