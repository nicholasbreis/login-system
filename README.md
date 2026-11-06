# Sistema de Login Seguro

Sistema de autenticação com cadastro, login, controle de tentativas e recuperação de senha, feito em Python (FastAPI) com PostgreSQL e executado em Docker.

## Sumário

- [Como executar](#como-executar)
- [Como demonstrar](#como-demonstrar)
- [Arquitetura](#arquitetura)
- [Medidas de segurança](#medidas-de-segurança)
- [API](#api)
- [Testes](#testes)
- [Limitações conhecidas](#limitações-conhecidas)
- [Antes de ir para produção](#antes-de-ir-para-produção)

## Como executar

É necessário ter o Docker com o Docker Compose.

**1. Crie o arquivo `.env` com uma senha aleatória para o banco.** Sem ela, o Compose se recusa a subir, então não existe senha padrão.

Linux, macOS ou Git Bash:

```bash
printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env
```

Windows PowerShell:

```powershell
"POSTGRES_PASSWORD=$([guid]::NewGuid().ToString('N'))$([guid]::NewGuid().ToString('N'))" | Set-Content -Encoding ascii .env
```

**2. Suba os serviços:**

```bash
docker compose up -d --build
```

**3. Acesse:**

| Endereço | O que é |
|---|---|
| <https://localhost:8443> | A aplicação |
| <http://localhost:8025> | Caixa de entrada de testes (Mailpit), onde chegam os e-mails |

> **Aviso do navegador:** o certificado HTTPS é emitido por uma CA local, criada pelo Caddy, na qual o navegador não confia por padrão. Por isso aparece um alerta na primeira visita. Em ambiente local, avance pelo alerta (em "Avançado"). Em produção, com um domínio real, o Caddy obtém um certificado público e o alerta não existe.

Para encerrar, use `docker compose down`. Para apagar também os dados, use `docker compose down -v`.

## Como demonstrar

1. **Cadastro:** em "Criar conta", informe um e-mail. Abra o Mailpit, clique no link recebido e defina a senha. Tente `123456789012` para ver a política de senha recusar.
2. **Login:** entre com o e-mail e a senha definidos.
3. **Controle de tentativas:** saia e erre a senha 5 vezes. A partir daí, até a senha correta é recusada por 15 minutos.
4. **Recuperação de senha:** em "Esqueci minha senha", peça o link no Mailpit e defina outra senha. Isso também libera o bloqueio do passo anterior.
5. **Sem enumeração:** peça a recuperação para um e-mail não cadastrado. A resposta na tela é idêntica, mas nenhum e-mail é enviado.
6. **Banco de dados:** veja que só há hashes armazenados:

```bash
docker compose exec db psql -U auth -d auth -c "select email, left(password_hash, 40) from users; select left(token_hash, 16), user_id from sessions;"
```

## Arquitetura

```mermaid
flowchart LR
    N[Navegador] -- HTTPS :8443 --> C[Caddy<br/>TLS e limite de corpo]
    C -- rede edge --> A[FastAPI<br/>não publicada]
    A -- rede interna --> D[(PostgreSQL<br/>não publicado)]
    A -- SMTP --> M[Mailpit<br/>só para demonstração]
```

| Caminho | Conteúdo |
|---|---|
| [`app/auth.py`](app/auth.py) | Rotas de cadastro, login, sessão e recuperação de senha |
| [`app/security.py`](app/security.py) | Argon2id, geração de tokens e política de senha |
| [`app/throttle.py`](app/throttle.py) | Controle de tentativas |
| [`app/main.py`](app/main.py) | Cabeçalhos de segurança, verificação de origem e de Host |
| [`app/models.py`](app/models.py) | Tabelas do banco |
| [`app/static/`](app/static/) | Interface web, sem dependências externas |
| [`tests/`](tests/) | Testes automatizados |

## Medidas de segurança

### 1. Cadastro de usuários

O cadastro tem duas etapas: a pessoa informa o e-mail, recebe um link e só então define a senha. A conta só passa a existir depois disso.

| Ameaça | Defesa |
|---|---|
| **Enumeração de contas:** descobrir quais e-mails estão cadastrados | A resposta é sempre a mesma. A consulta ao banco e o envio do e-mail rodam depois da resposta, então o tempo também não varia. Quem já tem conta recebe um aviso em vez de um link. |
| **Pre-hijacking:** criar uma conta com o e-mail da vítima, com senha do atacante, à espera de que ela a confirme | Não há conta nem senha antes da confirmação. Só quem controla a caixa de entrada define a senha. |
| **Abuso e envio em massa** | Limite de 3 pedidos por hora por e-mail e 20 por IP. Acima disso, nenhum e-mail sai e a resposta não muda. |
| **Senhas fracas** | Mínimo de 12 caracteres e máximo de 128, com lista de senhas comuns e recusa de senhas repetitivas ou que contenham o e-mail. Seguindo a NIST SP 800-63B, não há exigência de composição (maiúscula, símbolo), que empurra as pessoas para padrões previsíveis. |

### 2. Armazenamento de senhas

- **Argon2id:** é o algoritmo recomendado pela OWASP. Ele consome muita memória (64 MiB por hash, com `t=3` e `p=4`, o perfil de memória reduzida da RFC 9106), o que encarece ataques com GPU e ASIC. Os parâmetros são configuráveis por variável de ambiente.
- **Sal único por senha:** é gerado automaticamente pelo Argon2. Duas pessoas com a mesma senha têm hashes diferentes, o que inviabiliza rainbow tables.
- **Atualização transparente:** se os parâmetros mudarem, o hash é refeito no próximo login bem-sucedido, sem pedir nova senha.
- **Normalização Unicode (NFKC):** a mesma senha digitada em teclados diferentes gera os mesmos bytes.
- **Proteção contra negação de serviço:** o tamanho da senha é limitado e no máximo 4 hashes rodam ao mesmo tempo (cerca de 256 MiB). Acima disso, a resposta é 503, sem acumular carga.

### 3. Validação de login

- **Mensagem única:** "E-mail ou senha inválidos", tanto para senha errada quanto para conta inexistente.
- **Tempo equivalente:** para e-mail inexistente, um hash fictício é verificado para gastar o mesmo tempo. Medição local, com 15 tentativas de cada tipo: mediana de 57 ms com conta existente e 55 ms com conta inexistente.
- **SQL injection:** todas as consultas usam parâmetros, via SQLAlchemy.
- **Validação de entrada:** campos inesperados são recusados e os erros de validação não devolvem os dados recebidos, o que evita ecoar a senha.

**Sessões:**

- **Token opaco de 256 bits** gerado pelo CSPRNG do sistema, com apenas o hash SHA-256 no banco. Um vazamento do banco não entrega sessões válidas.
- **Cookie `__Host-session`** com `HttpOnly` (JavaScript não lê, o que limita o XSS), `Secure` (só via HTTPS) e `SameSite=Strict` (não é enviado em requisições de outros sites).
- **Token novo a cada login**, o que impede session fixation.
- **Expiração** por 30 minutos de inatividade e 8 horas no total.
- **Revogação no servidor:** logout e troca de senha apagam a sessão no banco, então um cookie copiado deixa de valer na hora.

### 4. Controle de tentativas de acesso

Os contadores ficam no PostgreSQL, então sobrevivem a reinícios. Há três escopos, cada um contra um tipo de ataque:

| Escopo | Limite | Ataque que interrompe |
|---|---|---|
| IP + conta | 5 falhas | Força bruta em uma conta, a partir de um IP |
| Conta | 20 falhas | Ataque distribuído (botnet) a uma conta |
| IP | 100 falhas | Password spraying: poucas senhas testadas em muitas contas |

- **Bloqueio com backoff exponencial:** 15 min, 30 min, 1 h e assim por diante, até 24 h. O histórico é zerado depois de 1 hora sem atividade.
- **Reserva atômica:** o contador é incrementado *antes* de verificar a senha. Se fosse depois, centenas de requisições simultâneas poderiam passar enquanto a primeira ainda estivesse no Argon2. Há um teste com 40 requisições em paralelo que confirma no máximo 5 verificações.
- **Bloqueio ativo não executa Argon2**, então insistir não consome recursos do servidor. A senha correta também é recusada nesse período.
- **Não revela contas:** e-mails inexistentes são bloqueados da mesma forma.
- **Login válido não limpa o contador do IP:** ele apenas devolve a própria tentativa. Assim, um atacante com conta legítima não consegue intercalar logins para nunca atingir o limite.
- **O dono da conta não fica refém:** um atacante em outro IP não aciona o limite de 5. Se o teto de 20 da conta for atingido, o dono recebe um alerta por e-mail e a redefinição de senha libera o acesso.
- **`X-Forwarded-For` não pode ser forjado:** a aplicação só é alcançável pelo Caddy, que descarta esse cabeçalho quando vem do cliente. Isso foi testado através do proxy.

### 5. Recuperação de senha

| Ameaça | Defesa |
|---|---|
| Descobrir quais e-mails existem | Resposta e tempo idênticos, como no cadastro |
| Adivinhar o token | 256 bits de entropia, gerados por CSPRNG |
| Vazamento do banco | Só o hash SHA-256 do token é armazenado |
| Reuso de link antigo | Uso único com consumo atômico, validade de 30 minutos, e cada pedido novo invalida o anterior |
| Token em logs de acesso, proxies ou `Referer` | O token vai no fragmento da URL (`#/redefinir?token=...`), que o navegador não envia ao servidor. O JavaScript o retira da barra de endereços ao abrir a página. |
| **Reset poisoning:** forjar o `Host` para o link apontar ao site do atacante | O link usa `APP_BASE_URL` da configuração, e `Host` desconhecido é recusado |
| Invasor já logado na conta | A troca de senha encerra todas as sessões |
| Troca feita sem o conhecimento do dono | O dono é avisado por e-mail |
| Senha fraca desperdiçando o link | A senha é validada antes de consumir o token |

### 6. Proteções da aplicação web

| Medida | Protege contra |
|---|---|
| TLS com HSTS | Interceptação e downgrade para HTTP |
| Content Security Policy sem `unsafe-inline` e sem origens externas | Execução de scripts injetados (XSS) |
| Interface usa `textContent`, nunca `innerHTML` | XSS por dados vindos da API |
| `SameSite=Strict`, verificação de `Origin` e corpo somente JSON | CSRF, inclusive CSRF de login |
| `X-Frame-Options: DENY` e `frame-ancestors 'none'` | Clickjacking |
| `X-Content-Type-Options`, `Referrer-Policy: no-referrer` | Interpretação incorreta de conteúdo e vazamento de URL |
| `Cache-Control: no-store` na API | Dados pessoais em cache |
| Corpo limitado a 64 KB no proxy | Esgotamento de recursos |
| Sem `/docs`, sem `/openapi.json`, sem cabeçalho `Server` | Exposição desnecessária de informações |

### 7. Infraestrutura (Docker)

- **Banco isolado:** sem porta publicada, em rede interna, com autenticação SCRAM-SHA-256.
- **Aplicação sem porta publicada:** todo o tráfego passa pelo proxy.
- **Portas ligadas a `127.0.0.1`:** os serviços não ficam expostos à rede local.
- **Contêiner da aplicação restrito:** usuário sem privilégios, sistema de arquivos somente leitura, `cap_drop: ALL` e `no-new-privileges`.
- **Sem segredos no repositório:** `.env` está no `.gitignore` e o Compose não sobe sem a senha definida.
- **Versões fixadas:** as dependências estão fixadas. Na data da entrega, o `pip-audit` não encontrou vulnerabilidades conhecidas em `requirements.txt`.

### 8. Registros de auditoria

Eventos como `login_failed`, `login_blocked`, `account_locked` e `reset_completed` são registrados com data, IP e um hash do e-mail, o que permite correlacionar ataques sem expor o dado pessoal. Senhas e tokens nunca são registrados, o que foi conferido nos logs de todos os contêineres após um fluxo completo.

```bash
docker compose logs app | grep app.audit
```

## API

| Método e rota | Corpo | Respostas |
|---|---|---|
| `POST /api/register` | `{email}` | `202` sempre que o e-mail for válido |
| `POST /api/register/complete` | `{token, password}` | `201`, `400` link inválido, `422` senha recusada |
| `POST /api/login` | `{email, password}` | `200` com cookie, `401`, `429` com `Retry-After` |
| `POST /api/logout` | | `204` |
| `GET /api/me` | | `200`, `401` |
| `POST /api/password/forgot` | `{email}` | `202` sempre que o e-mail for válido |
| `POST /api/password/reset` | `{token, password}` | `200`, `400` link inválido, `422` senha recusada |

## Testes

São 60 testes automatizados, executados contra um PostgreSQL real e descartável, porque as garantias de concorrência dependem do banco:

```bash
docker compose --profile test run --rm --build tests
```

Eles cobrem todos os requisitos, incluindo os casos de ataque: enumeração, reuso e expiração de tokens, bloqueio e backoff, ataque distribuído, password spraying, requisições em paralelo, CSRF, Host forjado e expiração de sessão.

## Limitações conhecidas

- **IP do cliente no Docker Desktop:** no Windows e no macOS, o Docker mostra à aplicação o IP do gateway, e não o do cliente real, então todos os acessos parecem vir do mesmo IP. Nesse ambiente, os limites por IP agem como limites globais. Em um servidor Linux, o IP real é preservado.
- **Bloqueio como negação de serviço:** um atacante com muitos IPs pode acionar o teto de 20 falhas e bloquear uma conta temporariamente. É uma troca consciente, pois sem esse teto o ataque distribuído ficaria livre. A redefinição de senha libera o acesso e o dono é alertado.
- **Limite por e-mail nos pedidos de link:** um atacante pode gastar os 3 pedidos por hora de uma vítima. O último link enviado continua válido, mas a vítima não consegue pedir outro até o limite expirar.
- **Lista de senhas comuns pequena:** ela é ilustrativa. Veja a sugestão abaixo.
- **Sem autenticação em dois fatores:** não fazia parte do escopo. A segurança da recuperação depende da segurança da caixa de e-mail.
- **Uma única instância:** o limite de hashes simultâneos vale por processo, e as tabelas são criadas na inicialização, sem ferramenta de migração.

## Antes de ir para produção

- [ ] Trocar `localhost` pelo domínio real no `Caddyfile`, em `APP_BASE_URL` e em `ALLOWED_HOSTS`, e remover `tls internal`.
- [ ] Remover o Mailpit e configurar SMTP real, com `SMTP_STARTTLS=true` e credenciais.
- [ ] Guardar segredos em um gerenciador de segredos, em vez de `.env`.
- [ ] Verificar senhas contra bases de vazamentos, como a API do Have I Been Pwned.
- [ ] Oferecer autenticação em dois fatores (TOTP ou passkeys).
- [ ] Usar Alembic para migrações do banco.
- [ ] Criptografar disco e backups do banco.
- [ ] Enviar os logs de auditoria a um sistema centralizado, com alertas.
- [ ] Automatizar `pip-audit` e os testes em integração contínua.
