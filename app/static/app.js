"use strict";

const TITLES = {
  login: "Entrar",
  "novo-cadastro": "Criar conta",
  esqueci: "Recuperar senha",
  cadastro: "Definir senha",
  redefinir: "Redefinir senha",
  conta: "Minha conta",
};

const titleEl = document.getElementById("title");
const messageEl = document.getElementById("message");

// Guardado só em memória: o token sai da URL assim que a página é aberta.
let linkToken = null;
let linkPurpose = null;

function showMessage(text, kind = "info") {
  messageEl.textContent = text; // textContent: nunca interpreta a resposta como HTML
  messageEl.dataset.kind = kind;
  messageEl.hidden = !text;
}

function showView(route) {
  const viewId = route === "cadastro" || route === "redefinir" ? "view-senha" : `view-${route}`;
  document.querySelectorAll("main > form, main > section").forEach((el) => {
    el.hidden = el.id !== viewId;
  });
  titleEl.textContent = TITLES[route];
}

async function api(path, body) {
  const options = body
    ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
    : { method: path === "/api/logout" ? "POST" : "GET" };
  const response = await fetch(path, { ...options, credentials: "same-origin" });
  const data = response.status === 204 ? {} : await response.json().catch(() => ({}));
  return { ok: response.ok, status: response.status, data, retryAfter: response.headers.get("Retry-After") };
}

function errorText(result) {
  if (result.status === 429 && result.retryAfter) {
    const minutes = Math.ceil(Number(result.retryAfter) / 60);
    return `Muitas tentativas. Tente novamente em ${minutes} minuto(s).`;
  }
  return result.data.detail || "Não foi possível concluir a operação. Tente novamente.";
}

async function showAccount() {
  const result = await api("/api/me");
  if (!result.ok) {
    location.hash = "#/login";
    return;
  }
  document.getElementById("account-email").textContent = result.data.email;
  document.getElementById("account-created").textContent = new Date(result.data.created_at).toLocaleString("pt-BR");
  showView("conta");
}

async function route() {
  const [path, query] = location.hash.replace(/^#\/?/, "").split("?");
  const token = new URLSearchParams(query || "").get("token");

  if ((path === "cadastro" || path === "redefinir") && token) {
    linkToken = token;
    linkPurpose = path;
    history.replaceState(null, "", location.pathname);
    showMessage("");
    showView(path);
    return;
  }

  if (path === "login" || path === "novo-cadastro" || path === "esqueci") {
    showView(path);
    return;
  }

  // Sem rota definida: a conta, se houver sessão; senão, o login.
  await showAccount();
}

const handlers = {
  async login(form) {
    const result = await api("/api/login", { email: form.elements.email.value, password: form.elements.password.value });
    form.elements.password.value = "";
    if (!result.ok) return showMessage(errorText(result), "error");
    showMessage("");
    location.hash = "#/conta";
  },

  async register(form) {
    const result = await api("/api/register", { email: form.elements.email.value });
    showMessage(result.ok ? result.data.detail : errorText(result), result.ok ? "success" : "error");
    if (result.ok) form.reset();
  },

  async forgot(form) {
    const result = await api("/api/password/forgot", { email: form.elements.email.value });
    showMessage(result.ok ? result.data.detail : errorText(result), result.ok ? "success" : "error");
    if (result.ok) form.reset();
  },

  async "set-password"(form) {
    if (form.elements.password.value !== form.elements.confirm.value) {
      return showMessage("As senhas não coincidem.", "error");
    }
    const path = linkPurpose === "cadastro" ? "/api/register/complete" : "/api/password/reset";
    const result = await api(path, { token: linkToken, password: form.elements.password.value });
    if (!result.ok) return showMessage(errorText(result), "error");
    form.reset();
    linkToken = null;
    showMessage(result.data.detail, "success");
    location.hash = "#/login";
  },
};

document.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector("button[type=submit]");
  button.disabled = true;
  try {
    await handlers[form.dataset.action](form);
  } catch {
    showMessage("Falha de conexão. Tente novamente.", "error");
  } finally {
    button.disabled = false;
  }
});

document.getElementById("logout").addEventListener("click", async () => {
  await api("/api/logout");
  showMessage("Sessão encerrada.", "success");
  location.hash = "#/login";
});

// Trocar de formulário descarta a mensagem do formulário anterior.
document.addEventListener("click", (event) => {
  if (event.target.closest("nav a")) showMessage("");
});

window.addEventListener("hashchange", () => {
  route();
});
route();
