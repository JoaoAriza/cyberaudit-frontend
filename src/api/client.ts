import axios from "axios";
import { idiomaAtual } from "../i18n/catalog";

const TOKEN_KEY = "cyberaudit.token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}
export function setToken(t: string) {
  localStorage.setItem(TOKEN_KEY, t);
}
export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL ?? "http://localhost:8081",
  timeout: 0,
});

// Injeta o token da sessão em todo request automaticamente. Quem já traz o seu fica com
// ele: é o caso da etapa do 2FA, cujo token provisório não é sessão (ver entrada.ts).
api.interceptors.request.use(config => {
  const token = getToken();
  if (token && !config.headers.has("Authorization")) config.headers.set("Authorization", `Bearer ${token}`);
  // Idioma escolhido na tela. Explícito de propósito: sem isto o Backend decide
  // pelo Accept-Language do navegador, e a interface em português entregaria
  // laudo em inglês para quem tem o navegador em inglês.
  //
  // Este header exige `Accept-Language` na allowlist do CORS do Backend — a
  // requisição já leva Authorization, então há preflight, e o preflight recusa
  // inteiro se um header pedido não estiver lá.
  config.headers["Accept-Language"] = idiomaAtual();
  return config;
});

// 401 → limpa token e dispara evento para o contexto reagir. Só quando o recusado foi o
// token da sessão: a etapa do 2FA vencida não diz nada sobre a sessão guardada.
api.interceptors.response.use(
  res => res,
  err => {
    const usado = err?.config?.headers?.Authorization;
    const outroToken = usado && usado !== `Bearer ${getToken()}`;
    if (err?.response?.status === 401 && !outroToken) {
      clearToken();
      window.dispatchEvent(new Event("auth:logout"));
    }
    return Promise.reject(err);
  }
);