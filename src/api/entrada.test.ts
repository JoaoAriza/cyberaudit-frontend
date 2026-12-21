import { AxiosError } from "axios";
import type { AxiosResponse, InternalAxiosRequestConfig } from "axios";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api, getToken, setToken } from "./client";
import { confirmarCodigo, entrar, reenviarCodigo } from "./entrada";
import type { TwoFactorPending } from "./entrada";

/** Respostas do Backend por rota; o que faltar responde 200 vazio. */
let respostas: Record<string, { status: number; data: unknown }>;
/** Cada pedido que saiu, com o token que levou. */
let pedidos: { rota: string; token: string | null }[];
let deslogou: number;

const COM_2FA = { status: 200, data: { token: "provisorio", user: null, requires2fa: true, twoFactorMethods: ["TOTP"] } };
const SEM_2FA = { status: 200, data: { token: "sessao-b", user: { id: "b" }, requires2fa: false, twoFactorMethods: null } };

beforeEach(() => {
  respostas = {}; pedidos = []; deslogou = 0;
  const guardado = new Map<string, string>();
  vi.stubGlobal("localStorage", {
    getItem: (k: string) => guardado.get(k) ?? null,
    setItem: (k: string, v: string) => { guardado.set(k, v); },
    removeItem: (k: string) => { guardado.delete(k); },
  });
  const janela = new EventTarget();
  janela.addEventListener("auth:logout", () => { deslogou++; });
  vi.stubGlobal("window", janela);

  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const rota = config.url ?? "";
    const cabecalho = config.headers.get("Authorization");
    pedidos.push({ rota, token: cabecalho ? String(cabecalho).replace("Bearer ", "") : null });
    const { status, data } = respostas[rota] ?? { status: 200, data: {} };
    const resposta: AxiosResponse = { status, data, statusText: "", headers: {}, config };
    if (status >= 400) throw new AxiosError("recusado", undefined, config, null, resposta);
    return resposta;
  };
});

async function ateOCodigo(): Promise<TwoFactorPending> {
  respostas["/auth/login"] = COM_2FA;
  return await entrar("a@teste", "senha") as TwoFactorPending;
}

describe("entrada com 2FA: o token provisório não é sessão (BUG-26)", () => {
  it("o login devolve a etapa do código e não guarda o token", async () => {
    expect(await ateOCodigo()).toEqual({ requires2fa: true, twoFactorMethods: ["TOTP"], token: "provisorio" });
    expect(getToken()).toBeNull();
  });

  it("quem desiste da etapa entra com outra conta", async () => {
    await ateOCodigo();
    respostas["/auth/login"] = SEM_2FA;

    expect(await entrar("b@teste", "senha")).toEqual({ id: "b" });
    expect(pedidos.map(p => p.token)).toEqual([null, null]);
  });

  it("quem desiste e segue como visitante não leva o token", async () => {
    await ateOCodigo();
    await api.post("/scan/async");

    expect(pedidos.at(-1)).toEqual({ rota: "/scan/async", token: null });
  });

  it("conferir e reenviar o código usam o token provisório", async () => {
    const pendente = await ateOCodigo();
    respostas["/auth/2fa/verify"] = { status: 200, data: { token: "sessao-a", user: { id: "a" } } };

    await reenviarCodigo(pendente);
    expect(await confirmarCodigo(pendente, "123456", "TOTP")).toEqual({ id: "a" });

    expect(pedidos.slice(1)).toEqual([
      { rota: "/auth/2fa/send-email-otp", token: "provisorio" },
      { rota: "/auth/2fa/verify", token: "provisorio" },
    ]);
    expect(getToken()).toBe("sessao-a");
  });

  it("outra aba mexer na sessão guardada não atrapalha a etapa do código", async () => {
    const pendente = await ateOCodigo();
    setToken("sessao-de-outra-aba");

    await confirmarCodigo(pendente, "123456", "TOTP");
    expect(pedidos.at(-1)?.token).toBe("provisorio");
  });

  it("código errado não derruba a etapa: a segunda tentativa leva o token", async () => {
    const pendente = await ateOCodigo();
    respostas["/auth/2fa/verify"] = { status: 422, data: {} };

    await expect(confirmarCodigo(pendente, "000000", "TOTP")).rejects.toThrow();
    await expect(confirmarCodigo(pendente, "000001", "TOTP")).rejects.toThrow();
    expect(pedidos.at(-1)?.token).toBe("provisorio");
  });

  it("etapa vencida (401) não apaga a sessão guardada, que é de outro login", async () => {
    const pendente = await ateOCodigo();
    setToken("sessao-de-outra-aba");
    respostas["/auth/2fa/verify"] = { status: 401, data: {} };

    await expect(confirmarCodigo(pendente, "123456", "TOTP")).rejects.toThrow();
    expect(getToken()).toBe("sessao-de-outra-aba");
    expect(deslogou).toBe(0);
  });
});

describe("controles: a sessão continua como era", () => {
  it("login sem 2FA guarda a sessão, e os pedidos seguintes a levam", async () => {
    respostas["/auth/login"] = SEM_2FA;
    await entrar("b@teste", "senha");
    await api.get("/auth/me");

    expect(getToken()).toBe("sessao-b");
    expect(pedidos.at(-1)).toEqual({ rota: "/auth/me", token: "sessao-b" });
  });

  it("401 com a sessão guardada ainda desloga", async () => {
    setToken("sessao-vencida");
    respostas["/auth/me"] = { status: 401, data: {} };

    await expect(api.get("/auth/me")).rejects.toThrow();
    expect(getToken()).toBeNull();
    expect(deslogou).toBe(1);
  });
});
