/**
 * Entrada na conta: senha e, quando a conta tem, o código 2FA.
 *
 * Com 2FA, o Backend responde ao login com um token PROVISÓRIO, que só serve para
 * conferir ou reenviar o código: em qualquer outra rota ele recebe 403. Ele não é
 * sessão, então não vai para o armazenamento da sessão (BUG-26 do cyberaudit-qa).
 * Guardado lá, acompanhava todo pedido: quem desistia da etapa do código não entrava
 * com outra conta nem fazia scan de visitante, e abrir o site em outra aba apagava o
 * token de quem estava no meio da etapa.
 *
 * Quem segura o token é a tela, dentro de `TwoFactorPending`. Saiu da etapa, acabou.
 */
import { api, setToken } from "./client";
import type { UserDto } from "../context/AuthContext";

export interface TwoFactorPending {
  requires2fa: true;
  twoFactorMethods: string[];
  /** Token provisório. Só `confirmarCodigo` e `reenviarCodigo` o usam. */
  token: string;
}

const comProvisorio = (pendente: TwoFactorPending) =>
  ({ headers: { Authorization: `Bearer ${pendente.token}` } });

/** Devolve o usuário, ou a etapa do 2FA que falta. Só a entrada completa vira sessão. */
export async function entrar(email: string, password: string): Promise<UserDto | TwoFactorPending> {
  const res = await api.post<{
    token: string;
    user: UserDto | null;
    requires2fa: boolean;
    twoFactorMethods: string[] | null;
  }>("/auth/login", { email, password });

  if (res.data.requires2fa) {
    return { requires2fa: true, twoFactorMethods: res.data.twoFactorMethods ?? [], token: res.data.token };
  }
  setToken(res.data.token);
  return res.data.user!;
}

export async function confirmarCodigo(pendente: TwoFactorPending, code: string, method: string): Promise<UserDto> {
  const res = await api.post<{ token: string; user: UserDto }>(
    "/auth/2fa/verify", { code, method }, comProvisorio(pendente)
  );
  setToken(res.data.token);
  return res.data.user;
}

export async function reenviarCodigo(pendente: TwoFactorPending): Promise<void> {
  await api.post("/auth/2fa/send-email-otp", undefined, comProvisorio(pendente));
}
