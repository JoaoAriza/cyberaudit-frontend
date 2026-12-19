import { describe, expect, it } from "vitest";
import { cartaoVazio, semVeredito } from "./verificacao";

describe("semVeredito", () => {
  it("ERROR e TIMEOUT são falta de veredito (BUG-25)", () => {
    expect(semVeredito({ SENSITIVE_FILES: "ERROR" }, "SENSITIVE_FILES")).toBe(true);
    expect(semVeredito({ PORT_SCAN: "TIMEOUT" }, "PORT_SCAN")).toBe(true);
  });

  it("OK é veredito, e SKIPPED tem texto próprio na tela", () => {
    expect(semVeredito({ WAF: "OK" }, "WAF")).toBe(false);
    expect(semVeredito({ REFLECTED_XSS: "SKIPPED" }, "REFLECTED_XSS")).toBe(false);
  });

  it("o estado de uma verificação não vale para a outra", () => {
    // As seis do painel "Active" caem no mesmo módulo da barra lateral.
    expect(semVeredito({ WAF: "ERROR", CORS: "OK" }, "CORS")).toBe(false);
  });

  it("laudo antigo, sem o mapa, não ganha aviso", () => {
    expect(semVeredito(null, "WAF")).toBe(false);
    expect(semVeredito(undefined, "WAF")).toBe(false);
    expect(semVeredito({}, "WAF")).toBe(false);
  });
});

describe("cartaoVazio", () => {
  it("sem resposta, o texto é o aviso e o cartão não sai verde", () => {
    expect(cartaoVazio(true, "Nenhum achado", "Não verificado"))
      .toEqual({ texto: "Não verificado", verificado: false });
  });

  it("com resposta, vale o 'nada encontrado' de sempre", () => {
    expect(cartaoVazio(false, "Nenhum achado", "Não verificado"))
      .toEqual({ texto: "Nenhum achado", verificado: true });
  });
});
