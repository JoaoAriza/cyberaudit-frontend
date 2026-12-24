import { describe, expect, it } from "vitest";
import { avisosDoCors } from "./corsAvisos";

const LIMPO = { wildcardOrigin: false, reflectsOrigin: false, credentialsAllowed: false, nullOriginAccepted: false };

describe("avisosDoCors segue a regra da nota (BUG-43)", () => {
  it("'*' sem credenciais não avisa: só expõe o que já é público", () => {
    expect(avisosDoCors({ ...LIMPO, wildcardOrigin: true })).toEqual([]);
  });

  it("credenciais com origem fixa não avisam: é a configuração certa", () => {
    expect(avisosDoCors({ ...LIMPO, credentialsAllowed: true })).toEqual([]);
  });

  it("'*' com credenciais avisa nos dois cartões", () => {
    expect(avisosDoCors({ ...LIMPO, wildcardOrigin: true, credentialsAllowed: true })).toEqual(["wildcard", "creds"]);
  });

  it("origem devolvida avisa, e as credenciais agravam", () => {
    expect(avisosDoCors({ ...LIMPO, reflectsOrigin: true })).toEqual(["reflects"]);
    expect(avisosDoCors({ ...LIMPO, reflectsOrigin: true, credentialsAllowed: true })).toEqual(["reflects", "creds"]);
  });

  it("origem null avisa, e as credenciais agravam", () => {
    expect(avisosDoCors({ ...LIMPO, nullOriginAccepted: true })).toEqual(["null"]);
    expect(avisosDoCors({ ...LIMPO, nullOriginAccepted: true, credentialsAllowed: true })).toEqual(["creds", "null"]);
  });

  it("sem nenhum header de CORS, nenhum aviso", () => {
    expect(avisosDoCors(LIMPO)).toEqual([]);
  });
});
