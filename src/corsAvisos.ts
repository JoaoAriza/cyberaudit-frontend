// Avisos dos cartões de CORS (BUG-43).
//
// A tela segue a regra da nota, que no Backend é o CorsResult.temProblema(). Antes cada
// cartão olhava só o próprio campo, e "*" sem credenciais ou credenciais com uma origem
// fixa apareciam em amarelo, com a nota dizendo que não há nada de errado.

export type AvisoCors = "wildcard" | "reflects" | "creds" | "null";

export interface CorsParaAviso {
  wildcardOrigin: boolean;
  reflectsOrigin: boolean;
  credentialsAllowed: boolean;
  nullOriginAccepted: boolean;
}

/** Os cartões que saem em amarelo, na ordem em que a tela mostra. */
export function avisosDoCors(c: CorsParaAviso): AvisoCors[] {
  const avisos: AvisoCors[] = [];
  if (c.wildcardOrigin && c.credentialsAllowed) avisos.push("wildcard");
  if (c.reflectsOrigin) avisos.push("reflects");
  // Credenciais só são problema junto de uma origem que não devia passar.
  if (c.credentialsAllowed && (c.wildcardOrigin || c.reflectsOrigin || c.nullOriginAccepted)) avisos.push("creds");
  if (c.nullOriginAccepted) avisos.push("null");
  return avisos;
}
