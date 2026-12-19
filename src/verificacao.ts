/**
 * Verificação que não deu veredito (BUG-25 do cyberaudit-qa).
 *
 * O Backend marca cada verificação do scan em `moduleStatus`: `OK`, `ERROR` (o site não
 * respondeu o bastante para concluir), `TIMEOUT` ou `SKIPPED` (decisão do scan, como a
 * sonda de injeção numa URL sem parâmetro). Só `ERROR` e `TIMEOUT` são falta de veredito:
 * `SKIPPED` já tem texto próprio na tela.
 *
 * Laudo antigo não tem o mapa. Aí não há o que avisar, e a tela fica como era.
 */
export type ModuleStatus = Record<string, string>;

export function semVeredito(status: ModuleStatus | null | undefined, verificacao: string): boolean {
  const estado = status?.[verificacao];
  return estado === "ERROR" || estado === "TIMEOUT";
}

/**
 * O cartão de um módulo sem achados: ou "nada encontrado" (verde), ou "não verificado"
 * (amarelo). Texto e cor andam juntos de propósito. Separados, o aviso de que ninguém
 * checou saía num cartão verde com ✓.
 */
export interface CartaoVazio {
  texto: string;
  verificado: boolean;
}

export function cartaoVazio(semResposta: boolean, nadaEncontrado: string, naoVerificado: string): CartaoVazio {
  return semResposta
    ? { texto: naoVerificado, verificado: false }
    : { texto: nadaEncontrado, verificado: true };
}
