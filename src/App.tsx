import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import styles from "./App.module.css";
import { api, setToken } from "./api/client";
import { LineChart, Line, XAxis, YAxis, Tooltip, ResponsiveContainer, ReferenceLine } from "recharts";
import { useAuth } from "./context/AuthContext";
import { useI18n } from "./i18n/I18nContext";
import { IDIOMAS, formatarData, formatarHora, formatarDataHora, formatarMoeda } from "./i18n/catalog";
import type { Lang } from "./i18n/catalog";
import type { TwoFactorPending } from "./context/AuthContext";
import { agruparFamilias, familiaDaUrl, separarUrl } from "./agendamento";
import { politicaDmarc } from "./dmarc";
import { painelApiKey, podeCriarApiKey } from "./apiKeys";
import { alvoInacessivel, avisoAlvoInacessivel } from "./alvoInacessivel";
import { avisosDoCookie } from "./cookieAvisos";
import { avisosDoCors } from "./corsAvisos";
import { cartaoVazio, semVeredito } from "./verificacao";
import type { CartaoVazio, ModuleStatus } from "./verificacao";
import {
  MODULO_DA_ORIGEM, NIVEIS_IMPACTO, ehNivelImpacto, impactoPorDominio, ordenarPorImpacto, origensDosSinais,
} from "./impacto";
import type { NivelImpacto, SinalImpacto } from "./impacto";

// ── Backend Types ─────────────────────────────────────────────────────────────

interface SSLInfo { https: boolean; valid: boolean; expirationDate: string | null; daysRemaining: number; message: string; totalValidityDays?: number; }
interface TlsDetails { negotiatedProtocol: string; cipherSuite: string; weakProtocol: boolean; message: string; }
interface CorsResult { tested: boolean; allowOriginValue: string; wildcardOrigin: boolean; reflectsOrigin: boolean; credentialsAllowed: boolean; nullOriginAccepted: boolean; message: string; }
interface CookieFinding { name: string; httpOnly: boolean; secure: boolean; sameSite: string; risk: string; issues: string; problems?: string[] | null; }
interface PortFinding { port: number; service: string; state: string; severity: string; latencyMs: number; evidence: string; impact: string; recommendation: string; }
interface SecurityIssue { id: string; title: string; severity: string; impact: string; recommendation: string; }
interface ScoreResult { score: number; riskLevel: string; notes: string[]; issues: SecurityIssue[]; }
interface SensitiveFileFinding { path: string; statusCode: number; exposure: string; contentPreview: string | null; severity: string; }
interface HttpMethodFinding { method: string; statusCode: number; enabled: boolean; severity: string; risk: string; }
interface OpenRedirectFinding { parameter: string; testedUrl: string; redirectedTo: string; vulnerable: boolean; severity: string; }
interface DirectoryListingFinding { path: string; statusCode: number; listingEnabled: boolean; evidence: string; severity: string; }
interface DnsSecurityResult { spfPresent: boolean; spfRecord: string | null; spfPolicy: string; dmarcPresent: boolean; dmarcRecord: string | null; dmarcPolicy: string; dkimHintFound: boolean; dkimSelector: string | null; caaPresent: boolean; caaRecord: string | null; mxPresent: boolean; mxRecords: string[]; emailSpoofingRisk: string; summary: string; lookupFailed?: boolean; }
interface WafDetectionResult { detected: boolean; provider: string | null; confidence: string | null; evidence: string | null; probeResponse: string | null; summary: string; }
interface CVEFinding { cveId: string; severity: string; cvssScore: number; description: string; affectedSoftware: string; publishedDate: string; referenceUrl: string; }
interface CertEntry { commonName: string; issuer: string; notBefore: string; notAfter: string; wildcard: boolean; loggedAt: string; }
interface CertTransparencyResult {
  totalCertificates: number; uniqueSubdomains: number;
  mostRecentIssuance: string | null; oldestIssuance: string | null;
  recentlyIssued: boolean; wildcardDetected: boolean; unexpectedIssuer: boolean;
  discoveredSubdomains: string[]; issuers: string[];
  unexpectedIssuers: string[]; wildcardDomains: string[];
  recentCerts: CertEntry[];
}
interface SubdomainTakeoverFinding { subdomain: string; cnameTarget: string; service: string; vulnerability: string; evidence: string; severity: string; status: string; }
interface ScanChange { category: string; field: string; changeType: string; oldValue: string; newValue: string; severity: string; description: string; }
interface TechFingerprintResult { webServer: string | null; backend: string | null; framework: string | null; cms: string | null; cdn: string | null; language: string | null; libraries: string[]; evidence: string[]; }
interface RelatedHostHeaders { host: string; reachable: boolean; headers: Record<string, string>; missingCount: number; }
interface ScanResult {
  url: string; finalUrl: string; analyzedHost?: string | null; httpStatus: number; redirectsToHttps: boolean;
  sslInfo: SSLInfo; tlsDetails: TlsDetails; headers: Record<string, string>;
  serverVersionExposed: boolean; activeMode: boolean; inputSurfaceDetected: boolean;
  dbErrorLeakageSuspected: boolean; xssProbePerformed: boolean; reflectedXssSuspected: boolean;
  openPorts: PortFinding[]; sharedHostingPorts?: boolean; corsResult: CorsResult; cookieIssues: CookieFinding[];
  sensitiveRobotsPaths: string[]; robotsTxtPresent?: boolean | null; sensitiveFiles: SensitiveFileFinding[];
  dangerousHttpMethods: HttpMethodFinding[]; securityTxtPresent: boolean | null;
  securityTxtContact: string | null; openRedirectFindings: OpenRedirectFinding[];
  directoryListingFindings: DirectoryListingFinding[]; score: ScoreResult;
  dnsSecurityResult: DnsSecurityResult | null; wafDetectionResult: WafDetectionResult | null;
  techFingerprint: TechFingerprintResult | null;
  relatedHostHeaders?: RelatedHostHeaders[];
  cveFindings: CVEFinding[];
  changes: ScanChange[];
  subdomainTakeover: SubdomainTakeoverFinding[];
  certTransparency: CertTransparencyResult | null;
  apiDocsExposure: ApiDocsExposureFinding[];
  graphQlIntrospection: GraphQlIntrospectionFinding[];
  jwtSecurity: JwtSecurityFinding[];
  pathTraversal: PathTraversalFinding[];
  ssrfFindings: SsrfFinding[];
  hostHeaderFindings: HostHeaderFinding[];
  sourceMapFindings: SourceMapFinding[];
  crlfFindings: CrlfFinding[];
  compliance?: ComplianceReport;
  /**
   * Idioma em que o Backend montou os textos deste laudo ("pt", "en").
   *
   * Ausente nos registros gravados antes do carimbo existir — nesse caso a tela não
   * afirma nada sobre o idioma, em vez de chutar.
   */
  lang?: string | null;
  /**
   * Ids de módulo com alguma verificação não concluída (timeout ou erro).
   * Vem pronto do Backend — ver ScanCheck.moduloUi(). Ausente em resultado antigo.
   */
  degradedModules?: string[];
  /** Estado de cada verificação (OK, ERROR, TIMEOUT, SKIPPED). Ausente em resultado antigo. */
  moduleStatus?: ModuleStatus | null;
  /** true p/ guest/FREE: issues vêm sem impacto/correção e o breakdown fica travado. */
  detailsLocked?: boolean;
  /**
   * Rótulo de impacto (SHOWCASE → PAYMENT) e o que o sustenta. Ausentes em laudo
   * anterior ao rótulo — a tela então não mostra nada, em vez de chutar VITRINE.
   * Para guest/FREE, cada sinal chega sem `detail`.
   */
  impact?: string | null;
  impactSignals?: SinalImpacto[] | null;
  /** Sinais do domínio (cookie de sessão, JWT, API) que não sustentam o nível. */
  impactIndicators?: SinalImpacto[] | null;
  /** Por que não há `impact`: HTTP_STATUS, EMPTY ou JS_RENDERED. */
  impactUndetermined?: string | null;
  /** Caminhos de conta e checkout que a página linka — o próximo scan a fazer. */
  suggestedPaths?: { level: string; path: string; url: string }[] | null;
  /** Plataforma de loja hospedada que responde pelo checkout (Shopify, VTEX, Nuvemshop). */
  managedPlatform?: string | null;
}
interface ApiDocsExposureFinding { path: string; type: string; severity: string; evidence: string | null; description: string; }
interface GraphQlIntrospectionFinding { endpoint: string; introspectionEnabled: boolean; playgroundExposed: boolean; typeCount: number; severity: string; evidence: string | null; }
interface JwtSecurityFinding { source: string; algorithm: string; hasExpiry: boolean; expired: boolean; hasIssuer: boolean; hasAudience: boolean; issues: string[]; severity: string; evidence: string | null; }
interface PathTraversalFinding { parameter: string; payload: string; target: string; evidence: string | null; severity: string; }
interface SsrfFinding { parameter: string; payload: string; indicator: string; evidence: string | null; severity: string; }
interface HostHeaderFinding { injectedHeader: string; injectedValue: string; reflectionPoint: string; evidence: string | null; severity: string; }
interface SourceMapFinding { type: string; url: string; evidence: string | null; severity: string; }
interface CrlfFinding { parameter: string; payload: string; injectionType: string; evidence: string | null; severity: string; }
/** Uma verificação do scan e o estado dela agora — ver ScanProgress no Backend. */
interface ScanProgressStep {
  check: string;
  module: string;
  label: string;
  phase: "PASSIVA" | "ATIVA";
  /** NAO_EXECUTADA: sonda ativa num scan passivo — não rodou, e o feed diz isso. */
  state: "PENDENTE" | "RODANDO" | "OK" | "FALHOU" | "PULADO" | "NAO_EXECUTADA";
}
interface AsyncStatus {
  state: "PENDING" | "RUNNING" | "DONE" | "ERROR"; result: ScanResult | null; errorMessage: string | null;
  /** Código estruturado do erro (ex.: "OWNERSHIP_REQUIRED") — ausente na maioria dos erros. */
  errorCode?: string | null; errorHost?: string | null;
  progress?: ScanProgressStep[];
}
interface ScheduledScanDto {
  id: string;
  host: string;
  active: boolean;
  frequency: "DAILY" | "WEEKLY";
  preferredHour: number;
  /** Caminho dentro do dominio; ausente nos agendamentos antigos (raiz). */
  path: string | null;
  nextRun: string | null;
  lastRun: string | null;
  enabled: boolean;
  notifyEmail: boolean;
  createdAt: string;
  /** Fuso em que preferredHour deve ser lido; ausente nos agendamentos antigos (UTC). */
  timezone: string | null;
}
interface OwnershipState {
  message: string; host: string; token: string | null; passiveResult: ScanResult | null;
  /**
   * true  = bloqueado por PlanLimitService.checkActiveScan (ACCOUNT_DOMAIN_NOT_VERIFIED):
   *         remédio é cadastrar+verificar o domínio na conta (POST /domains + /verify).
   * false = bloqueado pela checagem ao vivo do ScanOrchestrator (OWNERSHIP_REQUIRED):
   *         remédio é só reconferir o arquivo (GET /scan/verify-check).
   */
  accountFlow: boolean;
}
interface GuestStatus { used: number; remaining: number; dailyLimit: number; resetsAt: string; }
interface UserManagementDto { id: string; name: string; email: string; role: string; jobTitle: string | null; active: boolean; createdAt: string; invitedByName: string; }
interface InviteDto { id: string; name: string; email: string; role: string; jobTitle: string | null; invitedByName: string; accepted: boolean; expired: boolean; expiresAt: string; acceptLink: string | null; }
interface DomainDto { id: string; host: string; verified: boolean; verifiedAt: string | null; createdAt: string; verificationToken: string; }

type View = "home" | "scan" | "login" | "admin" | "schedules" | "domains" | "changes" | "settings";

// ── Utilities ─────────────────────────────────────────────────────────────────

function getInviteTokenFromUrl(): string | null {
  const path = window.location.pathname;
  const match = path.match(/\/auth\/accept-invite\/([a-f0-9-]+)/);
  return match ? match[1] : null;
}
function getStatusTokenFromUrl(): string | null {
  const path = window.location.pathname;
  const match = path.match(/\/status\/([a-f0-9]{32,64})/);
  return match ? match[1] : null;
}
/** Token do link de redefinição: /redefinir-senha?token=... (64 hex). */
function getResetTokenFromUrl(): string | null {
  if (window.location.pathname !== "/redefinir-senha") return null;
  const token = new URLSearchParams(window.location.search).get("token");
  return token && /^[a-f0-9]{64}$/.test(token) ? token : null;
}
function isBillingReturnPath(): boolean {
  return window.location.pathname === "/billing/return";
}
function riskColor(level?: string) {
  if (level === "SECURE")   return styles.secure;
  if (level === "LOW")      return styles.low;
  if (level === "MEDIUM")   return styles.warning;
  if (level === "HIGH")     return styles.high;
  if (level === "CRITICAL") return styles.critical;
  // legacy alias
  if (level === "WARNING")  return styles.warning;
  return styles.muted;
}
/**
 * A cor do nível de risco como variável CSS — para texto, arco do gauge e barra.
 *
 * Par do `riskColor`, que devolve a classe. LOW sai em `--info`, e não em `--low`,
 * de propósito: é a regra que o gauge sempre usou, e o Histórico precisa pintar o
 * mesmo scan com a mesma cor do Scanner. Estava copiada em cinco lugares.
 */
function riskVar(level?: string) {
  if (level === "SECURE") return "var(--secure)";
  if (level === "LOW")    return "var(--info)";
  if (level === "MEDIUM") return "var(--warning)";
  if (level === "HIGH")   return "var(--high)";
  return "var(--critical)";
}
function sevColor(sev?: string) {
  const s = (sev ?? "").toUpperCase();
  if (s === "CRITICAL") return styles.critical;
  if (s === "HIGH") return styles.high;
  if (s === "MEDIUM") return styles.warning;
  if (s === "LOW") return styles.low;
  return styles.info;
}
function boolIcon(v: boolean, t = "✓", f = "✗") {
  return <span className={v ? styles.ok : styles.bad}>{v ? t : f}</span>;
}
function downloadBlob(blob: Blob, filename: string) {
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  a.remove(); window.URL.revokeObjectURL(url);
}

// ── Small Components ──────────────────────────────────────────────────────────

function Tag({ label, cls }: { label: string; cls?: string }) {
  return <span className={`${styles.tag} ${cls ?? ""}`}>{label}</span>;
}
function KV({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className={styles.kv}>
      <span className={styles.kvLabel}>{label}</span>
      <span className={styles.kvValue}>{value}</span>
    </div>
  );
}
function Section({ title, children, defaultOpen = true }: {
  title: string; children: React.ReactNode; defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  useEffect(() => { setOpen(defaultOpen); }, [defaultOpen]);
  return (
    <div className={styles.section}>
      <button className={styles.sectionHeader} onClick={() => setOpen(o => !o)}>
        <span className={`${styles.chevron} ${open ? styles.chevronOpen : ""}`}>›</span>
        <span className={styles.sectionTitle}>{title}</span>
      </button>
      {open && <div className={styles.sectionBody}>{children}</div>}
    </div>
  );
}
function Card({ title, children, className }: { title?: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={className ? `${styles.card} ${className}` : styles.card}>
      {title && <div className={styles.cardTitle}>{title}</div>}
      {children}
    </div>
  );
}

// ── Score Gauge ───────────────────────────────────────────────────────────────

function ScoreGauge({ score, risk }: { score: number; risk: string }) {
  const color = riskVar(risk);
  const r = 54; const circ = 2 * Math.PI * r;
  const offset = circ - (score / 100) * circ;
  return (
    <div className={styles.gauge}>
      <svg viewBox="0 0 130 130" className={styles.gaugeSvg}>
        <circle cx="65" cy="65" r={r} className={styles.gaugeTrack} />
        <circle cx="65" cy="65" r={r} className={styles.gaugeArc}
          style={{ stroke: color, strokeDasharray: circ, strokeDashoffset: offset }} />
      </svg>
      <div className={styles.gaugeInner}>
        <div className={styles.gaugeScore} style={{ color }}>{score}</div>
        <div className={styles.gaugeLabel}>/100</div>
      </div>
    </div>
  );
}

// ── Rótulo de impacto ─────────────────────────────────────────────────────────

const IMPACT_CLASS: Record<NivelImpacto, string> = {
  SHOWCASE: styles.impactShowcase,
  CONTACT:  styles.impactContact,
  ACCOUNT:  styles.impactAccount,
  PAYMENT:  styles.impactPayment,
};

/** O nível sozinho, em selo. Nada quando o laudo não tem rótulo. */
function ImpactTag({ level }: { level?: string | null }) {
  const { t } = useI18n();
  if (!ehNivelImpacto(level)) return null;
  return (
    <span className={`${styles.impactTag} ${IMPACT_CLASS[level]}`} title={t(`impacto.frase.${level}`)}>
      {t(`impacto.nivel.${level}`)}
    </span>
  );
}

/**
 * O rótulo de impacto, em card próprio embaixo da distribuição de severidade.
 *
 * Morava dentro do card do score — a coluna mais estreita da linha — e cada
 * sinal, indício e sugestão esticava a linha inteira enquanto a coluna da
 * distribuição sobrava vazia.
 *
 * Com o detalhe liberado, lista o que casou e leva ao módulo. Travado
 * (guest/FREE), diz EM QUAL módulo a página é sensível e para aí: clicar abre os
 * planos — o porquê nem chega ao navegador, o Backend corta o `detail` antes de
 * responder. Sem nível, diz por que a página não pôde ser lida em vez de chutar
 * um: foi o palpite pelo endereço que fez de um /checkout/login bloqueado um
 * PAGAMENTO.
 *
 * Os indícios do domínio (cookie de sessão, JWT, API) têm linha própria porque não
 * sustentam o nível — um cookie anônimo já fez uma home só com busca sair CONTA.
 */
function ImpactPanel({ level, signals, indicators, undetermined, httpStatus, managedPlatform, suggestedPaths, locked, onUpgrade, onOpenModule, onScan }: {
  level?: string | null;
  signals?: SinalImpacto[] | null;
  indicators?: SinalImpacto[] | null;
  undetermined?: string | null;
  httpStatus?: number;
  managedPlatform?: string | null;
  suggestedPaths?: { level: string; path: string; url: string }[] | null;
  locked: boolean;
  onUpgrade: () => void;
  onOpenModule: (modulo: string) => void;
  /** Escaneia o caminho sugerido. O rótulo é por página, e o scanner não navega pelo site. */
  onScan: (url: string) => void;
}) {
  const { t } = useI18n();
  const nivel = ehNivelImpacto(level) ? level : null;
  if (!nivel && !undetermined) return null;

  const origens         = origensDosSinais(signals);
  const origensIndicios = origensDosSinais(indicators);
  const detalhes        = [...(signals ?? []), ...(indicators ?? [])].filter(s => s.detail);
  const temRisco        = nivel !== null && nivel !== "SHOWCASE";
  const sugestoes       = suggestedPaths ?? [];

  const chips = (lista: string[]) => lista.map(origem => {
    const rotulo = t(`impacto.fonte.${origem}`);
    const modulo = MODULO_DA_ORIGEM[origem];
    if (locked) return (
      <button key={origem} type="button" className={styles.impactSource}
        onClick={onUpgrade} title={t("impacto.bloqueadoDica")}>
        {rotulo} <span aria-hidden="true">🔒</span>
      </button>
    );
    if (modulo) return (
      <button key={origem} type="button" className={styles.impactSource}
        onClick={() => onOpenModule(modulo)} title={t("impacto.abrirModulo")}>
        {rotulo} <span aria-hidden="true">↗</span>
      </button>
    );
    return <span key={origem} className={styles.impactSource}>{rotulo}</span>;
  });

  return (
    <div className={`${styles.impactPanel} ${nivel ? IMPACT_CLASS[nivel] : styles.impactShowcase}`}>
      <div className={styles.impactPanelHead}>
        {locked && temRisco && <span className={styles.impactPulse} aria-hidden="true" />}
        {nivel ? (
          <>
            <ImpactTag level={nivel} />
            <span className={styles.impactPhrase}>{t(`impacto.frase.${nivel}`)}</span>
          </>
        ) : (
          <>
            <span className={`${styles.impactTag} ${styles.impactShowcase}`}>{t("impacto.nivel.UNDETERMINED")}</span>
            <span className={styles.impactReason}>
              {t(`impacto.indeterminado.${undetermined}`, httpStatus || "—")}
            </span>
          </>
        )}
      </div>

      {origens.length > 0 && (
        <div className={styles.impactSources}>
          <span>{t("impacto.sensivelEm")}</span>
          {chips(origens)}
        </div>
      )}

      {origensIndicios.length > 0 && (
        <div className={styles.impactSources} title={t("impacto.indiciosDica")}>
          <span>{t("impacto.indicios")}</span>
          {chips(origensIndicios)}
        </div>
      )}

      {!locked && detalhes.length > 0 && (
        <ul className={styles.impactDetails}>
          {detalhes.map((s, idx) => (
            <li key={`${s.source}-${idx}`}>
              {t(`impacto.fonte.${s.source}`)}:{" "}
              {s.source === "FORM" ? t(`impacto.detalhe.${s.detail}`) : <code>{s.detail}</code>}
            </li>
          ))}
        </ul>
      )}

      {locked && origens.length + origensIndicios.length > 0 && (
        <button type="button" className={styles.impactCta} onClick={onUpgrade}>
          🔒 {t("impacto.verDetectado")}
        </button>
      )}

      {/* Agrupado por tipo, com só o caminho no botão: a frase repetida em cada
          botão ("Área de conta em /conta/cadastro") quebrava linha e esticava o card. */}
      {sugestoes.length > 0 && (
        <div className={styles.impactSuggest}>
          <span>{t("impacto.sugestoes")}</span>
          {(["ACCOUNT", "PAYMENT"] as const).map(grupo => {
            const doGrupo = sugestoes.filter(s => s.level === grupo);
            if (doGrupo.length === 0) return null;
            return (
              <div key={grupo} className={styles.impactSources}>
                <span>{t(`impacto.sugestaoGrupo.${grupo}`)}:</span>
                {doGrupo.map(s => (
                  <button key={s.url} type="button" className={`${styles.impactSource} ${styles.impactPath}`}
                    onClick={() => onScan(s.url)} title={s.url}>
                    {s.path} <span aria-hidden="true">→</span>
                  </button>
                ))}
              </div>
            );
          })}
        </div>
      )}

      {managedPlatform && (
        <div className={styles.impactPlatform}>ⓘ {t("impacto.plataforma", managedPlatform)}</div>
      )}
    </div>
  );
}

// ── Issue Item ────────────────────────────────────────────────────────────────

function IssueItem({ issue, onContest, locked, onUpgrade }: { issue: SecurityIssue; onContest?: (findingLabel: string) => void; locked?: boolean; onUpgrade?: () => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const safeTitle = issue.title ?? "";
  // HIGH/MEDIUM em guest/FREE vêm com título nulo do backend — esconde o "o quê" do problema
  const titleHidden = !!locked && !issue.title;
  const isCve = (issue.id ?? "").startsWith("CVE_");
  // recommendation/impact vêm null quando o plano não tem acesso (guest/FREE) — guarda contra null
  const recommendation = issue.recommendation ?? "";
  const refMatch = recommendation.match(/Ref:\s*(https?:\/\/\S+)/);
  const refUrl   = refMatch ? refMatch[1] : null;
  const fixText  = refUrl ? recommendation.replace(/\s*Ref:\s*https?:\/\/\S+/, "").trim() : recommendation;
  // Extract CVE ID from title (e.g. "CVE-2021-41773 — ...")
  const cveIdMatch = safeTitle.match(/^(CVE-\d{4}-\d+)/);
  const cveId = cveIdMatch ? cveIdMatch[1] : null;

  return (
    <div className={`${styles.issue} ${sevColor(issue.severity)}`}>
      <button className={styles.issueHeader} onClick={() => setOpen(o => !o)}>
        <span className={`${styles.issueSev} ${sevColor(issue.severity)}`}>{issue.severity}</span>
        {isCve && !titleHidden && <span className={styles.issueCveBadge}>CVE</span>}
        <span className={styles.issueTitle}>
          {titleHidden
            ? <span style={{ display: "inline-block", height: 11, width: 170, maxWidth: "55%", background: "var(--border2)", borderRadius: 3, verticalAlign: "middle", filter: "blur(1.5px)" }} />
            : safeTitle}
        </span>
        {titleHidden && <span style={{ fontSize: 11, marginLeft: 4 }}>🔒</span>}
        <span className={`${styles.chevron} ${open ? styles.chevronOpen : ""}`}>›</span>
      </button>
      {open && (
        <div className={styles.issueBody}>
          {locked ? (
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <span style={{ fontSize: 18 }}>🔒</span>
              <span style={{ fontSize: 12, color: "var(--text-dim)", flex: 1, minWidth: 180 }}>
                <strong style={{ color: "var(--text)" }}>{t("achado.impactoCorrecao")}</strong>{t("bloqueio.sufixoPagos")}
              </span>
              {onUpgrade && (
                <button className={`${styles.btn} ${styles.btnScan} ${styles.btnSm}`} onClick={onUpgrade}>
                  {t("bloqueio.verPlanos")}
                </button>
              )}
            </div>
          ) : (
          <>
          <div><span className={styles.label}>{t("achado.impacto")}</span> {issue.impact}</div>
          <div>
            <span className={styles.label}>{t("achado.correcao")}</span> {fixText}
            {refUrl && cveId && (
              <a href={refUrl} target="_blank" rel="noopener noreferrer" className={styles.issueCveLink}>
                {t("achado.verNvd", cveId)}
              </a>
            )}
          </div>
          </>
          )}
          {onContest && (
            <div style={{ marginTop: 8 }}>
              <button
                onClick={() => onContest(issue.title)}
                title={t("achado.contestar")}
                style={{ background: "none", border: "none", color: "var(--text-muted)", fontSize: 11, cursor: "pointer", padding: 0, textDecoration: "underline" }}
              >
                {t("achado.issoEstaErrado")}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// ── Ghost travado (breakdown gated p/ guest/FREE) ─────────────────────────────

function LockedGhost({ onUpgrade, rows = 4 }: { onUpgrade: () => void; rows?: number }) {
  const { t } = useI18n();
  return (
    <div style={{ position: "relative", minHeight: 96 }}>
      <div style={{ filter: "blur(5px)", pointerEvents: "none", userSelect: "none", opacity: 0.4 }}>
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 11 }}>
            <div style={{ height: 8, width: `${68 - i * 9}%`, background: "var(--border2)", borderRadius: 3 }} />
            <div style={{ height: 8, width: 22, background: "var(--border)", borderRadius: 3, marginLeft: "auto" }} />
          </div>
        ))}
      </div>
      <div style={{ position: "absolute", inset: 0, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 8, textAlign: "center", padding: 8 }}>
        <div style={{ fontSize: 22 }}>🔒</div>
        <div style={{ fontSize: 11, color: "var(--text-dim)", maxWidth: 230, lineHeight: 1.5 }}>
          {t("bloqueio.breakdown")}
        </div>
        <button className={`${styles.btn} ${styles.btnScan} ${styles.btnSm}`} onClick={onUpgrade}>{t("bloqueio.verPlanos")}</button>
      </div>
    </div>
  );
}

// ── Módulo travado (detalhe gated p/ guest/FREE) ──────────────────────────────

function ModuleLocked({ onUpgrade }: { onUpgrade: () => void }) {
  const { t } = useI18n();
  return (
    <div style={{ position: "relative", minHeight: 280, borderRadius: "var(--radius)", overflow: "hidden" }}>
      <div style={{ filter: "blur(6px)", pointerEvents: "none", userSelect: "none", opacity: 0.3 }}>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} style={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "var(--radius)", padding: 14, minHeight: 92 }}>
              <div style={{ height: 9, width: "55%", background: "var(--border2)", borderRadius: 3, marginBottom: 10 }} />
              <div style={{ height: 7, width: "85%", background: "var(--border)", borderRadius: 3, marginBottom: 5 }} />
              <div style={{ height: 7, width: "70%", background: "var(--border)", borderRadius: 3 }} />
            </div>
          ))}
        </div>
      </div>
      <div style={{ position: "absolute", inset: 0, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10, textAlign: "center", padding: 24, background: "linear-gradient(to bottom, transparent, var(--bg) 62%)" }}>
        <div style={{ fontSize: 30 }}>🔒</div>
        <div style={{ fontFamily: "var(--mono)", fontSize: 13, fontWeight: 700, color: "var(--text)", letterSpacing: ".5px" }}>{t("bloqueio.detalheModulo")}</div>
        <div style={{ fontSize: 12, color: "var(--text-dim)", maxWidth: 380, lineHeight: 1.7 }}>
          {t("bloqueio.detalheModuloDesc")}
        </div>
        <button className={`${styles.btn} ${styles.btnScan}`} onClick={onUpgrade} style={{ marginTop: 4 }}>{t("bloqueio.verPlanos")}</button>
      </div>
    </div>
  );
}

/**
 * Página inteira travada por plano (Agendamentos, Domínios).
 *
 * Mantém o item no menu de propósito: o usuário FREE precisa ver que o recurso
 * existe para ter motivo de assinar. Esconder o menu economiza um clique e perde
 * a conversão. O bloqueio real é do backend — isto aqui é só o aviso.
 */
function PagePlanLocked({ titulo, descricao, onUpgrade }: { titulo: string; descricao: string; onUpgrade: () => void }) {
  const { t } = useI18n();
  return (
    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 12, textAlign: "center", padding: "72px 24px", minHeight: 280 }}>
      <div style={{ fontSize: 30, lineHeight: 1 }}>🔒</div>
      <div style={{ fontSize: 15, fontWeight: 600 }}>{titulo}</div>
      <div style={{ fontSize: 12, color: "var(--text-dim)", maxWidth: 420, lineHeight: 1.7 }}>{descricao}</div>
      <button className={`${styles.btn} ${styles.btnScan}`} onClick={onUpgrade} style={{ marginTop: 4 }}>{t("bloqueio.verPlanos")}</button>
    </div>
  );
}

// ── Feedback (contestação de achados) ─────────────────────────────────────────

type FeedbackStatus = "OPEN" | "REVIEWING" | "RESOLVED";

interface FeedbackDto {
  id: string;
  scanId: string | null;
  host: string;
  module: string | null;
  findingLabel: string | null;
  message: string;
  status: FeedbackStatus;
  adminResponse: string | null;
  submittedByName: string | null;
  submittedByEmail: string | null;
  reviewedByName: string | null;
  createdAt: string;
  updatedAt: string | null;
  resolvedAt: string | null;
  /** Preenchido quando a equipe excluiu a contestação — vale com deletionReason. */
  deletedAt: string | null;
  deletionReason: string | null;
}

interface FeedbackTarget {
  host: string;
  scanId?: string | null;
  module?: string | null;
  findingLabel?: string | null;
}

/** Devolve a CHAVE do catálogo; quem renderiza resolve — a função vive fora de componente. */
function fbStatusKey(s: FeedbackStatus) {
  return s === "OPEN" ? "feedback.aberto" : s === "REVIEWING" ? "feedback.emAnalise" : "feedback.resolvido";
}
function fbStatusColor(s: FeedbackStatus) {
  return s === "OPEN" ? "var(--warning, #f5a623)"
    : s === "REVIEWING" ? "var(--info, #4aa3ff)"
    : "var(--secure, #00c87a)";
}

const RESPOSTAS_VISTAS_KEY = "cyberaudit.feedbackRespostasVistas";

/** Uma contestação só conta como respondida quando há texto da equipe. */
function temResposta(f: FeedbackDto): boolean {
  return !!(f.adminResponse && f.adminResponse.trim()) || !!f.deletionReason;
}

/**
 * Identidade da resposta, não do feedback: se a equipe responder de novo depois
 * de o cliente dispensar o aviso, o carimbo muda e o aviso volta.
 */
function chaveResposta(f: FeedbackDto): string {
  return `${f.id}:${f.deletedAt ?? f.updatedAt ?? ""}`;
}

function lerVistas(): string[] {
  try { return JSON.parse(localStorage.getItem(RESPOSTAS_VISTAS_KEY) ?? "[]"); }
  catch { return []; }
}

/**
 * Aviso na tela principal quando a equipe respondeu uma contestação.
 *
 * Antes a resposta só aparecia dentro do modal de contestação, que por sua vez
 * só abre a partir de um resultado de scan na tela — ou seja, o cliente tinha de
 * refazer o scan do host certo para descobrir que havia resposta. Aqui a resposta
 * é mostrada direto: não há motivo para exigir um scan novo só para ler um texto
 * que já está na API (/feedback/mine).
 */
function AvisoRespostasFeedback() {
  const { t } = useI18n();
  const [itens, setItens]   = useState<FeedbackDto[]>([]);
  const [aberto, setAberto] = useState(false);
  const [vistas, setVistas] = useState<string[]>(lerVistas);

  useEffect(() => {
    api.get<FeedbackDto[]>("/feedback/mine")
      .then(r => setItens(r.data.filter(temResposta)))
      .catch(() => {});
  }, []);

  const naoLidas = itens.filter(f => !vistas.includes(chaveResposta(f)));
  if (naoLidas.length === 0) return null;

  function dispensar() {
    const novo = [...vistas, ...naoLidas.map(chaveResposta)];
    setVistas(novo);
    try { localStorage.setItem(RESPOSTAS_VISTAS_KEY, JSON.stringify(novo)); } catch { /* modo privado */ }
  }

  return (
    <div style={{ border: "1px solid var(--accent)", borderRadius: "var(--radius)", background: "var(--surface)", padding: "12px 14px", marginBottom: 14 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <span style={{ fontSize: 15 }}>✉</span>
        <span style={{ fontSize: 13, color: "var(--text)", fontWeight: 600 }}>
          {naoLidas.length === 1
            ? t("feedback.respondida")
            : t("feedback.respondidas", naoLidas.length)}
        </span>
        <button
          className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`}
          style={{ marginLeft: "auto" }}
          onClick={() => setAberto(a => !a)}
        >
          {aberto ? t("comum.ocultar") : t("feedback.verResposta")}
        </button>
        <button className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`} onClick={dispensar}>
          {t("feedback.dispensar")}
        </button>
      </div>

      {aberto && (
        <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 10 }}>
          {naoLidas.map(f => (
            <div key={f.id} style={{ border: "1px solid var(--border)", borderRadius: "var(--radius)", padding: "10px 12px" }}>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>
                <code className={styles.code}>{f.host}</code>
                <span style={{ marginLeft: 6 }}>{f.findingLabel || f.module || t("feedback.scanInteiro")}</span>
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>{t("feedback.voceEscreveu")}</div>
              <div style={{ fontSize: 12, color: "var(--text-dim)", whiteSpace: "pre-wrap", marginBottom: 8 }}>{f.message}</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>
                {f.deletionReason ? t("feedback.equipeEncerrou") : t("feedback.respostaEquipe")}
              </div>
              <div style={{ fontSize: 13, color: "var(--text)", whiteSpace: "pre-wrap" }}>
                {f.deletionReason ?? f.adminResponse}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** Modal do cliente: contesta um achado/módulo/scan e vê respostas anteriores. */
function FeedbackModal({ target, onClose }: { target: FeedbackTarget; onClose: () => void }) {
  const { t } = useI18n();
  const [message, setMessage] = useState("");
  const [sending, setSending] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mine, setMine] = useState<FeedbackDto[]>([]);

  const targetLabel = target.findingLabel || target.module || t("feedback.scanInteiro");

  useEffect(() => {
    api.get<FeedbackDto[]>("/feedback/mine")
      .then(r => setMine(r.data.filter(f => f.host === target.host)))
      .catch(() => {});
  }, [target.host, sent]);

  async function submit() {
    if (!message.trim()) { setError(t("feedback.descreva")); return; }
    setSending(true); setError(null);
    try {
      await api.post("/feedback", {
        scanId: target.scanId ?? null,
        host: target.host,
        module: target.module ?? null,
        findingLabel: target.findingLabel ?? null,
        message: message.trim(),
      });
      setSent(true); setMessage("");
    } catch (e: any) {
      setError(e?.response?.data?.message ?? t("feedback.erroEnviar"));
    } finally { setSending(false); }
  }

  return (
    <div className={styles.modalOverlay} onClick={onClose}>
      <div className={styles.modal} onClick={e => e.stopPropagation()} style={{ maxWidth: 720, width: "94vw" }}>
        <div className={styles.modalHeader}>
          <span className={styles.modalTitle}>{t("feedback.contestar")}</span>
          <button className={styles.modalClose} onClick={onClose}>✕</button>
        </div>
        <div className={styles.modalBody}>
          {sent ? (
            <div style={{ textAlign: "center", padding: "12px 0" }}>
              <div style={{ fontSize: 32, marginBottom: 8, color: "var(--secure)" }}>✓</div>
              <div style={{ color: "var(--text)", fontWeight: 600, marginBottom: 4 }}>{t("feedback.enviado")}</div>
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("feedback.obrigado")}</div>
              <button className={`${styles.btn} ${styles.btnGhost}`} style={{ marginTop: 16 }} onClick={() => setSent(false)}>
                {t("feedback.enviarOutro")}
              </button>
            </div>
          ) : (
            <>
              <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 12 }}>
                {t("feedback.contestando")} <strong style={{ color: "var(--text)" }}>{targetLabel}</strong> {t("comum.em")} <code className={styles.code}>{target.host}</code>. {t("feedback.expliquePorque")}
              </div>
              <div className={styles.formGroup}>
                <label className={styles.formLabel}>{t("feedback.oQueErrado")}</label>
                <textarea
                  className={styles.formInput}
                  rows={10}
                  value={message}
                  maxLength={4000}
                  onChange={e => setMessage(e.target.value)}
                  style={{ minHeight: 180, resize: "vertical", lineHeight: 1.6 }}
                  placeholder={t("feedback.phMensagem")}
                />
                <div style={{ fontSize: 10, color: "var(--text-muted)", textAlign: "right", marginTop: 4 }}>
                  {message.length}/4000
                </div>
              </div>
              {error && <div className={styles.errorBox}>{error}</div>}
              <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={sending} onClick={submit}>
                {sending ? t("comum.enviando") : t("feedback.enviarContestacao")}
              </button>
            </>
          )}

          {mine.length > 0 && (
            <div style={{ marginTop: 18, borderTop: "1px solid var(--border)", paddingTop: 14 }}>
              <div className={styles.formLabel} style={{ marginBottom: 8 }}>{t("feedback.seusFeedbacks")}</div>
              {mine.map(f => (
                <div key={f.id} style={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "var(--radius)", padding: "8px 10px", marginBottom: 8 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                    <span style={{ fontSize: 12, color: "var(--text)" }}>{f.findingLabel || f.module || t("feedback.scanInteiro")}</span>
                    <span style={{ fontSize: 10, fontWeight: 700, color: f.deletedAt ? "var(--text-muted)" : fbStatusColor(f.status) }}>
                      {f.deletedAt ? t("feedback.encerrada") : t(fbStatusKey(f.status))}
                    </span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 3, whiteSpace: "pre-wrap" }}>{f.message}</div>
                  {f.adminResponse && (
                    <div style={{ fontSize: 11, color: "var(--text)", marginTop: 6, paddingLeft: 8, borderLeft: "2px solid var(--secure)" }}>
                      <strong>{t("feedback.respostaPrefixo")}</strong> {f.adminResponse}
                    </div>
                  )}
                  {f.deletionReason && (
                    <div style={{ fontSize: 11, color: "var(--text)", marginTop: 6, paddingLeft: 8, borderLeft: "2px solid var(--text-muted)", whiteSpace: "pre-wrap" }}>
                      <strong>{t("feedback.encerradaPelaEquipe")}</strong> {f.deletionReason}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/** Linha de triagem de um feedback no painel admin (resposta + status). */
function FeedbackAdminRow({ f, onReply, onDelete }: {
  f: FeedbackDto;
  onReply: (id: string, resp: string, status: FeedbackStatus) => Promise<void>;
  onDelete: (id: string, reason: string) => Promise<void>;
}) {
  const { t } = useI18n();
  const [resp, setResp] = useState(f.adminResponse ?? "");
  const [status, setStatus] = useState<FeedbackStatus>(f.status);
  const [saving, setSaving] = useState(false);
  // A justificativa só aparece depois de pedir a exclusão — e sem ela o botão
  // não fecha, porque é ela que o cliente vai ler no lugar da contestação.
  const [confirmandoExclusao, setConfirmandoExclusao] = useState(false);
  const [motivo, setMotivo] = useState("");
  const [excluindo, setExcluindo] = useState(false);
  const [erroExclusao, setErroExclusao] = useState<string | null>(null);

  return (
    <div style={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "var(--radius)", padding: "12px 14px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", gap: 8, marginBottom: 6 }}>
        <div>
          <code className={styles.code}>{f.host}</code>
          <span style={{ marginLeft: 8, fontSize: 12, color: "var(--text)" }}>{f.findingLabel || f.module || t("feedback.scanInteiro")}</span>
        </div>
        <span style={{ fontSize: 10, fontWeight: 700, color: fbStatusColor(f.status) }}>{t(fbStatusKey(f.status))}</span>
      </div>
      <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 8 }}>
        {f.submittedByName ?? f.submittedByEmail ?? "—"} · {formatarDataHora(f.createdAt)}
      </div>
      <div style={{ fontSize: 13, color: "var(--text)", marginBottom: 10, whiteSpace: "pre-wrap" }}>{f.message}</div>
      <textarea
        className={styles.formInput}
        rows={7}
        value={resp}
        onChange={e => setResp(e.target.value)}
        style={{ minHeight: 140, resize: "vertical", lineHeight: 1.6 }}
        placeholder={t("feedback.phResposta")}
      />
      <div style={{ display: "flex", gap: 8, marginTop: 8, alignItems: "center" }}>
        <select className={styles.roleSelect} value={status} onChange={e => setStatus(e.target.value as FeedbackStatus)}>
          <option value="OPEN">{t("feedback.aberto")}</option>
          <option value="REVIEWING">{t("feedback.emAnalise")}</option>
          <option value="RESOLVED">{t("feedback.resolvido")}</option>
        </select>
        <button
          className={`${styles.btn} ${styles.btnScan} ${styles.btnSm}`}
          disabled={saving}
          onClick={async () => { setSaving(true); try { await onReply(f.id, resp, status); } finally { setSaving(false); } }}
        >
          {saving ? t("comum.salvando") : t("comum.salvar")}
        </button>
        {!confirmandoExclusao && (
          <button
            className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`}
            style={{ marginLeft: "auto", color: "var(--critical)", borderColor: "var(--critical)" }}
            onClick={() => { setConfirmandoExclusao(true); setErroExclusao(null); }}
          >
            {t("comum.excluir")}
          </button>
        )}
      </div>

      {confirmandoExclusao && (
        <div style={{ marginTop: 12, borderTop: "1px solid var(--border)", paddingTop: 12 }}>
          <label className={styles.formLabel}>{t("feedback.porQueExcluindo")}</label>
          <div style={{ fontSize: 11, color: "var(--text-muted)", margin: "4px 0 8px" }}>
            {t("feedback.justificativaAparece", f.submittedByName ?? t("feedback.quemEnviou"))}
          </div>
          <textarea
            className={styles.formInput}
            rows={5}
            value={motivo}
            maxLength={4000}
            onChange={e => setMotivo(e.target.value)}
            style={{ minHeight: 110, resize: "vertical", lineHeight: 1.6 }}
            placeholder={t("feedback.phMotivoExclusao")}
          />
          {erroExclusao && <div className={styles.errorBox} style={{ marginTop: 8 }}>{erroExclusao}</div>}
          <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
            <button
              className={`${styles.btn} ${styles.btnSm}`}
              style={{ background: "var(--critical)", color: "#fff" }}
              disabled={excluindo || !motivo.trim()}
              onClick={async () => {
                setExcluindo(true); setErroExclusao(null);
                try { await onDelete(f.id, motivo.trim()); }
                catch (e: any) {
                  setErroExclusao(e?.response?.data?.message ?? t("feedback.erroExcluir"));
                  setExcluindo(false);
                }
              }}
            >
              {excluindo ? t("feedback.excluindo") : t("feedback.confirmarExclusao")}
            </button>
            <button
              className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`}
              disabled={excluindo}
              onClick={() => { setConfirmandoExclusao(false); setMotivo(""); setErroExclusao(null); }}
            >
              {t("comum.cancelar")}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Feed de progresso do scan ────────────────────────────────────────────────

/**
 * O que o scan está fazendo, enquanto faz.
 *
 * A tela mostrava um spinner e, aos 30 segundos, um aviso de que estava demorando —
 * sem dizer demorando em quê. O scan roda 25 verificações nomeadas; nenhuma
 * aparecia. Um minuto olhando uma barra que não anda parece travamento.
 *
 * A lista chega inteira desde o primeiro polling, com as pendentes junto. É
 * deliberado: saber que faltam dezoito é informação, ver linhas surgirem do nada
 * não é.
 *
 * As 25 aparecem para todo mundo, sem distinção de plano. Duas tentativas
 * anteriores erraram por motivos opostos: esconder as ativas do scan passivo dava
 * a impressão de um produto menor, e marcá-las com cadeado "requer PRO" dava a
 * impressão de que elas são a parte paga — quando o gating de detalhe pega quase
 * todos os módulos, passivos inclusive. O feed relata execução; quem decide o que
 * o cliente vê do resultado é o entitlement, depois.
 *
 * O limite que não se atravessa: sonda que não rodou nunca aparece como
 * verificada. Um ✓ ali seria afirmar "olhei e está limpo" sobre o que ninguém
 * olhou.
 */
const ICONE_ETAPA: Record<ScanProgressStep["state"], string> = {
  PENDENTE:      "○",
  RODANDO:       "◐",
  OK:            "✓",
  FALHOU:        "✕",
  PULADO:        "⊘",
  NAO_EXECUTADA: "⊘",
};

function ScanProgressFeed({ etapas }: { etapas: ScanProgressStep[] }) {
  const { t } = useI18n();

  if (etapas.length === 0)
    return <div className={styles.progressFeedWaiting}>{t("progresso.aguardando")}</div>;

  // As não executadas ficam fora da conta inteira — numerador e denominador. Não
  // são trabalho que este scan tem a fazer, e somá-las ao total deixaria o
  // contador parado em "15 de 25" no fim de um scan que rodou tudo o que tinha.
  const doScan     = etapas.filter(e => e.state !== "NAO_EXECUTADA");
  // "Concluída" inclui pulada e falhada: são verificações que não vão mais mudar.
  // Contar só as OK faria o contador travar num scan que na verdade terminou.
  const encerradas = doScan.filter(e => e.state !== "PENDENTE" && e.state !== "RODANDO").length;
  const fases: ScanProgressStep["phase"][] = ["PASSIVA", "ATIVA"];

  return (
    <div className={styles.progressFeed}>
      <div className={styles.progressFeedHead}>
        <span className={styles.progressFeedTitle}>{t("progresso.titulo")}</span>
        <span className={styles.progressFeedCount}>
          {t("progresso.concluidas", encerradas, doScan.length)}
        </span>
      </div>
      <div className={styles.progressFeedTrack}>
        <div
          className={styles.progressFeedTrackFill}
          style={{ width: `${Math.round((encerradas / Math.max(doScan.length, 1)) * 100)}%` }}
        />
      </div>

      <div className={styles.progressFeedPhases}>
        {fases.map(fase => {
          const daFase = etapas.filter(e => e.phase === fase);
          if (daFase.length === 0) return null;
          // O motivo vai no título do grupo, e não em cada linha: dez repetições
          // da mesma explicação empilhadas viram ruído que se aprende a ignorar.
          const grupoNaoExecutado = daFase.every(e => e.state === "NAO_EXECUTADA");
          return (
            <div key={fase} className={styles.progressFeedPhase}>
              <div className={styles.progressFeedPhaseName}>
                {t(`progresso.fase${fase}`)}
                {grupoNaoExecutado && (
                  <span className={styles.progressFeedPhaseTag}>
                    {" "}{t("progresso.faseNaoExecutada")}
                  </span>
                )}
              </div>
              {daFase.map(etapa => (
                <div
                  key={etapa.check}
                  className={`${styles.progressStep} ${styles["progressStep" + etapa.state]}`}
                >
                  <span className={styles.progressStepIcon}>{ICONE_ETAPA[etapa.state]}</span>
                  <span className={styles.progressStepLabel}>{etapa.label}</span>
                  {(etapa.state === "PULADO" || etapa.state === "FALHOU") && (
                    <span className={styles.progressStepNote}>{t(`progresso.${etapa.state}`)}</span>
                  )}
                </div>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Severity → CSS var helpers ───────────────────────────────────────────────

function sev2var(sev?: string): string {
  const s = (sev ?? "").toUpperCase();
  if (s === "CRITICAL") return "var(--critical)";
  if (s === "HIGH")     return "var(--high)";
  if (s === "MEDIUM")   return "var(--warning)";
  if (s === "LOW")      return "var(--low)";
  if (s === "SECURE")   return "var(--secure)";
  return "var(--info)";
}
function worstVar(items: { severity?: string }[]): string {
  if (!items?.length) return "var(--secure)";
  for (const lv of ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    if (items.some(i => (i.severity ?? "").toUpperCase() === lv)) return sev2var(lv);
  return "var(--info)";
}

// ── Sidebar Nav Item ─────────────────────────────────────────────────────────

// ── Module info descriptions ─────────────────────────────────────────────────

/**
 * Texto do modal "Saiba mais" de cada módulo.
 *
 * `title` e `icon` ficam literais de propósito: são nome próprio do módulo e
 * símbolo, iguais em qualquer idioma. O texto corrido vive no catálogo — mesmo
 * tratamento de HEADER_META e TECH_RISK.
 */
const MODULE_INFO: Record<string, { title: string; icon: string; whatKey: string; doesKey: string; tipKey: string }> = {
  issues:     { title: "Issues",                    icon: "⚠", whatKey: "mod.issues.what", doesKey: "mod.issues.does", tipKey: "mod.issues.tip" },
  headers:    { title: "Security Headers",          icon: "⬡", whatKey: "mod.headers.what", doesKey: "mod.headers.does", tipKey: "mod.headers.tip" },
  transport:  { title: "Transport Security",        icon: "⬟", whatKey: "mod.transport.what", doesKey: "mod.transport.does", tipKey: "mod.transport.tip" },
  http:       { title: "HTTP Methods",              icon: "⚙", whatKey: "mod.http.what", doesKey: "mod.http.does", tipKey: "mod.http.tip" },
  redirect:   { title: "Open Redirect",             icon: "↪", whatKey: "mod.redirect.what", doesKey: "mod.redirect.does", tipKey: "mod.redirect.tip" },
  dirlist:    { title: "Directory Listing",         icon: "◫", whatKey: "mod.dirlist.what", doesKey: "mod.dirlist.does", tipKey: "mod.dirlist.tip" },
  recon:      { title: "Reconnaissance DNS",        icon: "◉", whatKey: "mod.recon.what", doesKey: "mod.recon.does", tipKey: "mod.recon.tip" },
  cert:       { title: "Certificate Transparency",  icon: "◑", whatKey: "mod.cert.what", doesKey: "mod.cert.does", tipKey: "mod.cert.tip" },
  takeover:   { title: "Subdomain Takeover",        icon: "◎", whatKey: "mod.takeover.what", doesKey: "mod.takeover.does", tipKey: "mod.takeover.tip" },
  tech:       { title: "Technology Stack",          icon: "⟨⟩", whatKey: "mod.tech.what", doesKey: "mod.tech.does", tipKey: "mod.tech.tip" },
  cookies:    { title: "Cookie Security",           icon: "☰", whatKey: "mod.cookies.what", doesKey: "mod.cookies.does", tipKey: "mod.cookies.tip" },
  cve:        { title: "CVE Correlation",           icon: "◈", whatKey: "mod.cve.what", doesKey: "mod.cve.does", tipKey: "mod.cve.tip" },
  changes:    { title: "Changes Since Last Scan",   icon: "△", whatKey: "mod.changes.what", doesKey: "mod.changes.does", tipKey: "mod.changes.tip" },
  apidocs:    { title: "API Docs Exposure",         icon: "◈", whatKey: "mod.apidocs.what", doesKey: "mod.apidocs.does", tipKey: "mod.apidocs.tip" },
  graphql:    { title: "GraphQL Introspection",     icon: "◈", whatKey: "mod.graphql.what", doesKey: "mod.graphql.does", tipKey: "mod.graphql.tip" },
  jwt:        { title: "JWT Security",              icon: "◈", whatKey: "mod.jwt.what", doesKey: "mod.jwt.does", tipKey: "mod.jwt.tip" },
  crlf:       { title: "CRLF Injection",            icon: "◈", whatKey: "mod.crlf.what", doesKey: "mod.crlf.does", tipKey: "mod.crlf.tip" },
  sourcemap:  { title: "Source Map / Debug",        icon: "◈", whatKey: "mod.sourcemap.what", doesKey: "mod.sourcemap.does", tipKey: "mod.sourcemap.tip" },
  hostheader: { title: "Host Header Injection",     icon: "◈", whatKey: "mod.hostheader.what", doesKey: "mod.hostheader.does", tipKey: "mod.hostheader.tip" },
  ssrf:       { title: "SSRF",                      icon: "◈", whatKey: "mod.ssrf.what", doesKey: "mod.ssrf.does", tipKey: "mod.ssrf.tip" },
  traversal:  { title: "Path Traversal / LFI",      icon: "◈", whatKey: "mod.traversal.what", doesKey: "mod.traversal.does", tipKey: "mod.traversal.tip" },
  active:     { title: "Active Checks",             icon: "▣", whatKey: "mod.active.what", doesKey: "mod.active.does", tipKey: "mod.active.tip" },
  compliance: { title: "LGPD / ISO 27001:2022",     icon: "⊕", whatKey: "mod.compliance.what", doesKey: "mod.compliance.does", tipKey: "mod.compliance.tip" },
};

// ── Module Info Modal ─────────────────────────────────────────────────────────

function ModuleInfoModal({ moduleKey, onClose }: { moduleKey: string | null; onClose: () => void }) {
  const { t } = useI18n();
  const info = moduleKey ? MODULE_INFO[moduleKey] : null;
  useEffect(() => {
    if (!info) return;
    const handler = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [info, onClose]);
  if (!info) return null;
  return (
    <div className={styles.modalBackdrop} onClick={onClose}>
      <div className={styles.moduleInfoPanel} onClick={e => e.stopPropagation()}>
        <div className={styles.moduleInfoHeader}>
          <span className={styles.moduleInfoIcon}>{info.icon}</span>
          <div>
            <div className={styles.moduleInfoTitle}>{info.title}</div>
            <div className={styles.moduleInfoSub}>{t("modulo.info")}</div>
          </div>
          <button className={styles.moduleInfoClose} onClick={onClose}>✕</button>
        </div>
        <div className={styles.moduleInfoBody}>
          <div className={styles.moduleInfoSection}>
            <div className={styles.moduleInfoLabel}>{t("modulo.escopo")}</div>
            <p className={styles.moduleInfoText}>{t(info.whatKey)}</p>
          </div>
          <div className={styles.moduleInfoSection}>
            <div className={styles.moduleInfoLabel}>{t("modulo.metodologia")}</div>
            <p className={styles.moduleInfoText}>{t(info.doesKey)}</p>
          </div>
          <div className={styles.moduleInfoTip}>
            <span className={styles.moduleInfoTipIcon}>◈</span>
            <p>{t(info.tipKey)}</p>
          </div>
        </div>
      </div>
    </div>
  );
}

/**
 * Item da barra lateral.
 *
 * `degraded` existe porque o item mostrava ✓ verde e "SECURE" em módulo cuja
 * verificação nunca concluiu. O selo é calculado a partir dos achados, e "sem
 * achados" era indistinguível de "não apurado" — então a tela afirmava segurança
 * sobre o que o scan não chegou a olhar. Num produto de auditoria isso é pior do
 * que não mostrar nada.
 *
 * Quando degradado, o selo e a métrica são SUBSTITUÍDOS, não decorados: o ✓ não
 * pode continuar na tela ao lado do aviso, senão restam duas afirmações opostas
 * sobre o mesmo módulo.
 *
 * `locked` tem precedência: quem não pode ver o módulo não precisa saber que ele
 * também ficou incompleto.
 */
function SidebarNavItem({
  icon, title, color, metric, label, locked, degraded, active, onClick,
}: {
  icon: string; title: string; color: string;
  metric: React.ReactNode; label: string;
  locked?: boolean; degraded?: boolean; active?: boolean; onClick?: () => void;
}) {
  const { t } = useI18n();
  const avisar = !locked && degraded;
  return (
    <button
      className={`${styles.sidebarNavItem} ${active ? styles.sidebarNavItemActive : ""} ${locked ? styles.sidebarNavItemLocked : ""} ${avisar ? styles.sidebarNavItemDegraded : ""}`}
      style={{ "--mc-color": avisar ? "var(--warning)" : color } as React.CSSProperties}
      onClick={onClick}
      title={locked ? t("nav.moduloBloqueado") : avisar ? t("nav.moduloNaoVerificado") : undefined}
    >
      <span className={styles.sidebarNavAccent} />
      <span className={styles.sidebarNavIcon}>{icon}</span>
      <div className={styles.sidebarNavInfo}>
        <span className={styles.sidebarNavTitle}>{title}</span>
        <span className={styles.sidebarNavLabel}>{avisar ? t("selo.naoVerificado") : label}</span>
      </div>
      <span className={styles.sidebarNavMetric}>{locked ? "🔒" : avisar ? "⚠" : metric}</span>
    </button>
  );
}

// ── Guest Banner ──────────────────────────────────────────────────────────────

function GuestBanner({ onLogin, refreshKey }: { onLogin: () => void; refreshKey: number }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<GuestStatus | null>(null);
  useEffect(() => { api.get<GuestStatus>("/auth/guest-status").then(r => setStatus(r.data)).catch(() => {}); }, [refreshKey]);
  if (!status) return null;
  const pct = Math.round((status.used / status.dailyLimit) * 100);
  const critical = status.remaining <= 2;
  return (
    <div className={`${styles.guestBanner} ${critical ? styles.guestBannerCritical : ""}`}>
      <div className={styles.guestBannerLeft}>
        <span className={styles.guestBannerIcon}>{critical ? "⚠" : "◈"}</span>
        <div>
          <div className={styles.guestBannerTitle}>
            {status.remaining === 0 ? t("visitante.limiteAtingido") : t("visitante.scansRestantes", status.remaining)}
          </div>
          <div className={styles.guestBannerSub}>{t("visitante.utilizados", status.used, status.dailyLimit)}</div>
          <div className={styles.guestProgress}>
            <div className={styles.guestProgressFill} style={{ width: `${pct}%`, background: critical ? "var(--critical)" : "var(--accent)" }} />
          </div>
        </div>
      </div>
      <button className={`${styles.btn} ${styles.btnScan}`} onClick={onLogin}>{t("visitante.loginIlimitado")}</button>
    </div>
  );
}

// ── Ownership Card ────────────────────────────────────────────────────────────

function OwnershipCard({ state, onDismiss }: { state: OwnershipState; onDismiss: () => void }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const [checking, setChecking] = useState(false);
  const [verified, setVerified] = useState<boolean | null>(null);
  const [token, setToken] = useState(state.token);

  // O erro que abre este card nunca traz o token embutido (só um link para buscá-lo,
  // ou nenhum): sem isto o passo 2 mostrava "—" para sempre, e o card virava
  // instrução incompleta em vez de utilizável.
  useEffect(() => {
    if (token) return;
    api.get("/scan/verify-token", { params: { host: state.host } })
      .then(r => setToken(r.data.token))
      .catch(() => {});
  }, [state.host]); // eslint-disable-line react-hooks/exhaustive-deps

  async function check() {
    setChecking(true);
    try {
      if (state.accountFlow) {
        // O gate aqui é o cadastro na conta (PlanLimitService.checkActiveScan), não
        // só o arquivo — reconferir ao vivo sem cadastrar deixaria "✓ verificado"
        // na tela e o próximo scan ativo continuaria bloqueado do mesmo jeito.
        let domainId: string | undefined;
        try {
          domainId = (await api.post("/domains", { host: state.host })).data.id;
        } catch (e: any) {
          if (e?.response?.status === 409) {
            const existing = (await api.get<{ id: string; host: string }[]>("/domains"))
              .data.find(d => d.host === state.host);
            domainId = existing?.id;
          }
        }
        if (!domainId) { setVerified(false); setChecking(false); return; }
        await api.post(`/domains/${domainId}/verify`);
        setVerified(true);
      } else {
        const r = await api.get("/scan/verify-check", { params: { host: state.host } });
        setVerified(r.data.verified);
      }
    } catch { setVerified(false); }
    setChecking(false);
  }
  function copy() {
    if (token) { navigator.clipboard.writeText(token); setCopied(true); setTimeout(() => setCopied(false), 2000); }
  }
  return (
    <div className={styles.ownershipCard}>
      <div className={styles.ownershipHeader}><span>⚠</span><span>{t("posse.titulo")}</span></div>
      <p className={styles.ownershipText}>
        {state.accountFlow ? t("posse.exigeVerificacaoPre") : t("posse.riscoDetectado")} <strong>{state.host}</strong>
        {state.accountFlow ? t("posse.exigeVerificacaoPos") : t("posse.proveDono")}
      </p>
      <div className={styles.ownershipSteps}>
        <div className={styles.ownershipStep}><span className={styles.stepNum}>1</span><div><div className={styles.stepTitle}>{t("posse.crieArquivo")}</div><code className={styles.stepCode}>https://{state.host}/.well-known/cyberaudit.txt</code></div></div>
        <div className={styles.ownershipStep}><span className={styles.stepNum}>2</span><div><div className={styles.stepTitle}>{t("posse.conteudoArquivo")}</div><div className={styles.tokenRow}><code className={styles.stepCode}>{token ?? "—"}</code><button className={styles.copyBtn} onClick={copy} disabled={!token}>{copied ? t("posse.copiado") : t("comum.copiar")}</button></div></div></div>
        <div className={styles.ownershipStep}><span className={styles.stepNum}>3</span><div><div className={styles.stepTitle}>{t("posse.confirme")}</div><div className={styles.tokenRow}>
          <button className={styles.verifyBtn} onClick={check} disabled={checking}>
            {checking ? t("posse.verificando") : state.accountFlow ? t("posse.cadastrarEVerificar") : t("posse.checarAgora")}
          </button>
          {verified === true && <span className={styles.ok}>{t("posse.verificado")}</span>}
          {verified === false && <span className={styles.bad}>{t("posse.naoEncontrado")}</span>}
        </div></div></div>
      </div>
      <button className={styles.dismissBtn} onClick={onDismiss}>{t("comum.fechar")}</button>
    </div>
  );
}

// ── Login Page ────────────────────────────────────────────────────────────────

// ── Terms / Privacy Modal ────────────────────────────────────────────────────

function TermsModal({ type, onClose }: { type: "terms" | "privacy"; onClose: () => void }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);

  const isTerms = type === "terms";
  return (
    <div className={styles.modalOverlay} onClick={onClose}>
      <div className={styles.termsModalCard} onClick={e => e.stopPropagation()}>
        <div className={styles.termsModalHeader}>
          <span>{isTerms ? "📄 Termos de Uso" : "🔒 Política de Privacidade"}</span>
          <button className={styles.modalClose} onClick={onClose}>✕</button>
        </div>
        <div className={styles.termsModalBody}>
          {isTerms ? (
            <>
              <p><strong>1. Aceitação dos Termos</strong><br />
              Ao utilizar o CyberAudit, você concorda com estes Termos de Uso. O serviço é destinado exclusivamente a profissionais de segurança e proprietários de sistemas que desejam auditar sua própria infraestrutura.</p>
              <p><strong>2. Uso Permitido</strong><br />
              O CyberAudit deve ser utilizado apenas em sistemas e domínios para os quais você possui autorização explícita. O uso não autorizado em sistemas de terceiros é estritamente proibido e pode constituir crime conforme a Lei nº 12.737/2012 (Lei Carolina Dieckmann) e o Marco Civil da Internet (Lei nº 12.965/2014).</p>
              <p><strong>3. Responsabilidades do Usuário</strong><br />
              Você é inteiramente responsável pelo uso do serviço. O CyberAudit não se responsabiliza por danos causados pelo uso inadequado da plataforma ou pela interpretação incorreta dos resultados.</p>
              <p><strong>4. Limitação de Responsabilidade</strong><br />
              Os resultados dos scans são informativos e não constituem garantia de segurança absoluta. O CyberAudit não garante a detecção de todas as vulnerabilidades existentes.</p>
              <p><strong>5. Propriedade Intelectual</strong><br />
              Todo o conteúdo, software e metodologias do CyberAudit são propriedade exclusiva da plataforma e protegidos por lei.</p>
              <p><strong>6. Alterações nos Termos</strong><br />
              Reservamo-nos o direito de modificar estes termos a qualquer momento. Alterações significativas serão comunicadas por email.</p>
              <p className={styles.termsNote}>Última atualização: Junho de 2026</p>
            </>
          ) : (
            <>
              <p><strong>1. Dados Coletados</strong><br />
              Coletamos nome, email, endereço IP, domínios auditados e resultados de scans para fornecer o serviço e melhorar a plataforma, conforme a LGPD (Lei nº 13.709/2018).</p>
              <p><strong>2. Uso dos Dados</strong><br />
              Seus dados são utilizados para: autenticação, entrega do serviço, envio de notificações relacionadas ao serviço e geração de relatórios. Não vendemos seus dados a terceiros.</p>
              <p><strong>3. Retenção de Dados</strong><br />
              Dados de scan são retidos por 12 meses para histórico. Dados pessoais são mantidos enquanto a conta estiver ativa. Você pode solicitar exclusão a qualquer momento.</p>
              <p><strong>4. Seus Direitos (LGPD Art. 18)</strong><br />
              Você tem direito a: confirmação de tratamento, acesso, correção, anonimização, portabilidade, eliminação e revogação de consentimento. Exercite esses direitos em Configurações → Privacidade.</p>
              <p><strong>5. Segurança</strong><br />
              Utilizamos criptografia TLS, hashing bcrypt para senhas, e logs de auditoria para proteger seus dados.</p>
              <p><strong>6. Cookies</strong><br />
              Utilizamos apenas cookies técnicos essenciais para autenticação. Não utilizamos cookies de rastreamento ou publicidade.</p>
              <p><strong>7. Contato DPO</strong><br />
              Para questões sobre privacidade: <strong>privacidade@cyberaudit.com.br</strong></p>
              <p className={styles.termsNote}>Última atualização: Junho de 2026 · Conforme LGPD (Lei nº 13.709/2018)</p>
            </>
          )}
        </div>
        <div className={styles.termsModalFooter}>
          <button className={`${styles.btn} ${styles.btnScan}`} onClick={onClose}>Entendi</button>
        </div>
      </div>
    </div>
  );
}

/**
 * Pedido de redefinição.
 *
 * A mensagem de sucesso é a mesma exista ou não a conta — o backend responde
 * igual de propósito, e a tela não pode desfazer isso dizendo "e-mail não
 * encontrado". Seria um verificador de cadastro.
 */
function EsqueciSenha({ onVoltar }: { onVoltar: () => void }) {
  const { t } = useI18n();
  const [email, setEmail]   = useState("");
  const [enviado, setEnviado] = useState(false);
  const [loading, setLoading] = useState(false);
  const [erro, setErro]     = useState<string | null>(null);

  async function enviar(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true); setErro(null);
    try {
      await api.post("/auth/forgot-password", { email });
      setEnviado(true);
    } catch (err: any) {
      setErro(err?.response?.data?.message ?? t("senha.esqueci.erro"));
    } finally { setLoading(false); }
  }

  if (enviado) {
    return (
      <div className={styles.loginForm}>
        <div style={{ textAlign: "center", padding: "12px 0" }}>
          <div style={{ fontSize: 32, marginBottom: 8, color: "var(--secure)" }}>✓</div>
          <div style={{ color: "var(--text)", fontWeight: 600, marginBottom: 6 }}>{t("senha.esqueci.enviadoTitulo")}</div>
          <div style={{ fontSize: 12, color: "var(--text-muted)", lineHeight: 1.6 }}>
            {t("senha.esqueci.enviadoTexto")}
          </div>
        </div>
        <button type="button" className={styles.backLink} onClick={onVoltar}>{t("comum.voltarLogin")}</button>
      </div>
    );
  }

  return (
    <form className={styles.loginForm} onSubmit={enviar}>
      <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 4, lineHeight: 1.6 }}>
        {t("senha.esqueci.instrucao")}
      </div>
      <div className={styles.formGroup}>
        <label className={styles.formLabel}>{t("comum.email")}</label>
        <input className={styles.formInput} type="email" value={email}
               onChange={e => setEmail(e.target.value)} placeholder={t("comum.phEmail")} required />
      </div>
      {erro && <div className={styles.errorBox}>{erro}</div>}
      <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={loading}>
        {loading ? t("comum.enviando") : t("senha.esqueci.enviar")}
      </button>
      <button type="button" className={styles.backLink} onClick={onVoltar}>{t("comum.voltarLogin")}</button>
    </form>
  );
}

/** Tela aberta pelo link do e-mail: /redefinir-senha?token=... */
function RedefinirSenha({ token }: { token: string }) {
  const { t } = useI18n();
  const [senha, setSenha]         = useState("");
  const [confirma, setConfirma]   = useState("");
  const [pronto, setPronto]       = useState(false);
  const [loading, setLoading]     = useState(false);
  const [erro, setErro]           = useState<string | null>(null);

  async function enviar(e: React.FormEvent) {
    e.preventDefault();
    if (senha !== confirma) { setErro(t("senha.redefinir.naoConferem")); return; }
    setLoading(true); setErro(null);
    try {
      await api.post("/auth/reset-password", { token, password: senha });
      setPronto(true);
    } catch (err: any) {
      setErro(err?.response?.data?.message ?? t("senha.redefinir.erro"));
    } finally { setLoading(false); }
  }

  function irParaLogin() {
    // Troca a URL para não deixar o token no histórico do navegador.
    window.location.replace("/");
  }

  return (
    <div className={styles.loginPage}>
      <div className={styles.loginCard}>
        <div className={styles.loginLogo}>◈ CYBERAUDIT</div>
        <div className={styles.loginTitle}>{t("senha.redefinir.titulo")}</div>

        {pronto ? (
          <div className={styles.loginForm}>
            <div style={{ textAlign: "center", padding: "12px 0" }}>
              <div style={{ fontSize: 32, marginBottom: 8, color: "var(--secure)" }}>✓</div>
              <div style={{ color: "var(--text)", fontWeight: 600, marginBottom: 6 }}>{t("senha.redefinir.prontoTitulo")}</div>
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {t("senha.redefinir.prontoTexto")}
              </div>
            </div>
            <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} onClick={irParaLogin}>
              {t("senha.redefinir.irLogin")}
            </button>
          </div>
        ) : (
          <form className={styles.loginForm} onSubmit={enviar}>
            <div className={styles.formGroup}>
              <label className={styles.formLabel}>{t("senha.redefinir.nova")}</label>
              <input className={styles.formInput} type="password" value={senha} minLength={8}
                     onChange={e => setSenha(e.target.value)} placeholder={t("comum.phSenha")} required />
            </div>
            <div className={styles.formGroup}>
              <label className={styles.formLabel}>{t("senha.redefinir.confirme")}</label>
              <input className={styles.formInput} type="password" value={confirma} minLength={8}
                     onChange={e => setConfirma(e.target.value)} placeholder={t("comum.phSenha")} required />
            </div>
            <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 4 }}>
              {t("senha.redefinir.minimo")}
            </div>
            {erro && <div className={styles.errorBox}>{erro}</div>}
            <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={loading}>
              {loading ? t("comum.salvando") : t("senha.redefinir.titulo")}
            </button>
            <button type="button" className={styles.backLink} onClick={irParaLogin}>{t("comum.voltarLogin")}</button>
          </form>
        )}
      </div>
    </div>
  );
}

/**
 * Monta uma frase que contém links, sem picá-la no catálogo.
 *
 * "Li e aceito os {0} e a {1}" chega inteira ao tradutor, que pode reordenar as
 * partes — em inglês a ordem e as preposições são outras. Concatenar fragmentos
 * ("Li e aceito os " + link + " e a " + link) travaria a frase na gramática do
 * português.
 */
function fraseComLinks(texto: string, links: React.ReactNode[]): React.ReactNode[] {
  return texto.split(/(\{\d\})/).map((parte, i) => {
    const marca = parte.match(/^\{(\d)\}$/);
    return <span key={i}>{marca ? links[Number(marca[1])] : parte}</span>;
  });
}

function LoginPage({ onBack }: { onBack: () => void }) {
  const { t } = useI18n();
  const { login, register, verify2fa, resendEmailOtp } = useAuth();
  const [authTab, setAuthTab] = useState<"login" | "register" | "forgot">("login");
  const [termsModal, setTermsModal] = useState<"terms" | "privacy" | null>(null);

  // ── Login state ───────────────────────────────────────────────────────────
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // ── 2FA step ──────────────────────────────────────────────────────────────
  const [pending2fa, setPending2fa] = useState<TwoFactorPending | null>(null);
  const [twoFaMethod, setTwoFaMethod] = useState<string>("TOTP");
  const [twoFaCode, setTwoFaCode] = useState("");
  const [resendInfo, setResendInfo] = useState<string | null>(null);

  // ── Register state ────────────────────────────────────────────────────────
  const [rName, setRName] = useState("");
  const [rEmail, setREmail] = useState("");
  const [rPassword, setRPassword] = useState("");
  const [rConfirm, setRConfirm] = useState("");
  const [rTerms, setRTerms] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true); setError(null);
    try {
      const result = await login(email, password);
      if (result?.requires2fa) {
        setPending2fa(result);
        setTwoFaMethod(result.twoFactorMethods[0] ?? "TOTP");
      } else {
        onBack();
      }
    }
    catch (err: any) { setError(err?.response?.data?.message ?? err?.response?.data?.error ?? t("login.credenciaisInvalidas")); }
    finally { setLoading(false); }
  }

  async function handle2faSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!pending2fa) return;
    setLoading(true); setError(null);
    try {
      await verify2fa(pending2fa, twoFaCode.replace(/\s/g, ""), twoFaMethod);
      onBack();
    }
    catch (err: any) { setError(err?.response?.data?.message ?? t("login.2fa.codigoInvalido")); }
    finally { setLoading(false); }
  }

  async function handleResend() {
    if (!pending2fa) return;
    setResendInfo(null); setError(null);
    try { await resendEmailOtp(pending2fa); setResendInfo(t("login.2fa.reenviado")); }
    catch (err: any) {
      // O backend agora distingue "não consegui enviar" de erro genérico. Mostrar
      // a mensagem dele importa: antes a tela dizia "reenviado" mesmo quando nada
      // saía, e o usuário ficava tentando um código que não existia.
      setError(err?.response?.data?.message ?? t("login.2fa.falhaReenviar"));
    }
  }

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    if (rPassword !== rConfirm) { setError(t("login.senhasNaoCoincidem")); return; }
    if (rPassword.length < 8) { setError(t("login.senhaMinima")); return; }
    if (!rTerms) { setError(t("login.precisaAceitar")); return; }
    setLoading(true); setError(null);
    try {
      await register({
        name: rName.trim(),
        email: rEmail.trim().toLowerCase(),
        password: rPassword,
        accountType: "INDIVIDUAL",
        termsAccepted: true,
      });
      onBack();
    }
    catch (err: any) { setError(err?.response?.data?.message ?? t("login.erroCriarConta")); }
    finally { setLoading(false); }
  }

  // ── 2FA screen ────────────────────────────────────────────────────────────
  if (pending2fa) {
    const hasBoth = pending2fa.twoFactorMethods.length > 1;
    return (
      <div className={styles.loginPage}>
        <div className={styles.loginCard}>
          <div className={styles.loginLogo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>
          <div className={styles.loginTitle}>{t("login.2fa.titulo")}</div>
          <div className={styles.loginSub}>
            {twoFaMethod === "EMAIL"
              ? t("login.2fa.subEmail")
              : t("login.2fa.subApp")}
          </div>
          {hasBoth && (
            <div className={styles.tfMethodRow}>
              {pending2fa.twoFactorMethods.map(m => (
                <button key={m}
                  className={`${styles.tfMethodBtn} ${twoFaMethod === m ? styles.tfMethodBtnActive : ""}`}
                  onClick={() => { setTwoFaMethod(m); setError(null); }}>
                  {m === "TOTP" ? t("login.2fa.metodoApp") : t("login.2fa.metodoEmail")}
                </button>
              ))}
            </div>
          )}
          <form className={styles.loginForm} onSubmit={handle2faSubmit}>
            <div className={styles.formGroup}>
              <label className={styles.formLabel}>{t("login.2fa.codigo")}</label>
              <input className={`${styles.formInput} ${styles.tfCodeInput}`}
                type="text" inputMode="numeric" pattern="[\d ]{6,7}"
                value={twoFaCode} onChange={e => setTwoFaCode(e.target.value)}
                placeholder={twoFaMethod === "TOTP" ? "000000" : "000 000"}
                maxLength={7} autoFocus required />
            </div>
            {error && <div className={styles.errorBox}>{error}</div>}
            {resendInfo && <div className={styles.infoBox}>{resendInfo}</div>}
            <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={loading}>
              {loading ? t("login.2fa.verificando") : t("login.2fa.confirmar")}
            </button>
            {twoFaMethod === "EMAIL" && (
              <button type="button" className={styles.backLink} onClick={handleResend}>
                {t("login.2fa.reenviar")}
              </button>
            )}
          </form>
          <button className={styles.backLink} onClick={() => { setPending2fa(null); setTwoFaCode(""); setError(null); setResendInfo(null); }}>
            {t("comum.voltarLogin")}
          </button>
        </div>
      </div>
    );
  }

  return (
    <>
      {termsModal && <TermsModal type={termsModal} onClose={() => setTermsModal(null)} />}
      <div className={styles.loginPage}>
        <div className={styles.loginCard}>
          <div className={styles.loginLogo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>

          {/* Tabs */}
          <div className={styles.authTabs}>
            <button
              className={`${styles.authTab} ${authTab === "login" ? styles.authTabActive : ""}`}
              onClick={() => { setAuthTab("login"); setError(null); }}
            >{t("login.entrar")}</button>
            <button
              className={`${styles.authTab} ${authTab === "register" ? styles.authTabActive : ""}`}
              onClick={() => { setAuthTab("register"); setError(null); }}
            >{t("login.criarConta")}</button>
          </div>

          {/* ── Login form ── */}
          {authTab === "login" && (
            <form className={styles.loginForm} onSubmit={handleSubmit}>
              <div className={styles.formGroup}><label className={styles.formLabel}>{t("comum.email")}</label><input className={styles.formInput} type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder={t("comum.phEmail")} required /></div>
              <div className={styles.formGroup}><label className={styles.formLabel}>{t("comum.senha")}</label><input className={styles.formInput} type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder={t("comum.phSenha")} required /></div>
              {error && <div className={styles.errorBox}>{error}</div>}
              <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={loading}>{loading ? t("login.entrando") : t("login.entrar")}</button>
              <button type="button" className={styles.backLink} onClick={() => setAuthTab("forgot")}>{t("login.esqueci")}</button>
              <button type="button" className={styles.backLink} onClick={onBack}>{t("comum.voltarSemAuth")}</button>
            </form>
          )}

          {authTab === "forgot" && <EsqueciSenha onVoltar={() => setAuthTab("login")} />}

          {/* ── Register form ── */}
          {authTab === "register" && (
            <form className={styles.loginForm} onSubmit={handleRegister}>
              <div className={styles.formGroup}>
                <label className={styles.formLabel}>{t("login.nomeCompleto")}</label>
                <input className={styles.formInput} value={rName} onChange={e => setRName(e.target.value)} placeholder={t("login.phNome")} required />
              </div>
              <div className={styles.formGroup}>
                <label className={styles.formLabel}>{t("login.emailObrig")}</label>
                <input className={styles.formInput} type="email" value={rEmail} onChange={e => setREmail(e.target.value)} placeholder={t("comum.phEmail")} required />
              </div>
              <div className={styles.formGroup}>
                <label className={styles.formLabel}>{t("login.senhaObrig")}</label>
                <input className={styles.formInput} type="password" value={rPassword} onChange={e => setRPassword(e.target.value)} placeholder={t("login.phSenhaMinima")} required />
              </div>
              <div className={styles.formGroup}>
                <label className={styles.formLabel}>{t("login.confirmarSenha")}</label>
                <input className={styles.formInput} type="password" value={rConfirm} onChange={e => setRConfirm(e.target.value)} placeholder={t("login.phRepitaSenha")} required />
              </div>
              <label className={styles.termsRow}>
                <input type="checkbox" checked={rTerms} onChange={e => setRTerms(e.target.checked)} required />
                <span>
                  {fraseComLinks(t("login.aceitoTermos"), [
                    <button type="button" className={styles.termsLink} onClick={() => setTermsModal("terms")}>{t("login.termosDeUso")}</button>,
                    <button type="button" className={styles.termsLink} onClick={() => setTermsModal("privacy")}>{t("login.politica")}</button>,
                  ])}
                </span>
              </label>
              {error && <div className={styles.errorBox}>{error}</div>}
              <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`}
                disabled={loading || !rTerms}>
                {loading ? t("login.criandoConta") : t("login.criarConta")}
              </button>
              <button type="button" className={styles.backLink} onClick={onBack}>{t("comum.voltarSemAuth")}</button>
            </form>
          )}
        </div>
      </div>
    </>
  );
}

// ── Seletor de idioma ─────────────────────────────────────────────────────────

/**
 * Fica ao lado do tema, no header, e vale para VISITANTE também: a tela de planos
 * e o scan público são justamente o que o cliente estrangeiro vê antes de existir
 * conta dele.
 *
 * `flutuante` é para as telas que NÃO desenham o header — login, setup, convite,
 * redefinição de senha, página de status pública. Todas retornam antes dele, e
 * são justamente as primeiras que um estrangeiro vê: sem isto, ele chegaria numa
 * tela em português sem nenhuma forma de trocar.
 *
 * Trocar o idioma NÃO recarrega a página.
 *
 * Recarregava, e o motivo era razoável: o resultado do scan veio do Backend no
 * idioma anterior, e re-renderizar só a moldura deixa metade em cada idioma. Só
 * que o reload não resolvia isso — jogava o resultado fora. Quem tinha acabado de
 * escanear perdia o laudo e precisava rodar o scan de novo só por ter clicado em
 * "EN". Trocar de idioma passou a custar um scan.
 *
 * A interface inteira, incluindo os cards de módulo, vive no catálogo e troca na
 * hora. O que não troca é o texto dos achados, que o Backend monta no idioma da
 * requisição e o resultado guarda pronto. Para esse pedaço a tela avisa em que
 * idioma o laudo foi gerado e oferece refazer o scan — ver `resultado.idiomaAnterior`.
 * Avisar é honesto; recarregar apagava o trabalho do usuário para esconder o problema.
 */
/** Nome do idioma como o seletor o escreve — sempre no próprio idioma. */
function nomeDoIdioma(code: string): string {
  const achado = IDIOMAS.find(i => i.code === code || i.code.split("-")[0] === code);
  return achado?.label ?? code;
}

/**
 * Aviso de que o laudo na tela foi gerado em outro idioma.
 *
 * O Backend carimba `ScanResult.lang` com o idioma em que montou os textos dos
 * achados. A interface acompanha a troca de idioma; esse texto não, porque foi
 * guardado pronto. Avisar é o meio-termo honesto entre fingir que traduziu e
 * apagar o resultado — que era o que o reload fazia.
 *
 * Compara por SUBTAG: o carimbo vem "pt" e o idioma da tela é "pt-BR".
 *
 * `onRefazer` é opcional porque nem sempre existe conserto. No scan manual, refazer
 * é um clique. Num laudo de agendamento, não: aquele scan já passou, e reexecutar
 * produziria um relatório diferente, não a tradução do que está na tela.
 */
function AvisoIdiomaDoLaudo({ langDoLaudo, onRefazer, compacto = false }: {
  langDoLaudo?: string | null;
  onRefazer?: () => void;
  /** Dentro de modal: sem faixa de largura total, que ali fica deslocada. */
  compacto?: boolean;
}) {
  const { lang, t } = useI18n();

  // Sem carimbo não dá para afirmar nada: registro anterior a esta mudança.
  if (!langDoLaudo) return null;
  if (langDoLaudo.split("-")[0] === lang.split("-")[0]) return null;

  return (
    <div className={`${styles.langMismatch} ${compacto ? styles.langMismatchCompacto : ""}`}>
      <span>{t("resultado.idiomaAnterior", nomeDoIdioma(langDoLaudo))}</span>
      {onRefazer && (
        <button className={styles.backLink} onClick={onRefazer}>
          {t("resultado.refazerNoIdioma", nomeDoIdioma(lang))}
        </button>
      )}
    </div>
  );
}

function LanguagePicker({ flutuante = false }: { flutuante?: boolean }) {
  const { lang, setLang, t } = useI18n();

  return (
    <div
      className={`${styles.langPicker} ${flutuante ? styles.langPickerFloat : ""}`}
      role="group"
      aria-label={t("idioma.seletor")}
    >
      {IDIOMAS.map(i => (
        <button
          key={i.code}
          className={`${styles.langBtn} ${i.code === lang ? styles.langBtnActive : ""}`}
          onClick={() => { if (i.code !== lang) setLang(i.code); }}
          title={t("idioma.mudarPara", i.label)}
          aria-pressed={i.code === lang}
        >
          {i.short}
        </button>
      ))}
    </div>
  );
}

// ── Plans Modal ───────────────────────────────────────────────────────────────

/**
 * O cardápio vem de GET /billing/plans, montado a partir do enum Plan do Backend.
 *
 * Antes era uma lista paralela mantida aqui à mão, e ela envelheceu em silêncio:
 * quatro recursos criados no Backend nunca chegaram a esta tela — um deles o
 * principal diferencial pago — e os preços ficavam chumbados enquanto o Backend
 * já os lia de configuração.
 *
 * A API manda ESTADO (id + state + limit). O texto continua aqui porque é redação
 * de produto, e é o que a internacionalização vai traduzir depois.
 */

type PlanKey     = "FREE" | "PRO" | "ENTERPRISE";
type FeatureState = "YES" | "NO" | "VERIFIED_DOMAINS_ONLY";

interface ApiFeature {
  id: string;
  state: FeatureState;
  /** Quantidade quando o recurso é contável: -1 = ilimitado. null = liga/desliga. */
  limit: number | null;
}

interface ApiPlan {
  plan: PlanKey;
  /** null no FREE, que não se assina. */
  amount: number | null;
  currency: string;
  features: ApiFeature[];
}

/** Identidade do card. Nome, documento e recado não são diferença de plano. */
const PLAN_CARDS: Record<PlanKey, { nameKey: string; docKey: string; noteKey?: string }> = {
  FREE:       { nameKey: "planos.card.FREE.nome", docKey: "planos.card.cpfOpcional" },
  PRO:        { nameKey: "planos.card.PRO.nome",  docKey: "planos.card.cpfOpcional" },
  ENTERPRISE: {
    nameKey: "planos.card.ENTERPRISE.nome",
    docKey:  "planos.card.cnpjObrigatorio",
    // Multi-usuário fica fora da comparação de propósito: convite é liberado por
    // tipo de conta (InviteService), não por plano — uma conta Empresa no FREE já
    // monta o time. Por isso é nota do card, não linha de comparação.
    noteKey: "planos.card.ENTERPRISE.nota",
  },
};

/**
 * Rótulo de cada recurso. A chave vem do Backend; o texto sai do catálogo.
 *
 * Id desconhecido cai no próprio id, de propósito: recurso novo aparece feio na
 * tela em vez de sumir dela. Sumir em silêncio foi o problema original.
 */
function rotuloDoRecurso(
  f: ApiFeature,
  plano: PlanKey,
  t: (c: string, ...a: unknown[]) => string
): string {
  const soVerificado = f.state === "VERIFIED_DOMAINS_ONLY";
  switch (f.id) {
    case "FINDING_DETAIL":
      return t("recurso.FINDING_DETAIL");
    case "DAILY_SCANS":
      return f.limit === -1 ? t("recurso.DAILY_SCANS.ilimitado")
                            : t("recurso.DAILY_SCANS", f.limit);
    case "PDF_EXPORT":
      return soVerificado      ? t("recurso.PDF_EXPORT.verificados")
           : f.state === "YES" ? t("recurso.PDF_EXPORT.qualquer")
           :                     t("recurso.PDF_EXPORT");
    case "EMAIL_NOTIFY":
      return soVerificado ? t("recurso.EMAIL_NOTIFY.verificados")
                          : t("recurso.EMAIL_NOTIFY");
    case "CHANGES_MODULE":
      return t("recurso.CHANGES_MODULE");
    case "HISTORY_CHART":
      return t("recurso.HISTORY_CHART");
    case "SCHEDULED_SCANS":
      return f.limit === -1                ? t("recurso.SCHEDULED_SCANS.ilimitado")
           : f.limit != null && f.limit > 0 ? t("recurso.SCHEDULED_SCANS.n", f.limit)
           :                                  t("recurso.SCHEDULED_SCANS");
    case "DOMAIN_REGISTRATION":
      return t("recurso.DOMAIN_REGISTRATION");
    // Na Empresa o relatório é da equipe; nos cards pessoais, da conta.
    case "ACCOUNT_REPORTS":
      return plano === "ENTERPRISE" ? t("recurso.ACCOUNT_REPORTS.equipe")
                                    : t("recurso.ACCOUNT_REPORTS");
    case "ACTIVE_SCAN":
      return soVerificado      ? t("recurso.ACTIVE_SCAN.verificados")
           : f.state === "YES" ? t("recurso.ACTIVE_SCAN.qualquer")
           :                     t("recurso.ACTIVE_SCAN");
    default:
      return f.id;
  }
}

/** Preço formatado na moeda que a API informou. */
function precoDoPlano(p: ApiPlan, t: (c: string, ...a: unknown[]) => string): string {
  if (p.amount == null) return t("plano.gratis");
  const valor = formatarMoeda(p.amount, p.currency || "BRL");
  return t("plano.porMes", valor);
}

/** FREE não se assina. */
function ehPago(plano: PlanKey): boolean {
  return plano !== "FREE";
}

function PlansModal({ onClose }: { onClose: () => void }) {
  const { user, refreshUser } = useAuth();
  const { t } = useI18n();

  // Esta é a tela que afirma "Seu plano atual", então é a que menos pode estar
  // desatualizada. O plano pode ter mudado desde o login sem passar por aqui —
  // webhook confirmando a assinatura, cancelamento, pagamento recusado.
  useEffect(() => { void refreshUser(); }, [refreshUser]);

  const [planos, setPlanos]           = useState<ApiPlan[] | null>(null);
  const [erroCardapio, setErroCardapio] = useState(false);

  const carregarCardapio = useCallback(async () => {
    setErroCardapio(false);
    try {
      const res = await api.get<ApiPlan[]>("/billing/plans");
      setPlanos(res.data);
    } catch {
      // Sem lista de reserva de propósito. Um cardápio estático aqui voltaria a
      // envelhecer, e mostraria preço velho como se fosse o atual justamente
      // quando a API está fora. Errar em voz alta é melhor que mentir baixinho.
      setErroCardapio(true);
    }
  }, []);

  useEffect(() => { void carregarCardapio(); }, [carregarCardapio]);

  /**
   * O card atual sai do PLANO, nunca do tipo da conta. Toda conta nasce em
   * Plan.FREE — COMPANY inclusive (AuthService.buildAccountFromRegister) — então
   * derivar do tipo marcava o card Empresa como atual numa conta que ainda era
   * FREE, e o guard `!current` escondia o botão: a empresa não tinha como assinar
   * o plano Empresa. O tipo da conta vale para CNPJ e equipe, não para plano.
   */
  const currentPlan: PlanKey = user?.account?.plan ?? "FREE";

  const loggedIn = !!user;
  const [subError, setSubError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  // Plano + preço já formatado do card em que o cliente clicou "Assinar" — abre o
  // CheckoutModal (tela própria, Pix/cartão) em vez de redirecionar pro MP.
  const [checkout, setCheckout] = useState<{ plan: PlanKey; priceLabel: string } | null>(null);

  /**
   * O endpoint existia desde sempre e nenhuma tela chamava: quem assinava não
   * tinha como cancelar pelo produto.
   *
   * O texto avisa que o corte é imediato porque é o que BillingService.cancelSubscription
   * faz — grava CANCELLED e rebaixa a conta para FREE na hora, sem carência até o
   * fim do período já pago.
   */
  async function cancelar() {
    if (!confirm(t("planos.confirmarCancelamento"))) return;
    setCancelling(true); setSubError(null);
    try {
      await api.post("/billing/cancel");
      // Sem isto o cartão continuaria marcado como plano atual até um reload.
      await refreshUser();
    } catch (e: any) {
      setSubError(e?.response?.data?.message ?? t("planos.erroCancelar"));
    } finally {
      setCancelling(false);
    }
  }

  return (
    <div className={styles.modalOverlay} onClick={onClose}>
      <div className={`${styles.modal} ${styles.plansModal}`} onClick={e => e.stopPropagation()}>
        <div className={styles.plansModalHeader}>
          <span className={styles.plansModalTitle}>{t("planos.titulo")}</span>
          <button className={styles.modalClose} onClick={onClose}>✕</button>
        </div>

        {erroCardapio ? (
          <div className={styles.empty} style={{ padding: 32 }}>
            {t("planos.erroCarregar")}{" "}
            <button className={styles.backLink} onClick={() => void carregarCardapio()}>
              {t("planos.tentarDeNovo")}
            </button>
          </div>
        ) : planos === null ? (
          <div className={styles.empty} style={{ padding: 32 }}>{t("planos.carregando")}</div>
        ) : (
          <div className={styles.plansGrid}>
            {planos.map(p => {
              const card    = PLAN_CARDS[p.plan];
              const current = p.plan === currentPlan;
              const preco   = precoDoPlano(p, t);
              return (
                <div key={p.plan} className={`${styles.planCard} ${current ? styles.planCardCurrent : ""}`}>
                  {current && <div className={styles.planCurrentBadge}>{t("planos.atual")}</div>}
                  <div className={styles.planName}>{t(card.nameKey)}</div>
                  <div className={styles.planPrice}>{preco}</div>
                  <div className={styles.planDoc}>{t(card.docKey)}</div>
                  <ul className={styles.planFeatures}>
                    {p.features.map(f => {
                      const parcial = f.state === "VERIFIED_DOMAINS_ONLY";
                      const ligado  = f.state !== "NO";
                      return (
                        <li key={f.id} className={styles.planFeatureRow}>
                          {parcial
                            ? <span className={styles.partial}>◑</span>
                            : <span className={ligado ? styles.ok : styles.bad}>{ligado ? "✓" : "✗"}</span>
                          }
                          <span className={parcial ? styles.planFeaturePartial : ligado ? styles.planFeatureOn : styles.planFeatureOff}>
                            {rotuloDoRecurso(f, p.plan, t)}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                  {card.noteKey && <div className={styles.planNote}>{t(card.noteKey)}</div>}
                  {current && ehPago(p.plan) && loggedIn && (
                    <button
                      className={`${styles.btn} ${styles.btnDanger} ${styles.btnFull}`}
                      disabled={cancelling}
                      onClick={cancelar}
                    >
                      {cancelling ? t("planos.cancelando") : t("planos.cancelar")}
                    </button>
                  )}
                  {!current && (
                    ehPago(p.plan) ? (
                      loggedIn ? (
                        // Qualquer plano pago é assinável, não só o sugerido pelo tipo
                        // de conta: empresa pequena pode querer o Pro, e pessoa física
                        // pode querer os recursos do Empresa. O backend recusa o que
                        // não faz sentido (mesmo plano, ou downgrade sem cancelar).
                        <button
                          className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`}
                          onClick={() => setCheckout({ plan: p.plan, priceLabel: preco })}
                        >
                          {t("planos.assinar", preco)}
                        </button>
                      ) : (
                        <div className={styles.planCta}>{t("planos.loginParaAssinar")}</div>
                      )
                    ) : (
                      <div className={styles.planCta}>{t("plano.gratis")}</div>
                    )
                  )}
                </div>
              );
            })}
          </div>
        )}
        {subError && <div className={styles.errorBox} style={{ margin: "0 16px 16px" }}>{subError}</div>}
      </div>
      {checkout && (
        <CheckoutModal
          plan={checkout.plan}
          priceLabel={checkout.priceLabel}
          onClose={() => setCheckout(null)}
          onSuccess={async () => { setCheckout(null); await refreshUser(); }}
        />
      )}
    </div>
  );
}

// ── Checkout transparente (Pix + Cartão) ────────────────────────────────────
//
// "Transparente" quer dizer sem redirecionamento, não "sem SDK": o número do
// cartão e o CVV são montados pelo SDK do Mercado Pago dentro de um iframe
// deles mesmos (Secure Fields) — o React só estiliza o container ao redor.
// Isto nunca passa pelo nosso backend nem toca o DOM do CyberAudit; só o token
// de uso único que o SDK devolve é que chega no POST /billing/checkout/card.

declare global {
  interface Window { MercadoPago?: any }
}

let mpSdkPromise: Promise<void> | null = null;

/** Carrega o script do MP uma única vez, mesmo se várias abas do checkout montarem. */
function loadMercadoPagoSdk(): Promise<void> {
  if (window.MercadoPago) return Promise.resolve();
  if (mpSdkPromise) return mpSdkPromise;
  mpSdkPromise = new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://sdk.mercadopago.com/js/v2";
    script.onload = () => resolve();
    script.onerror = () => { mpSdkPromise = null; reject(new Error("sdk mp falhou")); };
    document.head.appendChild(script);
  });
  return mpSdkPromise;
}

/**
 * Cor do texto/placeholder pros Secure Fields (iframe de outra origem, não lê
 * as CSS variables da página). Valores copiados de `--text`/`--text-muted` do
 * App.module.css pra cada tema — se aquelas variáveis mudarem, atualizar aqui
 * também.
 */
function secureFieldStyle(): { color: string; placeholderColor: string; fontFamily: string; fontSize: string } {
  const light = document.documentElement.getAttribute("data-theme") === "light";
  return {
    color: light ? "#14212e" : "#b8ccde",
    placeholderColor: light ? "#8095a8" : "#344d62",
    fontFamily: "'JetBrains Mono', monospace",
    fontSize: "13px",
  };
}

interface PixCheckoutData {
  subscriptionId: string;
  paymentId: string;
  status: string;
  qrCode: string | null;
  qrCodeBase64: string | null;
  ticketUrl: string | null;
}

function PixCheckoutPanel({ plan, onSuccess }: { plan: PlanKey; onSuccess: () => void }) {
  const { t } = useI18n();
  const [cpf, setCpf]         = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError]     = useState<string | null>(null);
  const [pix, setPix]         = useState<PixCheckoutData | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [copied, setCopied]   = useState(false);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Some com o intervalo se o cliente fechar o modal no meio da espera — sem isto o
  // polling continuava batendo /billing/subscription indefinidamente em segundo plano.
  useEffect(() => () => { if (pollRef.current) clearInterval(pollRef.current); }, []);

  async function gerar() {
    const digits = cpf.replace(/\D/g, "");
    if (digits.length !== 11) { setError(t("checkout.cpfInvalido")); return; }
    setLoading(true); setError(null);
    try {
      const res = await api.post<PixCheckoutData>("/billing/checkout/pix", { plan, cpf: digits });
      setPix(res.data);
      pollRef.current = setInterval(async () => {
        try {
          const sub = await api.get("/billing/subscription");
          if (sub.status === 200 && sub.data?.status === "AUTHORIZED") {
            if (pollRef.current) clearInterval(pollRef.current);
            setConfirmed(true);
            onSuccess();
          }
        } catch { /* falha de rede pontual — o próximo tick tenta de novo */ }
      }, 4000);
    } catch (e: any) {
      setError(e?.response?.data?.message ?? t("checkout.erroGenerico"));
    } finally {
      setLoading(false);
    }
  }

  function copiar() {
    if (pix?.qrCode) {
      navigator.clipboard.writeText(pix.qrCode);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  }

  if (confirmed) {
    return <div className={styles.checkoutSuccess}>✓ {t("checkout.pixConfirmado")}</div>;
  }

  if (pix) {
    return (
      <div>
        {pix.qrCodeBase64 && (
          <img
            src={`data:image/png;base64,${pix.qrCodeBase64}`}
            alt="QR code Pix"
            className={styles.pixQrImage}
          />
        )}
        {pix.qrCode && (
          <div className={styles.tokenRow} style={{ marginBottom: 16 }}>
            <code className={styles.stepCode} style={{ flex: 1 }}>{pix.qrCode}</code>
            <button className={styles.copyBtn} onClick={copiar}>
              {copied ? t("posse.copiado") : t("comum.copiar")}
            </button>
          </div>
        )}
        <div className={styles.checkoutWaiting}>{t("checkout.aguardandoPagamento")}</div>
      </div>
    );
  }

  return (
    <div className={styles.formGroup}>
      <label className={styles.formLabel}>{t("checkout.cpfLabel")}</label>
      <input
        className={styles.formInput}
        value={cpf}
        onChange={e => setCpf(e.target.value)}
        placeholder="000.000.000-00"
        maxLength={14}
      />
      {error && <div className={styles.errorBox}>{error}</div>}
      <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={loading} onClick={gerar}>
        {loading ? t("checkout.gerando") : t("checkout.gerarPix")}
      </button>
    </div>
  );
}

function CardCheckoutPanel({ plan, onSuccess }: { plan: PlanKey; onSuccess: () => void }) {
  const { t } = useI18n();
  const publicKey = import.meta.env.VITE_MP_PUBLIC_KEY as string | undefined;

  const [ready, setReady]         = useState(false);
  const [error, setError]         = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [name, setName]           = useState("");
  const [cpf, setCpf]             = useState("");
  const [status, setStatus]       = useState<string | null>(null);
  const mpRef = useRef<any>(null);

  useEffect(() => {
    if (!publicKey) { setError(t("checkout.cartaoNaoConfigurado")); return; }
    let cancelado = false;
    loadMercadoPagoSdk()
      .then(() => {
        if (cancelado) return;
        // locale: "pt-BR" só afeta textos internos do SDK (validação, placeholder
        // default) — o layout visual continua sendo o nosso, via className abaixo.
        mpRef.current = new window.MercadoPago(publicKey, { locale: "pt-BR" });
        // Secure Fields são iframe de outra origem — não enxergam as CSS variables
        // da página, então sem isto o texto digitado sai na cor padrão do MP (escura
        // demais no tema escuro, quase ilegível contra o fundo). `style` tem que ir
        // aqui, nas opções de fields.create() — os @types da comunidade (e a doc)
        // dizem que "style" só existe em Field.update(), mas testado ao vivo (SDK
        // real, injetando um campo de teste via console): update() depois do evento
        // "ready" NÃO aplica nada, e passar style direto em create() funciona.
        const style = secureFieldStyle();
        for (const [field, container] of [
          ["cardNumber", "cko-card-number"],
          ["expirationDate", "cko-expiration-date"],
          ["securityCode", "cko-security-code"],
        ] as const) {
          mpRef.current.fields.create(field, {
            placeholder: field === "cardNumber" ? "0000 0000 0000 0000" : field === "expirationDate" ? "MM/AA" : "CVV",
            style,
          }).mount(container);
        }
        setReady(true);
      })
      .catch(() => { if (!cancelado) setError(t("checkout.erroCarregarSdk")); });
    return () => { cancelado = true; };
  }, [publicKey, t]);

  async function pagar() {
    if (!mpRef.current) return;
    const digits = cpf.replace(/\D/g, "");
    if (!name.trim())       { setError(t("checkout.nomeObrigatorio")); return; }
    // CPF é opcional aqui — confirmado ao vivo que o MP tokeniza sem identification
    // nenhuma (cliente de fora, sem CPF, também consegue pagar de cartão). Só valida
    // o tamanho se a pessoa digitou alguma coisa; vazio passa direto.
    if (digits.length > 0 && digits.length !== 11) { setError(t("checkout.cpfInvalido")); return; }

    setSubmitting(true); setError(null);
    try {
      // O número/CVV nunca passam por aqui — vêm direto dos Secure Fields pro SDK.
      const tokenResp = await mpRef.current.createCardToken({
        cardholderName: name.trim(),
        ...(digits.length === 11 ? { identificationType: "CPF", identificationNumber: digits } : {}),
      });
      const cardTokenId = tokenResp?.id;
      if (!cardTokenId) throw new Error("token ausente");

      const res = await api.post("/billing/checkout/card", { plan, cardTokenId });
      setStatus(res.data.status);
      if (res.data.status === "AUTHORIZED") onSuccess();
    } catch (e: any) {
      setError(e?.response?.data?.message ?? t("checkout.erroCartaoRecusado"));
    } finally {
      setSubmitting(false);
    }
  }

  if (status === "AUTHORIZED") {
    return <div className={styles.checkoutSuccess}>✓ {t("checkout.cartaoConfirmado")}</div>;
  }
  if (status === "PENDING") {
    return <div className={styles.checkoutWaiting}>{t("checkout.aguardandoPagamento")}</div>;
  }

  return (
    <div className={styles.formGroup}>
      {error && <div className={styles.errorBox}>{error}</div>}

      <label className={styles.formLabel}>{t("checkout.nomeCartao")}</label>
      <input className={styles.formInput} value={name} onChange={e => setName(e.target.value)}
        placeholder={t("checkout.nomeCartaoPlaceholder")} />

      <label className={styles.formLabel}>{t("checkout.cpfLabelCartao")}</label>
      <input className={styles.formInput} value={cpf} onChange={e => setCpf(e.target.value)}
        placeholder="000.000.000-00" maxLength={14} />

      <label className={styles.formLabel}>{t("checkout.numeroCartao")}</label>
      {/* Estes três divs ficam vazios até o SDK montar o iframe dentro — ver useEffect acima. */}
      <div id="cko-card-number" className={styles.secureField} />

      <div style={{ display: "flex", gap: 12 }}>
        <div style={{ flex: 1 }}>
          <label className={styles.formLabel}>{t("checkout.validade")}</label>
          <div id="cko-expiration-date" className={styles.secureField} />
        </div>
        <div style={{ flex: 1 }}>
          <label className={styles.formLabel}>CVV</label>
          <div id="cko-security-code" className={styles.secureField} />
        </div>
      </div>

      <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`}
        disabled={!ready || submitting} onClick={pagar}>
        {submitting ? t("checkout.processando") : t("checkout.pagar")}
      </button>
    </div>
  );
}

function CheckoutModal({ plan, priceLabel, onClose, onSuccess }: {
  plan: PlanKey; priceLabel: string; onClose: () => void; onSuccess: () => void;
}) {
  const { t } = useI18n();
  const [tab, setTab] = useState<"pix" | "card">("pix");
  const nomePlano = t(plan === "ENTERPRISE" ? "planos.card.ENTERPRISE.nome" : "planos.card.PRO.nome");

  return (
    <div className={styles.modalOverlay} onClick={onClose}>
      <div className={styles.modal} style={{ maxWidth: 480 }} onClick={e => e.stopPropagation()}>
        <div className={styles.plansModalHeader}>
          <span className={styles.plansModalTitle}>{t("checkout.titulo", nomePlano, priceLabel)}</span>
          <button className={styles.modalClose} onClick={onClose}>✕</button>
        </div>
        <div className={styles.checkoutTabs}>
          <button
            className={`${styles.checkoutTab} ${tab === "pix" ? styles.checkoutTabActive : ""}`}
            onClick={() => setTab("pix")}
          >
            Pix
          </button>
          <button
            className={`${styles.checkoutTab} ${tab === "card" ? styles.checkoutTabActive : ""}`}
            onClick={() => setTab("card")}
          >
            {t("checkout.cartao")}
          </button>
        </div>
        <div style={{ padding: 24 }}>
          {tab === "pix"
            ? <PixCheckoutPanel plan={plan} onSuccess={onSuccess} />
            : <CardCheckoutPanel plan={plan} onSuccess={onSuccess} />}
        </div>
      </div>
    </div>
  );
}

// ── Setup Wizard ──────────────────────────────────────────────────────────────

function formatCnpj(raw: string): string {
  const d = raw.replace(/\D/g, "").slice(0, 14);
  if (d.length <=  2) return d;
  if (d.length <=  5) return `${d.slice(0,2)}.${d.slice(2)}`;
  if (d.length <=  8) return `${d.slice(0,2)}.${d.slice(2,5)}.${d.slice(5)}`;
  if (d.length <= 12) return `${d.slice(0,2)}.${d.slice(2,5)}.${d.slice(5,8)}/${d.slice(8)}`;
  return `${d.slice(0,2)}.${d.slice(2,5)}.${d.slice(5,8)}/${d.slice(8,12)}-${d.slice(12)}`;
}

function SetupPage() {
  const { t } = useI18n();
  const [step, setStep]               = useState<1 | 2 | 3>(1);
  const [accountType, setAccountType] = useState<"COMPANY" | "INDIVIDUAL" | null>(null);

  // Empresa
  const [companyName,   setCompanyName]   = useState("");
  const [cnpj,          setCnpj]          = useState("");
  const [companyDomain, setCompanyDomain] = useState("");
  const [companySize,   setCompanySize]   = useState("1-10");

  // Individual
  const [profession, setProfession] = useState("");
  const [website,    setWebsite]    = useState("");

  // Comum (passo 2)
  const [country, setCountry] = useState("BR");

  // Pessoal (passo 3)
  const [name,     setName]     = useState("");
  const [email,    setEmail]    = useState("");
  const [password, setPassword] = useState("");
  const [confirm,  setConfirm]  = useState("");

  const [termsAccepted, setTermsAccepted] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error,   setError]   = useState<string | null>(null);

  function goNext() { setError(null); setStep(s => (s + 1) as 1 | 2 | 3); }
  function goBack() { setError(null); setStep(s => (s - 1) as 1 | 2 | 3); }

  function step2Valid(): boolean {
    if (accountType === "COMPANY") {
      return companyName.trim().length > 0 && cnpj.replace(/\D/g, "").length === 14;
    }
    return true;
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm)  { setError(t("login.senhasNaoCoincidem")); return; }
    if (password.length < 8)   { setError(t("login.senhaMinima")); return; }
    setLoading(true); setError(null);
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(),
        email: email.trim().toLowerCase(),
        password,
        accountType,
        country: country || undefined,
      };
      if (accountType === "COMPANY") {
        payload.companyName   = companyName.trim();
        payload.cnpj          = cnpj.replace(/\D/g, "");
        payload.companyDomain = companyDomain.trim() || undefined;
        payload.companySize   = companySize;
      } else {
        payload.profession = profession.trim() || undefined;
        payload.website    = website.trim() || undefined;
      }
      payload.termsAccepted = termsAccepted;
      const res = await api.post<{ token: string }>("/auth/setup", payload);
      setToken(res.data.token);
      window.location.href = "/";
    } catch (err: any) {
      setError(err?.response?.data?.message ?? t("setup.erro"));
    } finally {
      setLoading(false);
    }
  }

  const stepLabels = [t("setup.passo1"), t("setup.passo2"), t("setup.passo3")];

  return (
    <div className={styles.loginPage}>
      <div className={`${styles.loginCard} ${styles.setupCard}`}>
        <div className={styles.loginLogo}>
          <span className={styles.logoIcon}>◈</span>
          <span className={styles.logoText}>CyberAudit</span>
        </div>

        {/* Indicador de progresso */}
        <div className={styles.setupProgress}>
          {stepLabels.map((label, i) => {
            const n    = i + 1;
            const done = step > n;
            const active = step === n;
            return (
              <div key={label} className={styles.setupProgressStep}>
                <div className={`${styles.setupDot} ${active ? styles.setupDotActive : done ? styles.setupDotDone : ""}`}>
                  {done ? "✓" : n}
                </div>
                <span className={`${styles.setupDotLabel} ${active ? styles.setupDotLabelActive : ""}`}>{label}</span>
              </div>
            );
          })}
        </div>

        {/* Passo 1: Tipo de conta */}
        {step === 1 && (
          <>
            <div className={styles.loginTitle}>{t("setup.titulo")}</div>
            <div className={styles.loginSub}>{t("setup.subtitulo")}</div>
            <div className={styles.setupTypeGrid}>
              <button
                type="button"
                className={`${styles.setupTypeCard} ${accountType === "COMPANY" ? styles.setupTypeCardSelected : ""}`}
                onClick={() => setAccountType("COMPANY")}
              >
                <div className={styles.setupTypeIcon}>🏢</div>
                <div className={styles.setupTypeName}>{t("setup.empresa")}</div>
                <div className={styles.setupTypeDesc}>{t("setup.empresaDesc")}</div>
              </button>
              <button
                type="button"
                className={`${styles.setupTypeCard} ${accountType === "INDIVIDUAL" ? styles.setupTypeCardSelected : ""}`}
                onClick={() => setAccountType("INDIVIDUAL")}
              >
                <div className={styles.setupTypeIcon}>👤</div>
                <div className={styles.setupTypeName}>{t("setup.individual")}</div>
                <div className={styles.setupTypeDesc}>{t("setup.individualDesc")}</div>
              </button>
            </div>
            <button
              className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`}
              disabled={!accountType}
              onClick={goNext}
            >
              {t("setup.continuar")}
            </button>
          </>
        )}

        {/* Passo 2: Detalhes da conta */}
        {step === 2 && (
          <form onSubmit={e => { e.preventDefault(); if (step2Valid()) goNext(); }}>
            <div className={styles.loginTitle}>
              {accountType === "COMPANY" ? t("setup.dadosEmpresa") : t("setup.dadosProfissionais")}
            </div>
            {accountType === "COMPANY" ? (
              <>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("setup.nomeEmpresa")}</label><input className={styles.formInput} value={companyName} onChange={e => setCompanyName(e.target.value)} placeholder={t("setup.phNomeEmpresa")} required /></div>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("setup.cnpj")}</label><input className={styles.formInput} value={cnpj} onChange={e => setCnpj(formatCnpj(e.target.value))} placeholder="XX.XXX.XXX/XXXX-XX" maxLength={18} required /></div>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("setup.dominioPrincipal")}</label><input className={styles.formInput} value={companyDomain} onChange={e => setCompanyDomain(e.target.value)} placeholder={t("setup.phDominioPrincipal")} /></div>
                <div className={styles.formGroup}>
                  <label className={styles.formLabel}>{t("setup.tamanhoEmpresa")}</label>
                  <select className={styles.formInput} value={companySize} onChange={e => setCompanySize(e.target.value)}>
                    <option value="1-10">{t("setup.funcionarios", "1–10")}</option>
                    <option value="11-50">{t("setup.funcionarios", "11–50")}</option>
                    <option value="51-200">{t("setup.funcionarios", "51–200")}</option>
                    <option value="201+">{t("setup.funcionarios", "201+")}</option>
                  </select>
                </div>
              </>
            ) : (
              <>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("setup.profissao")}</label><input className={styles.formInput} value={profession} onChange={e => setProfession(e.target.value)} placeholder={t("setup.phProfissao")} /></div>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("setup.website")}</label><input className={styles.formInput} value={website} onChange={e => setWebsite(e.target.value)} placeholder={t("setup.phWebsite")} /></div>
              </>
            )}
            <div className={styles.formGroup}>
              <label className={styles.formLabel}>{t("setup.pais")}</label>
              <select className={styles.formInput} value={country} onChange={e => setCountry(e.target.value)}>
                <option value="BR">Brasil</option>
                <option value="PT">Portugal</option>
                <option value="US">United States</option>
                <option value="OTHER">{t("setup.paisOutro")}</option>
              </select>
            </div>
            {error && <div className={styles.errorBox}>{error}</div>}
            <div className={styles.setupBtnRow}>
              <button type="button" className={`${styles.btn} ${styles.btnGhost}`} onClick={goBack}>{t("setup.voltar")}</button>
              <button type="submit" className={`${styles.btn} ${styles.btnScan}`} disabled={!step2Valid()}>{t("setup.continuarSeta")}</button>
            </div>
          </form>
        )}

        {/* Passo 3: Dados de acesso */}
        {step === 3 && (
          <form className={styles.loginForm} onSubmit={handleSubmit}>
            <div className={styles.loginTitle}>{t("setup.dadosAcesso")}</div>
            <div className={styles.loginSub}>{t("setup.subAcesso")}</div>
            <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.nomeCompleto")}</label><input className={styles.formInput} value={name} onChange={e => setName(e.target.value)} placeholder={t("setup.phNomeCompleto")} required /></div>
            <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.emailObrig")}</label><input className={styles.formInput} type="email" value={email} onChange={e => setEmail(e.target.value)} placeholder={t("setup.phEmailAdmin")} required /></div>
            <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.senhaObrig")}</label><input className={styles.formInput} type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder={t("login.phSenhaMinima")} required /></div>
            <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.confirmarSenha")}</label><input className={styles.formInput} type="password" value={confirm} onChange={e => setConfirm(e.target.value)} placeholder={t("login.phRepitaSenha")} required /></div>
            <label className={styles.termsCheck}>
              <input type="checkbox" checked={termsAccepted} onChange={e => setTermsAccepted(e.target.checked)} required />
              <span>{fraseComLinks(t("setup.aceiteLgpd"), [
                <strong>{t("login.termosDeUso")}</strong>,
                <strong>{t("login.politica")}</strong>,
              ])}</span>
            </label>
            {error && <div className={styles.errorBox}>{error}</div>}
            <div className={styles.setupBtnRow}>
              <button type="button" className={`${styles.btn} ${styles.btnGhost}`} onClick={goBack} disabled={loading}>{t("setup.voltar")}</button>
              <button type="submit" className={`${styles.btn} ${styles.btnScan}`}
                disabled={loading || !name.trim() || !email.trim() || !password || !confirm || !termsAccepted}>
                {loading ? t("setup.configurando") : t("setup.finalizar")}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}

// ── Accept Invite Page ────────────────────────────────────────────────────────

function AcceptInvitePage({ token }: { token: string }) {
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [termsAccepted, setTermsAccepted] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (password !== confirm) { setError(t("login.senhasNaoCoincidem")); return; }
    if (password.length < 6) { setError(t("convite.senhaMinima")); return; }
    if (!termsAccepted) { setError(t("convite.precisaAceitar")); return; }
    setLoading(true); setError(null);
    try { await api.post(`/auth/accept-invite/${token}`, { name, password, termsAccepted }); setSuccess(true); setTimeout(() => { window.location.href = "/"; }, 2000); }
    catch (err: any) { setError(err?.response?.data?.message ?? t("convite.invalido")); }
    finally { setLoading(false); }
  }
  if (success) return (<div className={styles.loginPage}><div className={styles.loginCard}><div className={styles.loginLogo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div><div className={styles.loginTitle} style={{ color: "var(--secure)" }}>{t("convite.criadaTitulo")}</div><div className={styles.loginSub}>{t("convite.redirecionando")}</div></div></div>);
  return (
    <div className={styles.loginPage}><div className={styles.loginCard}>
      <div className={styles.loginLogo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>
      <div className={styles.loginTitle}>{t("convite.titulo")}</div>
      <div className={styles.loginSub}>{t("convite.subtitulo")}</div>
      <form className={styles.loginForm} onSubmit={handleSubmit}>
        <div className={styles.formGroup}><label className={styles.formLabel}>{t("convite.nomeCompleto")}</label><input className={styles.formInput} value={name} onChange={e => setName(e.target.value)} placeholder={t("login.phNome")} /></div>
        <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.senhaObrig")}</label><input className={styles.formInput} type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder={t("convite.phSenhaMinima")} required /></div>
        <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.confirmarSenha")}</label><input className={styles.formInput} type="password" value={confirm} onChange={e => setConfirm(e.target.value)} placeholder={t("login.phRepitaSenha")} required /></div>
        <label className={styles.termsCheck}>
          <input type="checkbox" checked={termsAccepted} onChange={e => setTermsAccepted(e.target.checked)} required />
          <span>{fraseComLinks(t("setup.aceiteLgpd"), [
            <strong>{t("login.termosDeUso")}</strong>,
            <strong>{t("login.politica")}</strong>,
          ])}</span>
        </label>
        {error && <div className={styles.errorBox}>{error}</div>}
        <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={loading || !termsAccepted}>{loading ? t("login.criandoConta") : t("convite.criar")}</button>
      </form>
    </div></div>
  );
}

// ── Invite Item Row ───────────────────────────────────────────────────────────

function InviteItemRow({ inv, onRevoke, roleBadge }: { inv: InviteDto; onRevoke: () => void; roleBadge: (r: string) => React.ReactNode; }) {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const link = inv.acceptLink ? `${window.location.origin}${inv.acceptLink}` : null;
  function copyLink() { if (!link) return; navigator.clipboard.writeText(link); setCopied(true); setTimeout(() => setCopied(false), 2000); }
  return (
    <div className={styles.inviteItem} style={{ flexDirection: "column", alignItems: "stretch", gap: 0 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", cursor: "pointer" }} onClick={() => setExpanded(o => !o)}>
        <div className={styles.inviteItemLeft}>
          <div className={styles.inviteItemName}>{inv.name}</div>
          <code className={styles.code}>{inv.email}</code>
          <div className={styles.inviteItemMeta}>{roleBadge(inv.role)}<span className={styles.muted}>{t("convite.expira", formatarData(inv.expiresAt))}</span></div>
        </div>
        <div className={styles.actionBtns} onClick={e => e.stopPropagation()}>
          <span className={`${styles.chevron} ${expanded ? styles.chevronOpen : ""}`} style={{ fontSize: 20, color: "var(--text-dim)", cursor: "pointer", padding: "0 6px" }} onClick={() => setExpanded(o => !o)}>›</span>
          <button className={`${styles.btn} ${styles.btnDanger}`} onClick={onRevoke}>{t("convite.revogar")}</button>
        </div>
      </div>
      {expanded && (
        <div style={{ marginTop: 10, padding: 12, background: "var(--surface3)", borderRadius: "var(--radius)", display: "flex", flexDirection: "column", gap: 10, borderTop: "1px solid var(--border)" }}>
          <div>
            <div style={{ fontSize: 10, letterSpacing: 1, color: "var(--text-muted)", marginBottom: 6 }}>{t("convite.linkAceite")}</div>
            {link ? (<div className={styles.tokenRow}><code className={styles.stepCode} style={{ flex: 1, fontSize: 11, wordBreak: "break-all" }}>{link}</code><button className={styles.copyBtn} onClick={copyLink}>{copied ? "✓" : t("comum.copiarLink")}</button></div>) : <span style={{ fontSize: 11, color: "var(--text-muted)" }}>{t("convite.linkIndisponivel")}</span>}
          </div>
          <div style={{ display: "flex", gap: 20, fontSize: 11, color: "var(--text-dim)", flexWrap: "wrap" }}>
            <span>{t("convite.convidadoPor")} <strong style={{ color: "var(--text)" }}>{inv.invitedByName}</strong></span>
            {inv.jobTitle && <span>{t("convite.cargo")} <strong style={{ color: "var(--text)" }}>{inv.jobTitle}</strong></span>}
          </div>
        </div>
      )}
    </div>
  );
}



// ── Schedule Scan Detail Modal ────────────────────────────────────────────────

function ScheduleScanDetailModal({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useI18n();
  const [result, setResult] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError]     = useState<string | null>(null);
  const [sec, setSec]         = useState("issues");

  useEffect(() => {
    api.get<ScanResult>(`/history/${id}/result`)
      .then(r => { setResult(r.data); setLoading(false); })
      .catch(() => { setError(t("agenda.detalhe.erro")); setLoading(false); });
  }, [id]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) { if (e.key === "Escape") onClose(); }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  function handleBackdrop(e: React.MouseEvent) {
    if ((e.target as HTMLElement).dataset.overlay) onClose();
  }

  const TABS: [string, string][] = [
    ["issues",    t("agenda.detalhe.issues")],
    ["transport", t("agenda.detalhe.tls")],
    ["headers",   t("agenda.detalhe.headers")],
    ["dns",       t("agenda.detalhe.dns")],
    ["tech",      t("agenda.detalhe.tech")],
    ["cookies",   t("agenda.detalhe.cookies")],
    ["ports",     t("agenda.detalhe.portas")],
  ];

  return (
    <div className={styles.modalOverlay} data-overlay="1" onClick={handleBackdrop}>
      <div className={styles.modal} style={{ maxWidth: 720 }}>
        <div className={styles.modalHeader}>
          <div className={styles.modalTitleRow}>
            <span className={styles.modalIconLg}>◈</span>
            <span className={styles.modalTitleText}>{t("agenda.detalhe.titulo")}</span>
          </div>
          <button className={styles.modalClose} onClick={onClose}>✕</button>
        </div>

        {loading && <div className={styles.empty} style={{ padding: "2rem" }}>{t("app.carregando")}</div>}
        {error   && <div className={styles.errorBox} style={{ margin: "1rem" }}>{error}</div>}

        {result && (() => {
          const r  = result;
          const sc = r.score;
          return (
            <div style={{ padding: "1.25rem" }}>

              {/* Sem `onRefazer` de propósito: este scan já passou. Reexecutar daria
                  um relatório novo, não a tradução deste — e o que está na tela é o
                  registro daquela execução. Aqui o aviso só explica. */}
              <AvisoIdiomaDoLaudo langDoLaudo={r.lang} compacto />

              {/* ── Score header ── */}
              <div style={{ display: "flex", alignItems: "center", gap: "1.5rem", marginBottom: "1.25rem" }}>
                <ScoreGauge score={sc.score} risk={sc.riskLevel} />
                <div>
                  <div style={{ fontWeight: 700, fontSize: "1rem", marginBottom: 6 }}>{r.url}</div>
                  <span className={`${styles.tag} ${riskColor(sc.riskLevel)}`}>{sc.riskLevel}</span>
                  {r.activeMode && <span className={`${styles.tag} ${styles.info}`} style={{ marginLeft: 6 }}>{t("selo.ativo")}</span>}
                  {sc.notes?.map((n, i) => (
                    <div key={i} className={styles.note} style={{ marginTop: 4 }}>{n}</div>
                  ))}
                </div>
              </div>

              {/* ── Section tabs ── */}
              <div style={{ display: "flex", gap: 5, flexWrap: "wrap", marginBottom: "1rem", borderBottom: "1px solid var(--border)", paddingBottom: "0.75rem" }}>
                {TABS.map(([key, label]) => (
                  <button key={key} onClick={() => setSec(key)}
                    className={`${styles.btn} ${sec === key ? styles.btnScan : styles.btnGhost}`}
                    style={{ fontSize: "0.72rem", padding: "3px 10px" }}>
                    {label}
                  </button>
                ))}
              </div>

              {/* ── Issues ── */}
              {sec === "issues" && (
                sc.issues?.length
                  ? <div className={styles.issuesList}>{sc.issues.map((i, idx) => <IssueItem key={`${i.id}-${idx}`} issue={i} />)}</div>
                  : <div className={styles.empty}>{t("resultado.semIssues")}</div>
              )}

              {/* ── TLS / SSL ── */}
              {sec === "transport" && <TransportCardsPanel r={r} />}

              {/* ── Headers ── */}
              {sec === "headers" && <HeaderCardsPanel headers={r.headers ?? {}} host={r.analyzedHost ?? (r.finalUrl ?? r.url ?? "").replace(/^https?:\/\//, "").split("/")[0]} related={r.relatedHostHeaders} managedPlatform={r.managedPlatform} />}

              {/* ── DNS ── */}
              {sec === "dns" && <DnsCardsPanel r={r} />}

              {/* ── Tech ── */}
              {sec === "tech" && <TechCardsPanel tf={r.techFingerprint} />}

              {/* ── Cookies ── */}
              {sec === "cookies" && <CookieCardsPanel cookies={r.cookieIssues ?? []} />}

              {/* ── Ports ── */}
              {sec === "ports" && (
                r.openPorts?.length
                  ? <FindingCardsPanel
                      emptyMsg={t("agenda.detalhe.semPortasAbertas")}
                      items={r.openPorts.map((p: any, i: number) => ({
                        id: `port-${i}`, title: String(p.port), severity: p.severity,
                        summary: p.service ?? t("agenda.detalhe.servicoDesconhecido"),
                        details: [{ label: t("col.porta"), value: String(p.port) }, { label: t("col.servico"), value: p.service ?? "—" }],
                      }))}
                    />
                  : <div className={styles.empty}>{t("agenda.detalhe.semPortas")}</div>
              )}

            </div>
          );
        })()}
      </div>
    </div>
  );
}

// ── Schedules Page ────────────────────────────────────────────────────────────

function SchedulesPage() {
  const { user } = useAuth();
  const { t } = useI18n();
  // Agendar já é PRO+, então o e-mail está sempre liberado aqui — o que pode
  // barrar é o domínio: no Pro pessoal, só os verificados.
  const reportVerifiedOnly = user?.account?.reportOnVerifiedOnly === true;
  // Fuso em que a hora escolhida sera lida — o mesmo que o backend congela no
  // agendamento. Sem conta com fuso gravado, o do proprio navegador.
  const fusoDaConta = user?.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone;
  const [schedules, setSchedules]   = useState<ScheduledScanDto[]>([]);
  const [loading, setLoading]       = useState(true);
  const [host, setHost]             = useState("");
  const [frequency, setFrequency]   = useState<"DAILY" | "WEEKLY">("DAILY");
  const [hour, setHour]             = useState(8);
  // Dominios ja registrados viram sugestao no campo: o agendamento passa a nascer
  // de um dominio conhecido, e o caminho e adicionado por cima dele.
  const [dominios, setDominios]     = useState<DomainDto[]>([]);
  const [notifyEmail, setNotifyEmail] = useState(false);
  const [activeMode, setActiveMode] = useState(false);
  const [creating, setCreating]     = useState(false);
  const [error, setError]           = useState<string | null>(null);

  // history per host
  // Expansao por AGENDAMENTO, nao por host: com a raiz e o /login do mesmo
  // dominio agendados, chavear por host abria os dois historicos juntos.
  const [expandedId, setExpandedId]         = useState<string | null>(null);
  const hostInputRef                        = useRef<HTMLInputElement>(null);
  // Familias comecam recolhidas: a lista mostra so os dominios, e o clique no
  // dominio abre os caminhos dele. Varias podem ficar abertas ao mesmo tempo.
  const [familiasAbertas, setFamiliasAbertas] = useState<Set<string>>(new Set());
  const [hostHistory, setHostHistory]       = useState<Record<string, HistorySummary[]>>({});
  const [historyLoading, setHistoryLoading] = useState<Record<string, boolean>>({});

  // detail modal
  const [detailId, setDetailId] = useState<string | null>(null);

  async function load() {
    try {
      const res = await api.get<ScheduledScanDto[]>("/scheduled-scans");
      setSchedules(res.data);
    } catch { setError(t("agenda.erroCarregar")); }
    finally { setLoading(false); }
  }

  useEffect(() => { load(); }, []);
  useEffect(() => { api.get<DomainDto[]>("/domains").then(r => setDominios(r.data)).catch(() => {}); }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (!host.trim()) return;
    setCreating(true); setError(null);
    try {
      await api.post("/scheduled-scans", {
        host: host.trim(), active: activeMode, frequency,
        preferredHour: hour, notifyEmail,
      });
      // Abre a familia do agendamento novo: recolhida, a confirmacao de que ele
      // entrou ficaria escondida.
      const nova = familiaDaUrl(host);
      setFamiliasAbertas(prev => new Set(prev).add(nova));
      setHost(""); await load();
    } catch (err: any) {
      setError(err?.response?.data?.message ?? t("agenda.erroCriar"));
    } finally { setCreating(false); }
  }

  async function toggle(id: string) {
    try { await api.patch(`/scheduled-scans/${id}/toggle`); await load(); }
    catch { setError(t("agenda.erroAtualizar")); }
  }

  async function remove(id: string) {
    if (!confirm(t("agenda.confirmaRemover"))) return;
    try { await api.delete(`/scheduled-scans/${id}`); await load(); }
    catch { setError(t("agenda.erroRemover")); }
  }

  async function toggleHistory(s: ScheduledScanDto) {
    if (expandedId === s.id) { setExpandedId(null); return; }
    setExpandedId(s.id);
    if (hostHistory[s.id]) return; // ja carregado
    setHistoryLoading(p => ({ ...p, [s.id]: true }));
    try {
      // Filtra pelo caminho do agendamento — a raiz manda "/" para NAO trazer
      // os scans dos outros caminhos da mesma familia.
      const caminho = encodeURIComponent(s.path || "/");
      const res = await api.get<HistorySummary[]>(`/history/${s.host}?origin=SCHEDULED&path=${caminho}`);
      setHostHistory(p => ({ ...p, [s.id]: res.data.slice(0, 10) }));
    } catch {
      setHostHistory(p => ({ ...p, [s.id]: [] }));
    } finally {
      setHistoryLoading(p => ({ ...p, [s.id]: false }));
    }
  }

  // ── Familias ─────────────────────────────────────────────────────────────
  // Regra em src/agendamento.ts (testada): dominio sem "www.", raiz primeiro.
  const familias = useMemo(() => agruparFamilias(schedules), [schedules]);

  const algumaAberta = familias.some(([f]) => familiasAbertas.has(f));

  function alternarAberta(familia: string) {
    setFamiliasAbertas(prev => {
      const n = new Set(prev);
      if (n.has(familia)) n.delete(familia); else n.add(familia);
      return n;
    });
  }

  /** Abre o formulario ja com o dominio da familia — basta completar o caminho. */
  function adicionarNaFamilia(host: string) {
    setHost(`${host}/`);
    hostInputRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    hostInputRef.current?.focus();
  }

  /**
   * Pausa a familia inteira se houver algum ativo; retoma se todos estiverem
   * pausados. Chama o toggle so em quem precisa mudar, porque o endpoint INVERTE
   * o estado — mandar para todos religaria os que ja estavam pausados.
   */
  async function alternarFamilia(lista: ScheduledScanDto[]) {
    const alvo = !lista.some(s => s.enabled);
    try {
      await Promise.all(lista.filter(s => s.enabled !== alvo)
        .map(s => api.patch(`/scheduled-scans/${s.id}/toggle`)));
      await load();
    } catch { setError(t("agenda.erroAtualizar")); }
  }

  function fmtDate(d: string | null) {
    if (!d) return "—";
    return formatarDataHora(d, { dateStyle: "short", timeStyle: "short" });
  }

  function scoreBadgeCls(score: number) {
    if (score >= 80) return styles.secure;
    if (score >= 60) return styles.low;
    if (score >= 40) return styles.warning;
    if (score >= 20) return styles.high;
    return styles.critical;
  }

  return (
    <div className={styles.adminWrap}>
      <h2 className={styles.adminTitle}>{t("agenda.titulo")}</h2>

      {/* Formulário de criação */}
      <form onSubmit={create} className={styles.scheduleForm}>
        <input
          className={styles.urlInput}
          value={host}
          onChange={e => setHost(e.target.value)}
          placeholder={t("scan.placeholder")}
          disabled={creating}
          list="dominios-registrados"
          ref={hostInputRef}
        />
        {/* Dominios ja registrados aparecem como sugestao — o campo continua
            aceitando texto livre para quem ainda nao registrou nenhum. */}
        <datalist id="dominios-registrados">
          {dominios.map(d => <option key={d.id} value={d.host} />)}
        </datalist>
        <select
          className={styles.roleSelect}
          value={frequency}
          onChange={e => setFrequency(e.target.value as "DAILY" | "WEEKLY")}
          disabled={creating}
        >
          <option value="DAILY">{t("agenda.diario")}</option>
          <option value="WEEKLY">{t("agenda.semanal")}</option>
        </select>
        <select
          className={styles.roleSelect}
          value={hour}
          onChange={e => setHour(Number(e.target.value))}
          disabled={creating}
        >
          {Array.from({ length: 24 }, (_, i) => (
            <option key={i} value={i}>{String(i).padStart(2, "0")}:00</option>
          ))}
        </select>
        <label className={styles.toggle} title={reportVerifiedOnly
          ? t("scan.emailSoVerificados")
          : t("agenda.emailAoConcluir")}>
          <input type="checkbox" checked={notifyEmail} onChange={e => setNotifyEmail(e.target.checked)} disabled={creating} />
          <span className={styles.toggleLabel}>EMAIL</span>
        </label>
        <label className={styles.toggle} title={t("agenda.modoAtivo")}>
          <input type="checkbox" checked={activeMode} onChange={e => setActiveMode(e.target.checked)} disabled={creating} />
          <span className={styles.toggleLabel} style={{ color: activeMode ? "var(--warning)" : undefined }}>ACTIVE</span>
        </label>
        <button className={`${styles.btn} ${styles.btnScan}`} type="submit" disabled={creating || !host.trim()}>
          {creating ? "..." : t("agenda.agendar")}
        </button>
      </form>

      {/* A hora do agendamento vale no fuso da conta (ver TimeZoneSection), nao mais em UTC fixo. */}
      <div className={styles.muted} style={{ fontSize: 11, marginTop: 6 }}>
        {t("agenda.fusoDaConta", fusoDaConta)}
      </div>

      {error && <div className={styles.errorBox}>{error}</div>}

      {loading ? (
        <div className={styles.empty}>{t("app.carregando")}</div>
      ) : schedules.length === 0 ? (
        <div className={styles.empty}>{t("agenda.vazio")}</div>
      ) : (
        <table className={styles.userTable}>
          {algumaAberta && (
          <thead>
            <tr>
              <th>{t("agenda.caminho")}</th>
              <th>{t("agenda.frequencia")}</th>
              <th>{t("agenda.proximoScan")}</th>
              <th>{t("agenda.ultimoScan")}</th>
              <th>Email</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          )}
          <tbody>
            {familias.map(([familia, lista]) => (
            <Fragment key={familia}>
            {/* Cabecalho da familia: o dominio, quantos caminhos ele tem e as acoes
                que valem para o grupo todo. */}
            <tr>
              <td colSpan={7} style={{ padding: "14px 8px 6px", borderBottom: "1px solid var(--border)" }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
                  <button
                    onClick={() => alternarAberta(familia)}
                    aria-expanded={familiasAbertas.has(familia)}
                    title={familiasAbertas.has(familia) ? t("agenda.recolher") : t("agenda.expandir")}
                    style={{
                      display: "flex", alignItems: "center", gap: 10,
                      background: "transparent", border: "none", padding: 0, cursor: "pointer",
                    }}
                  >
                    <span style={{ color: "var(--text-muted)", fontSize: 11, width: 10 }}>
                      {familiasAbertas.has(familia) ? "▾" : "▸"}
                    </span>
                    <code style={{ color: "var(--accent)", fontFamily: "var(--mono)", fontSize: 13, fontWeight: 700 }}>
                      {familia}
                    </code>
                    <span className={`${styles.tag} ${styles.info}`}>
                      {t("agenda.nAgendamentos", lista.length)}
                    </span>
                  </button>
                  <div className={styles.actionBtns}>
                    <button
                      className={`${styles.btn} ${styles.btnGhost}`}
                      style={{ fontSize: 11 }}
                      onClick={() => adicionarNaFamilia(lista[0].host)}
                      title={t("agenda.adicionarCaminhoAjuda")}
                    >
                      {t("agenda.adicionarCaminho")}
                    </button>
                    {lista.length > 1 && (
                      <button
                        className={`${styles.btn} ${styles.btnGhost}`}
                        style={{ fontSize: 11 }}
                        onClick={() => alternarFamilia(lista)}
                      >
                        {lista.some(s => s.enabled) ? t("agenda.pausarTodos") : t("agenda.retomarTodos")}
                      </button>
                    )}
                  </div>
                </div>
              </td>
            </tr>
            {familiasAbertas.has(familia) && lista.map(s => (
              <Fragment key={s.id}>
                <tr key={s.id}>
                  <td>
                    <button
                      className={`${styles.btn} ${styles.btnGhost}`}
                      style={{ fontFamily: "var(--mono)", fontSize: "0.78rem", padding: "2px 8px" }}
                      onClick={() => toggleHistory(s)}
                      title={t("agenda.verHistorico")}
                    >
                      {expandedId === s.id ? "▾" : "▸"} {s.path && s.path !== "/" ? s.path : t("changes.raiz")}
                    </button>
                  </td>
                  <td>
                    {s.frequency === "DAILY" ? t("agenda.diario") : t("agenda.semanal")} {String(s.preferredHour).padStart(2, "0")}:00 {s.timezone ?? "UTC"}
                    {/* Modo sempre visivel: antes "passivo" era a AUSENCIA do selo, e o
                        "Ativo" da coluna Status parecia responder por ele. */}
                    {s.active
                      ? <span className={`${styles.tag} ${styles.warning}`} style={{ marginLeft: 6, fontSize: "0.65rem" }} title={t("agenda.modoAtivo")}>ACTIVE</span>
                      : <span className={styles.tag} style={{ marginLeft: 6, fontSize: "0.65rem", color: "var(--text-muted)" }} title={t("agenda.modoPassivo")}>PASSIVE</span>}
                  </td>
                  <td className={styles.muted}>{fmtDate(s.nextRun)}</td>
                  <td className={styles.muted}>{fmtDate(s.lastRun)}</td>
                  <td>{s.notifyEmail ? <span className={styles.ok}>✓</span> : <span className={styles.muted}>—</span>}</td>
                  <td>
                    {/* "Agendado", e nao "Ativo": aqui a pergunta e se a rotina roda ou esta
                        pausada. "Ativo" colidia com o modo ACTIVE do scan, e em ingles os
                        dois viravam "Active". */}
                    {s.enabled
                      ? <span className={styles.ok}>{t("agenda.agendado")}</span>
                      : <span className={styles.muted}>{t("agenda.pausado")}</span>}
                  </td>
                  <td>
                    <div className={styles.actionBtns}>
                      <button className={`${styles.btn} ${styles.btnGhost}`} onClick={() => toggle(s.id)}>
                        {s.enabled ? t("agenda.pausar") : t("agenda.retomar")}
                      </button>
                      <button className={`${styles.btn} ${styles.btnDanger}`} onClick={() => remove(s.id)}>
                        {t("comum.remover")}
                      </button>
                    </div>
                  </td>
                </tr>

                {/* ── Histórico expandido ── */}
                {expandedId === s.id && (
                  <tr key={`${s.id}-history`}>
                    <td colSpan={7} style={{ padding: "0 0 0 1rem", background: "var(--bg)" }}>
                      <div style={{ borderLeft: "2px solid var(--border2)", padding: "0.75rem 1rem", margin: "0.25rem 0 0.5rem" }}>
                        {historyLoading[s.id] ? (
                          <div className={styles.muted} style={{ fontSize: "0.8rem" }}>{t("agenda.carregandoScans")}</div>
                        ) : !hostHistory[s.id]?.length ? (
                          <div style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: 8 }}><span className={`${styles.tag} ${styles.warning}`}>{t("agenda.pendente")}</span><span className={styles.muted}>{t("agenda.nenhumExecutado", fmtDate(s.nextRun))}</span></div>
                        ) : (
                          <>
                            <div style={{ fontSize: "0.7rem", fontWeight: 700, letterSpacing: "1.5px", color: "var(--text-muted)", marginBottom: "0.5rem", textTransform: "uppercase" }}>
                              {t("agenda.ultimosScans", hostHistory[s.id].length)}
                            </div>
                            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                              {hostHistory[s.id].map(h => (
                                <button
                                  key={h.id}
                                  onClick={() => setDetailId(h.id)}
                                  style={{
                                    display: "flex", alignItems: "center", gap: 10,
                                    background: "var(--surface)", border: "1px solid var(--border)",
                                    borderRadius: "var(--radius-sm)", padding: "6px 10px",
                                    cursor: "pointer", textAlign: "left", width: "100%",
                                    transition: "border-color .15s",
                                  }}
                                  onMouseEnter={e => (e.currentTarget.style.borderColor = "var(--accent)")}
                                  onMouseLeave={e => (e.currentTarget.style.borderColor = "var(--border)")}
                                >
                                  {/* Score badge */}
                                  <span className={`${styles.tag} ${scoreBadgeCls(h.score)}`} style={{ minWidth: 38, textAlign: "center", fontWeight: 700 }}>
                                    {h.score}
                                  </span>
                                  {/* Risk */}
                                  <span className={`${styles.tag} ${riskColor(h.riskLevel)}`} style={{ minWidth: 60, textAlign: "center" }}>
                                    {h.riskLevel}
                                  </span>
                                  {/* Date */}
                                  <span className={styles.muted} style={{ fontSize: "0.78rem", flex: 1 }}>
                                    {fmtDate(h.scannedAt)}
                                  </span>
                                  {/* Active mode badge */}
                                  {h.activeMode && (
                                    <span className={`${styles.tag} ${styles.info}`} style={{ fontSize: "0.65rem" }}>{t("selo.ativo")}</span>
                                  )}
                                  {/* Open icon */}
                                  <span className={styles.muted} style={{ fontSize: "0.75rem" }}>{t("agenda.verDetalhes")}</span>
                                </button>
                              ))}
                            </div>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
            </Fragment>
            ))}
          </tbody>
        </table>
      )}

      {/* Modal de detalhe do scan */}
      {detailId && (
        <ScheduleScanDetailModal id={detailId} onClose={() => setDetailId(null)} />
      )}
    </div>
  );
}

// ── Admin Panel ───────────────────────────────────────────────────────────────

// ── Audit Logs types ─────────────────────────────────────────────────────────

interface AuditLogEntry {
  id: string;
  userId: string | null;
  userEmail: string | null;
  userName: string | null;
  action: string;
  details: string | null;
  ipAddress: string | null;
  timestamp: string;
  success: boolean;
}

/**
 * Rótulos do log de auditoria.
 *
 * Tabela no nível do MÓDULO — fora de componente não existe `t()`. Por isso
 * guarda CHAVES de catálogo, e quem renderiza resolve. É o mesmo formato do
 * TECH_RISK, e o padrão para qualquer tabela de módulo com texto de tela.
 *
 * Ação desconhecida cai no próprio código da ação (ver AuditLogsTab): ação nova
 * no Backend aparece crua na tela em vez de sumir dela.
 */
const AUDIT_ACTION_KEYS: Record<string, string> = {
  LOGIN_SUCCESS:       "auditoria.loginOk",
  LOGIN_FAILED:        "auditoria.loginFalha",
  LOGIN_2FA_VERIFIED:  "auditoria.2faVerificado",
  SCAN_STARTED:        "auditoria.scanIniciado",
  SCAN_COMPLETED:      "auditoria.scanConcluido",
  DOMAIN_ADDED:        "auditoria.dominioAdicionado",
  DOMAIN_VERIFIED:     "auditoria.dominioVerificado",
  DOMAIN_REMOVED:      "auditoria.dominioRemovido",
  USER_INVITED:        "auditoria.conviteCriado",
  USER_ROLE_CHANGED:   "auditoria.roleAlterado",
  USER_DEACTIVATED:    "auditoria.usuarioDesativado",
  USER_REACTIVATED:    "auditoria.usuarioReativado",
  TOTP_ENABLED:        "auditoria.totpAtivado",
  TOTP_DISABLED:       "auditoria.totpDesativado",
  EMAIL_OTP_ENABLED:   "auditoria.emailOtpAtivado",
  EMAIL_OTP_DISABLED:  "auditoria.emailOtpDesativado",
  REQUIRE_2FA_CHANGED: "auditoria.require2faAlterado",
  DATA_EXPORTED:       "auditoria.dadosExportados",
  ACCOUNT_DELETED:     "auditoria.contaExcluida",
};

function AuditLogsTab() {
  const { t } = useI18n();
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [page, setPage] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [totalElements, setTotalElements] = useState(0);
  const [loading, setLoading] = useState(false);
  const [filterFrom, setFilterFrom] = useState("");
  const [filterTo,   setFilterTo]   = useState("");

  useEffect(() => { loadLogs(0); }, []);

  async function loadLogs(p: number, from?: string, to?: string) {
    setLoading(true);
    try {
      const params: Record<string, string> = { page: String(p), size: "50" };
      if (from) params.from = from;
      if (to)   params.to   = to;
      const r = await api.get<{ logs: AuditLogEntry[]; totalPages: number; totalElements: number }>(
        `/admin/audit-logs?${new URLSearchParams(params).toString()}`
      );
      setLogs(r.data.logs);
      setTotalPages(r.data.totalPages);
      setTotalElements(r.data.totalElements);
      setPage(p);
    } catch {}
    finally { setLoading(false); }
  }

  function applyFilter() { loadLogs(0, filterFrom || undefined, filterTo || undefined); }
  function clearFilter() { setFilterFrom(""); setFilterTo(""); loadLogs(0); }

  function actionBadge(action: string, success: boolean) {
    // Ação sem chave cai no próprio código: ação nova no Backend aparece crua
    // na tela, em vez de sumir dela.
    const chave = AUDIT_ACTION_KEYS[action];
    const label = chave ? t(chave) : action;
    const isFailure = action === "LOGIN_FAILED" || !success;
    const isAuth = action.startsWith("LOGIN") || action.includes("2FA") || action.includes("TOTP") || action.includes("OTP");
    const isScan = action.startsWith("SCAN");
    const isDomain = action.startsWith("DOMAIN");
    const isUser = action.startsWith("USER") || action === "REQUIRE_2FA_CHANGED";
    const isData = action === "DATA_EXPORTED" || action === "ACCOUNT_DELETED";
    const cls = isFailure ? styles.critical : isScan ? styles.info : isDomain ? styles.secure : isUser ? styles.warning : isData ? styles.critical : isAuth ? styles.ok : styles.muted;
    return <span className={`${styles.tag} ${cls}`}>{label}</span>;
  }

  const hasFilter = !!filterFrom || !!filterTo;

  return (
    <div className={styles.adminContent}>
      <Card title={t("auditoria.tituloCard", totalElements, hasFilter ? t("auditoria.filtrado") : "")}>
        {/* Filtro de datas */}
        <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 14, flexWrap: "wrap" }}>
          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>{t("auditoria.filtrarPeriodo")}</span>
          <input
            type="date"
            value={filterFrom}
            onChange={e => setFilterFrom(e.target.value)}
            className={styles.formInput}
            style={{ padding: "4px 8px", fontSize: 12, width: 140 }}
            placeholder={t("auditoria.phDe")}
          />
          <span style={{ fontSize: 11, color: "var(--text-muted)" }}>{t("auditoria.ate")}</span>
          <input
            type="date"
            value={filterTo}
            onChange={e => setFilterTo(e.target.value)}
            className={styles.formInput}
            style={{ padding: "4px 8px", fontSize: 12, width: 140 }}
            placeholder={t("auditoria.phAte")}
          />
          <button className={`${styles.btn} ${styles.btnScan} ${styles.btnSm}`} onClick={applyFilter}>
            Filtrar
          </button>
          {hasFilter && (
            <button className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`} onClick={clearFilter}>
              {t("comum.limpar")}
            </button>
          )}
        </div>

        {loading ? (
          <div className={styles.empty}>{t("auditoria.carregando")}</div>
        ) : logs.length === 0 ? (
          <div className={styles.empty}>{t("auditoria.semEventos", hasFilter ? t("auditoria.noPeriodo") : t("auditoria.registrado"))}</div>
        ) : (
          <>
            <div className={styles.auditTableWrap}>
              <table className={styles.adminTable}>
                <thead>
                  <tr>
                    <th>{t("auditoria.colDataHora")}</th>
                    <th>{t("auditoria.usuario")}</th>
                    <th>{t("auditoria.acao")}</th>
                    <th>{t("auditoria.detalhes")}</th>
                    <th>IP</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map(log => (
                    <tr key={log.id} className={log.success ? "" : styles.inactiveRow}>
                      <td className={styles.muted} style={{ whiteSpace: "nowrap", fontSize: 11 }}>
                        {/* timeStyle "long" mostra o fuso ("09:24:58 GMT-3"): num log de auditoria, hora sem fuso e hora errada valem a mesma coisa. */}
                        {formatarDataHora(log.timestamp, { dateStyle: "short", timeStyle: "long" })}
                      </td>
                      <td>
                        <div style={{ lineHeight: 1.3 }}>
                          <span style={{ fontSize: 12 }}>{log.userName ?? "—"}</span>
                          {log.userEmail && <div className={styles.muted} style={{ fontSize: 10 }}>{log.userEmail}</div>}
                        </div>
                      </td>
                      <td>{actionBadge(log.action, log.success)}</td>
                      <td className={styles.muted} style={{ fontSize: 11, maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        {log.details ?? "—"}
                      </td>
                      <td><code className={styles.code} style={{ fontSize: 10 }}>{log.ipAddress ?? "—"}</code></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {totalPages > 1 && (
              <div className={styles.auditPagination}>
                <button className={`${styles.btn} ${styles.btnGhost}`} disabled={page === 0} onClick={() => loadLogs(page - 1, filterFrom || undefined, filterTo || undefined)}>{t("auditoria.anterior")}</button>
                <span className={styles.muted}>{t("comum.paginaDe", page + 1, totalPages)}</span>
                <button className={`${styles.btn} ${styles.btnGhost}`} disabled={page >= totalPages - 1} onClick={() => loadLogs(page + 1, filterFrom || undefined, filterTo || undefined)}>{t("auditoria.proxima")}</button>
              </div>
            )}
          </>
        )}
      </Card>
    </div>
  );
}

function AdminPanel({ onUpgrade }: { onUpgrade: () => void }) {
  const { t } = useI18n();
  const { user } = useAuth();
  const isCompany = user?.account?.type === "COMPANY";
  const [tab, setTab] = useState<"users" | "invites" | "audit" | "feedback">(
    isCompany && user?.role === "OWNER" ? "users" : isCompany ? "invites" : "audit"
  );
  const [users, setUsers] = useState<UserManagementDto[]>([]);
  const [invites, setInvites] = useState<InviteDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [invName, setInvName] = useState("");
  const [invEmail, setInvEmail] = useState("");
  const [invRole, setInvRole] = useState<"ADMIN" | "FREE_EMPLOYEE">("FREE_EMPLOYEE");
  const [invJob, setInvJob] = useState("");
  const [inviting, setInviting] = useState(false);
  const [newInvite, setNewInvite] = useState<InviteDto | null>(null);
  // Relatórios da conta (auditoria, PDF executivo, página de status) são PRO+.
  // Gestão de equipe abaixo continua valendo só o role, de propósito.
  const canReports = user?.account?.reportsModuleAllowed === true;
  // Triagem de contestação é da equipe da plataforma, não do dono da conta —
  // quem julga se o scanner errou somos nós. O backend revalida em
  // PlatformStaffService; isto aqui só evita mostrar uma aba que daria 403.
  const isStaff = user?.platformStaff === true;
  const [statusToken, setStatusToken] = useState<string | null>(user?.account?.publicStatusToken ?? null);
  const [statusLoading, setStatusLoading] = useState(false);
  const [copiedStatus, setCopiedStatus] = useState(false);
  const [invError, setInvError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [showPdfModal,  setShowPdfModal]  = useState(false);
  const [pdfScope,      setPdfScope]      = useState<"DOMAINS" | "TEAM_SCANS" | "BOTH">("DOMAINS");
  const [pdfFrom,       setPdfFrom]       = useState("");
  const [pdfTo,         setPdfTo]         = useState("");
  const [feedbacks,     setFeedbacks]     = useState<FeedbackDto[]>([]);
  const [fbLoading,     setFbLoading]     = useState(false);
  const [fbFilter,      setFbFilter]      = useState<"" | FeedbackStatus>("");

  useEffect(() => { loadUsers(); loadInvites(); }, []);
  useEffect(() => { if (user?.role === "ADMIN") setInvRole("FREE_EMPLOYEE"); }, [user]);
  useEffect(() => { if (tab === "feedback" && isStaff) loadFeedbacks(); /* eslint-disable-next-line */ }, [tab, fbFilter, isStaff]);

  async function loadFeedbacks() {
    setFbLoading(true);
    try {
      const params = fbFilter ? { status: fbFilter } : {};
      setFeedbacks((await api.get<FeedbackDto[]>("/admin/feedback", { params })).data);
    } catch {} finally { setFbLoading(false); }
  }
  async function replyFeedback(id: string, adminResponse: string, status: FeedbackStatus) {
    try { await api.put(`/admin/feedback/${id}`, { adminResponse, status }); await loadFeedbacks(); }
    catch (e: any) { alert(e?.response?.data?.message ?? t("admin.erroSalvar")); }
  }

  async function deleteFeedback(id: string, reason: string) {
    // Deixa o erro subir: quem chama mostra a mensagem junto do campo de
    // justificativa, em vez de um alert que perde o texto já digitado.
    await api.post(`/admin/feedback/${id}/delete`, { reason });
    await loadFeedbacks();
  }

  async function loadUsers() { setLoading(true); try { setUsers((await api.get<UserManagementDto[]>("/admin/users")).data); } catch {} finally { setLoading(false); } }
  async function loadInvites() { try { setInvites((await api.get<InviteDto[]>("/admin/invites")).data); } catch {} }
  async function deactivate(id: string) { if (!confirm(t("admin.confirmaDesativar"))) return; try { await api.delete(`/admin/users/${id}`); loadUsers(); } catch (e: any) { alert(e?.response?.data?.message ?? t("admin.erro")); } }
  async function reactivate(id: string) { try { await api.put(`/admin/users/${id}/reactivate`); loadUsers(); } catch (e: any) { alert(e?.response?.data?.message ?? t("admin.erro")); } }
  async function changeRole(id: string, role: string) { try { await api.put(`/admin/users/${id}/role`, { role }); loadUsers(); } catch (e: any) { alert(e?.response?.data?.message ?? t("admin.erro")); } }
  async function revokeInvite(id: string) { if (!confirm(t("admin.confirmaRevogar"))) return; try { await api.delete(`/admin/invites/${id}`); loadInvites(); } catch (e: any) { alert(e?.response?.data?.message ?? t("admin.erro")); } }
  async function sendInvite(e: React.FormEvent) {
    e.preventDefault(); setInviting(true); setInvError(null); setNewInvite(null);
    try { const r = await api.post<InviteDto>("/admin/invite", { name: invName, email: invEmail, role: invRole, jobTitle: invJob || null }); setNewInvite(r.data); setInvName(""); setInvEmail(""); setInvJob(""); loadInvites(); }
    catch (err: any) { setInvError(err?.response?.data?.message ?? t("admin.erroConvite")); }
    finally { setInviting(false); }
  }
  function copyLink() { if (!newInvite?.acceptLink) return; navigator.clipboard.writeText(window.location.origin + newInvite.acceptLink); setCopied(true); setTimeout(() => setCopied(false), 2000); }
  async function downloadExecutivePdf() {
    setShowPdfModal(false);
    setDownloadingPdf(true);
    try {
      const params: Record<string, string> = { scope: pdfScope };
      if (pdfFrom) params.from = pdfFrom;
      if (pdfTo)   params.to   = pdfTo;
      const response = await api.get("/admin/report/executive-pdf", {
        responseType: "blob",
        params,
      });
      const url = URL.createObjectURL(new Blob([response.data], { type: "application/pdf" }));
      const link = document.createElement("a");
      link.href = url;
      const today = new Date().toISOString().slice(0, 10);
      link.download = `cyberaudit-report-${pdfScope.toLowerCase()}-${today}.pdf`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (e: any) {
      alert(t("admin.erroPdf"));
    } finally {
      setDownloadingPdf(false);
    }
  }
  async function toggleStatusPage(enable: boolean) {
    setStatusLoading(true);
    try {
      const res = await api.post<{ enabled: boolean; token: string }>("/admin/account/status-page", { enabled: enable });
      setStatusToken(enable ? res.data.token : null);
    } catch (e: any) {
      alert(e?.response?.data?.message ?? t("admin.erroStatusPage"));
    } finally {
      setStatusLoading(false);
    }
  }
  function copyStatusLink() {
    if (!statusToken) return;
    navigator.clipboard.writeText(`${window.location.origin}/status/${statusToken}`);
    setCopiedStatus(true);
    setTimeout(() => setCopiedStatus(false), 2000);
  }
  function roleBadge(role: string) {
    const cls = role === "OWNER" ? styles.secure : role === "ADMIN" ? styles.warning : styles.info;
    return <Tag label={role} cls={cls} />;
  }

  return (
    <div className={styles.adminPage}>
      <div className={styles.adminHeader}>
        <div className={styles.adminHeaderLeft}>
          <div className={styles.adminTitle}>{t("admin.titulo")}</div>
          {canReports && (
            <button
              className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`}
              onClick={() => setShowPdfModal(true)}
              disabled={downloadingPdf}
              title={t("admin.gerarPdfTitulo")}
            >
              {downloadingPdf ? t("admin.gerando") : t("admin.relatorioPdf")}
            </button>
          )}
        </div>

        {/* Modal de configuração do PDF executivo */}
        {showPdfModal && (
          <div className={styles.modalOverlay} onClick={() => setShowPdfModal(false)}>
            <div className={styles.modal} onClick={e => e.stopPropagation()} style={{ maxWidth: 440 }}>
              <div className={styles.modalHeader}>
                <span className={styles.modalTitle}>{t("admin.relatorioExecutivo")}</span>
                <button className={styles.modalClose} onClick={() => setShowPdfModal(false)}>✕</button>
              </div>
              <div className={styles.modalBody}>
                <div className={styles.formGroup}>
                  <label className={styles.formLabel}>{t("admin.escopoRelatorio")}</label>
                  <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 6 }}>
                    {([
                      ["DOMAINS",    t("admin.escopoDominios"),  t("admin.escopoDominiosDesc")],
                      ["TEAM_SCANS", t("admin.escopoEquipe"),       t("admin.escopoEquipeDesc")],
                      ["BOTH",       t("admin.ambos"),                 t("admin.escopoAmbos")],
                    ] as const).map(([val, label, desc]) => (
                      <label key={val} className={styles.roleOption} style={{ cursor: "pointer" }}>
                        <input
                          type="radio"
                          name="pdfScope"
                          value={val}
                          checked={pdfScope === val}
                          onChange={() => setPdfScope(val)}
                        />
                        <div>
                          <strong style={{ fontSize: 13 }}>{label}</strong>
                          <div className={styles.roleDesc}>{desc}</div>
                        </div>
                      </label>
                    ))}
                  </div>
                </div>

                <div className={styles.formGroup} style={{ marginTop: 16 }}>
                  <label className={styles.formLabel}>{t("admin.filtroPeriodo")}</label>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 6 }}>
                    <input
                      type="date"
                      value={pdfFrom}
                      onChange={e => setPdfFrom(e.target.value)}
                      className={styles.formInput}
                      style={{ flex: 1 }}
                    />
                    <span style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("auditoria.ate")}</span>
                    <input
                      type="date"
                      value={pdfTo}
                      onChange={e => setPdfTo(e.target.value)}
                      className={styles.formInput}
                      style={{ flex: 1 }}
                    />
                  </div>
                  <div className={styles.roleDesc} style={{ marginTop: 4 }}>
                    {t("admin.semFiltroDesc")}
                  </div>
                </div>

                <button
                  className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`}
                  style={{ marginTop: 20 }}
                  onClick={downloadExecutivePdf}
                  disabled={downloadingPdf}
                >
                  {downloadingPdf ? t("admin.gerandoPdf") : t("admin.gerarBaixar")}
                </button>
              </div>
            </div>
          </div>
        )}
        {(isCompany || user?.role === "OWNER" || user?.role === "ADMIN") && (
          <div className={styles.adminTabs}>
            {isCompany && user?.role === "OWNER" && (<button className={`${styles.adminTab} ${tab === "users" ? styles.adminTabActive : ""}`} onClick={() => setTab("users")}>{t("admin.abaUsuarios", users.length)}</button>)}
            {isCompany && (<button className={`${styles.adminTab} ${tab === "invites" ? styles.adminTabActive : ""}`} onClick={() => setTab("invites")}>{t("admin.abaConvites", invites.length)}</button>)}
            {(user?.role === "OWNER" || user?.role === "ADMIN") && (<button className={`${styles.adminTab} ${tab === "audit" ? styles.adminTabActive : ""}`} onClick={() => setTab("audit")}>{t("admin.abaAuditoria")}{canReports ? "" : " 🔒"}</button>)}
            {isStaff && (<button className={`${styles.adminTab} ${tab === "feedback" ? styles.adminTabActive : ""}`} onClick={() => setTab("feedback")}>Feedback</button>)}
          </div>
        )}
      </div>
      {tab === "users" && (
        <div className={styles.adminContent}>
          <Card title={t("admin.usuarios")}>
            {loading ? <div className={styles.empty}>{t("app.carregando")}</div> : (
              <table className={styles.adminTable}>
                <thead><tr><th>{t("comum.nome")}</th><th>Email</th><th>{t("comum.role")}</th><th>{t("comum.status")}</th><th>{t("admin.convidadoPor")}</th><th>{t("admin.acoes")}</th></tr></thead>
                <tbody>
                  {users.map(u => (
                    <tr key={u.id} className={!u.active ? styles.inactiveRow : ""}>
                      <td>{u.name}{u.jobTitle && <span className={styles.jobTitle}> · {u.jobTitle}</span>}</td>
                      <td><code className={styles.code}>{u.email}</code></td>
                      <td>{roleBadge(u.role)}</td>
                      <td><span className={u.active ? styles.ok : styles.bad}>{u.active ? t("comum.ativo") : t("comum.inativo")}</span></td>
                      <td className={styles.muted}>{u.invitedByName}</td>
                      <td>{u.role !== "OWNER" && (<div className={styles.actionBtns}>{u.active ? <button className={`${styles.btn} ${styles.btnDanger}`} onClick={() => deactivate(u.id)}>{t("admin.desativar")}</button> : <button className={`${styles.btn} ${styles.btnGhost}`} onClick={() => reactivate(u.id)}>{t("admin.reativar")}</button>}<select className={styles.roleSelect} value={u.role} onChange={e => changeRole(u.id, e.target.value)}><option value="ADMIN">ADMIN</option><option value="FREE_EMPLOYEE">EMPLOYEE</option></select></div>)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </div>
      )}
      {tab === "invites" && (
        <div className={styles.adminContent}>
          <div className={styles.adminRow}>
            <Card title={t("admin.novoConvite")}>
              <form className={styles.inviteForm} onSubmit={sendInvite}>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("admin.nome")}</label><input className={styles.formInput} value={invName} onChange={e => setInvName(e.target.value)} placeholder={t("admin.phNome")} required /></div>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("login.emailObrig")}</label><input className={styles.formInput} type="email" value={invEmail} onChange={e => setInvEmail(e.target.value)} placeholder={t("admin.phEmailEmpresa")} required /></div>
                <div className={styles.formGroup}><label className={styles.formLabel}>{t("admin.cargo")}</label><input className={styles.formInput} value={invJob} onChange={e => setInvJob(e.target.value)} placeholder={t("admin.phCargo")} /></div>
                <div className={styles.formGroup}>
                  <label className={styles.formLabel}>{t("admin.nivelAcesso")}</label>
                  <div className={styles.roleOptions}>
                    {user?.role === "OWNER" && (<label className={styles.roleOption}><input type="radio" name="role" value="ADMIN" checked={invRole === "ADMIN"} onChange={() => setInvRole("ADMIN")} /><div><strong>{t("admin.admin")}</strong><div className={styles.roleDesc}>{t("admin.adminDesc")}</div></div></label>)}
                    <label className={styles.roleOption}><input type="radio" name="role" value="FREE_EMPLOYEE" checked={invRole === "FREE_EMPLOYEE" || user?.role === "ADMIN"} onChange={() => setInvRole("FREE_EMPLOYEE")} /><div><strong>{t("admin.funcionario")}</strong><div className={styles.roleDesc}>{t("admin.funcionarioDesc")}</div></div></label>
                  </div>
                </div>
                {invError && <div className={styles.errorBox}>{invError}</div>}
                {newInvite && (<div className={styles.inviteSuccess}><div className={styles.inviteSuccessTitle}>{t("admin.conviteCriado")}</div><div className={styles.tokenRow}><code className={styles.stepCode}>{newInvite.acceptLink}</code><button type="button" className={styles.copyBtn} onClick={copyLink}>{copied ? "✓" : t("comum.copiarLink")}</button></div></div>)}
                <button className={`${styles.btn} ${styles.btnScan} ${styles.btnFull}`} disabled={inviting}>{inviting ? t("admin.criando") : t("admin.enviarConvite")}</button>
              </form>
            </Card>
            <Card title={t("admin.convitesPendentes")}>
              {invites.length === 0 ? <div className={styles.empty}>{t("admin.semConvites")}</div> : (
                <div className={styles.pendingInvites}>{invites.map(inv => (<InviteItemRow key={inv.id} inv={inv} onRevoke={() => revokeInvite(inv.id)} roleBadge={roleBadge} />))}</div>
              )}
            </Card>
          </div>
        </div>
      )}
      {tab === "audit" && (canReports
        ? <AuditLogsTab />
        : <PagePlanLocked
            titulo={t("admin.auditoriaPro")}
            descricao={t("admin.auditoriaProDesc")}
            onUpgrade={onUpgrade} />)}

      {tab === "feedback" && isStaff && (
        <div className={styles.adminContent}>
          <Card title={t("admin.feedback")}>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 12 }}>
              {t("admin.feedbackDesc")}
            </div>
            <div style={{ display: "flex", gap: 6, marginBottom: 14, flexWrap: "wrap" }}>
              {([["", t("feedback.todos")], ["OPEN", t("feedback.abertos")], ["REVIEWING", t("feedback.emAnalise")], ["RESOLVED", t("feedback.resolvidos")]] as const).map(([val, label]) => (
                <button
                  key={val || "ALL"}
                  className={`${styles.btn} ${styles.btnSm} ${fbFilter === val ? styles.btnScan : styles.btnGhost}`}
                  onClick={() => setFbFilter(val as "" | FeedbackStatus)}
                >
                  {label}
                </button>
              ))}
            </div>
            {fbLoading ? <div className={styles.empty}>{t("app.carregando")}</div>
              : feedbacks.length === 0 ? <div className={styles.empty}>{t("admin.semFeedback", fbFilter ? t("admin.comEsseStatus") : "")}</div>
              : <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  {feedbacks.map(f => <FeedbackAdminRow key={f.id} f={f} onReply={replyFeedback} onDelete={deleteFeedback} />)}
                </div>}
          </Card>
        </div>
      )}

      {/* Status Page toggle — OWNER e plano com relatórios (PRO+) */}
      {user?.role === "OWNER" && canReports && (
        <div className={styles.adminContent} style={{ marginTop: 20 }}>
          <Card title={t("admin.paginaStatus")}>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 14 }}>
              {t("admin.paginaStatusDesc")}
            </div>
            {statusToken ? (
              <div>
                <div className={styles.tokenRow} style={{ marginBottom: 10 }}>
                  <code className={styles.stepCode} style={{ fontSize: 10, wordBreak: "break-all" }}>
                    {window.location.origin}/status/{statusToken}
                  </code>
                  <button className={styles.copyBtn} onClick={copyStatusLink}>{copiedStatus ? "✓" : t("comum.copiarLink")}</button>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <button className={`${styles.btn} ${styles.btnGhost} ${styles.btnSm}`} onClick={() => toggleStatusPage(true)} disabled={statusLoading}>
                    {statusLoading ? "..." : t("admin.regenerarToken")}
                  </button>
                  <button className={`${styles.btn} ${styles.btnDanger} ${styles.btnSm}`} onClick={() => toggleStatusPage(false)} disabled={statusLoading}>
                    {statusLoading ? "..." : t("admin.desativar")}
                  </button>
                </div>
              </div>
            ) : (
              <button className={`${styles.btn} ${styles.btnScan}`} onClick={() => toggleStatusPage(true)} disabled={statusLoading}>
                {statusLoading ? t("admin.ativando") : t("admin.ativarStatus")}
              </button>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}

// ── Changes History Page ──────────────────────────────────────────────────────

// ── Shared: scan row used in both tabs ───────────────────────────────────────

function ScanTimelineRow({
  s, idx: _idx, isFirst, showHost,
  scanDetails, toggleScan,
  changeTypeBadge, sevBadge, riskBadgeStyle,
}: {
  s: HistorySummary; idx: number; isFirst: boolean; showHost: boolean;
  scanDetails: Record<string, { open: boolean; loading: boolean; changes: ScanChange[] | null; error: string | null }>;
  toggleScan: (id: string) => void;
  changeTypeBadge: (t: string) => React.ReactNode;
  sevBadge: (s: string) => React.ReactNode;
  riskBadgeStyle: (r: string) => string;
}) {
  const { t } = useI18n();
  const detail      = scanDetails[s.id];
  const isOpen      = detail?.open ?? false;
  const changes     = detail?.changes ?? null;
  const changeCount = changes?.length ?? null;
  const hasDegraded = changes?.some(c => c.changeType === "DEGRADED");

  return (
    <div key={s.id} className={`${styles.changesScanRow} ${isFirst ? styles.changesScanRowLatest : ""}`}>
      <div className={styles.changesScanHeader} onClick={() => toggleScan(s.id)}>
        <div className={styles.changesScanLeft}>
          <div className={styles.changesTimelineDot} style={{
            background: hasDegraded ? "var(--critical)" :
                        changeCount === 0 ? "var(--secure)" :
                        changeCount === null ? "var(--border2)" : "var(--warning)",
          }} />
          <div className={styles.changesScanInfo}>
            <span className={styles.changesScanDate}>
              {showHost && <code className={styles.code} style={{ fontSize: 11, marginRight: 6 }}>{s.host}</code>}
              {/* Na lista do dominio, scan de uma pagina interna aparecia igual ao da
                  raiz. O caminho vem da URL gravada no scan. */}
              {(separarUrl(s.url).path ?? "/") !== "/" && (
                <code className={styles.code} style={{ fontSize: 11, marginRight: 6, color: "var(--accent)" }}>
                  {separarUrl(s.url).path}
                </code>
              )}
              {formatarDataHora(s.scannedAt, { dateStyle: "short", timeStyle: "short" })}
              {isFirst && <span className={styles.changesLatestBadge}>{t("changes.maisRecente")}</span>}
              {s.activeMode && <span className={`${styles.tag} ${styles.info}`} style={{ fontSize: 9 }}>ACTIVE</span>}
              {s.origin === "SCHEDULED" && <span className={`${styles.tag} ${styles.warning}`} style={{ fontSize: 9 }}>{t("selo.agendado")}</span>}
            </span>
            <div className={styles.changesScanBadges}>
              <span className={`${styles.tag} ${riskBadgeStyle(s.riskLevel)}`}>{s.riskLevel}</span>
              <span className={styles.changesScanScore}>{s.score}<span className={styles.muted}>/100</span></span>
              {changeCount !== null && (
                <span className={styles.muted} style={{ fontSize: 11 }}>
                  {changeCount === 0 ? t("changes.semMudancas") : t("changes.contagem", changeCount)}
                </span>
              )}
            </div>
          </div>
        </div>
        <div className={styles.changesScanRight}>
          {detail?.loading && <span className={styles.muted} style={{ fontSize: 11 }}>{t("comum.carregandoMinusculo")}</span>}
          <span className={`${styles.chevron} ${isOpen ? styles.chevronOpen : ""}`}>›</span>
        </div>
      </div>

      {isOpen && (
        <div className={styles.changesScanBody}>
          {detail?.error && <div className={styles.errorBox}>{detail.error}</div>}
          {detail?.loading && <div className={styles.empty}>{t("changes.carregandoDetalhes")}</div>}
          {changes !== null && changes.length === 0 && (
            <div className={styles.empty} style={{ padding: "12px 0" }}>
              {t("changes.nenhumaDetectada")}
            </div>
          )}
          {changes !== null && changes.length > 0 && (
            <table className={styles.changesTable}>
              <thead>
                <tr>
                  <th>{t("changes.colTipo")}</th>
                  <th>{t("changes.colCategoria")}</th>
                  <th>{t("changes.colCampo")}</th>
                  <th>{t("changes.severidade")}</th>
                  <th>{t("changes.colAntes")}</th>
                  <th>{t("changes.colDepois")}</th>
                </tr>
              </thead>
              <tbody>
                {changes.map((c, i) => (
                  <tr key={i} className={
                    c.changeType === "DEGRADED" ? styles.changeDegraded :
                    c.changeType === "IMPROVED" ? styles.changeImproved : ""
                  }>
                    <td>{changeTypeBadge(c.changeType)}</td>
                    <td className={styles.muted}>{c.category}</td>
                    <td><code className={styles.code} style={{ fontSize: 11 }}>{c.field}</code></td>
                    <td>{sevBadge(c.severity)}</td>
                    <td className={styles.changeOld}>{c.oldValue || "—"}</td>
                    <td className={styles.changeNew}>{c.newValue || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}

function ChangesPage() {
  const { t } = useI18n();
  const [tab, setTab] = useState<"overview" | "paths" | "domain" | "analysis">("overview");
  // ── Análise tab state ──────────────────────────────────────────────────────
  const [analysisHost, setAnalysisHost]     = useState<string | null>(null);
  const [analysisSearch, setAnalysisSearch] = useState("");
  // Caminho em analise. Nulo = deixa a tela escolher (raiz, ou o mais recente).
  const [analysisPath, setAnalysisPath]     = useState<string | null>(null);
  // ── Overview tab state ────────────────────────────────────────────────────
  const [overviewList, setOverviewList]       = useState<HistorySummary[]>([]);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [overviewFilter, setOverviewFilter]   = useState<"all" | "active" | "passive">("all");
  // Filtro de prospecção: quem tem dado de cliente em jogo sobe.
  const [overviewImpacto, setOverviewImpacto] = useState<"all" | NivelImpacto>("all");
  const [overviewOrdem, setOverviewOrdem]     = useState<"recentes" | "impacto">("recentes");

  // ── Shared lazy-load state ─────────────────────────────────────────────────
  const [scanDetails, setScanDetails] = useState<Record<string, {
    open: boolean; loading: boolean; changes: ScanChange[] | null; error: string | null;
  }>>({});

  function toggleScan(id: string) {
    setScanDetails(prev => {
      const cur = prev[id];
      // `cur` is undefined on first click — undefined !== null is true, so guard explicitly
      if (cur && (cur.changes !== null || cur.loading)) {
        return { ...prev, [id]: { ...cur, open: !cur.open } };
      }
      // First open — kick off fetch
      api.get<ScanResult>(`/history/${id}/result`)
        .then(r => setScanDetails(p => ({
          ...p, [id]: { open: true, loading: false, changes: r.data.changes ?? [], error: null },
        })))
        .catch(() => setScanDetails(p => ({
          ...p, [id]: { open: true, loading: false, changes: [], error: t("changes.erroDetalhes") },
        })));
      return { ...prev, [id]: { open: true, loading: true, changes: null, error: null } };
    });
  }

  // ── Shared badge helpers ───────────────────────────────────────────────────
  function changeTypeBadge(type: string) {
    if (type === "IMPROVED") return <span className={`${styles.tag} ${styles.secure}`}>IMPROVED</span>;
    if (type === "DEGRADED") return <span className={`${styles.tag} ${styles.critical}`}>DEGRADED</span>;
    return <span className={`${styles.tag} ${styles.info}`}>NEW</span>;
  }
  function sevBadge(sev: string) {
    const cls = sev === "CRITICAL" ? styles.critical : sev === "HIGH" ? styles.high : sev === "MEDIUM" ? styles.warning : styles.low;
    return <span className={`${styles.tag} ${cls}`}>{sev}</span>;
  }

  useEffect(() => {
    if (tab !== "overview") return;
    setOverviewLoading(true);
    api.get<HistorySummary[]>("/history/overview")
      .then(r => setOverviewList(r.data))
      .catch(() => setOverviewList([]))
      .finally(() => setOverviewLoading(false));
  }, [tab]);


  // ── Tab: Caminhos ─────────────────────────────────────────────────────────
  // O historico agrupa por dominio; esta aba abre o dominio para mostrar QUE
  // paginas dele foram medidas. Sem ela, o score do /login aparecia com o nome
  // do dominio e se misturava ao da home.
  const [pathList, setPathList]       = useState<PathSummary[]>([]);
  const [pathLoading, setPathLoading] = useState(false);
  const [openPathHost, setOpenPathHost] = useState<string | null>(null);

  useEffect(() => {
    // A Visão Geral também precisa da lista: o impacto do domínio é o maior
    // entre os caminhos, e o /overview só conhece o último scan de cada domínio.
    if (tab !== "overview" && tab !== "paths" && tab !== "analysis") return;
    setPathLoading(true);
    api.get<PathSummary[]>("/history/paths")
      .then(r => setPathList(r.data))
      .catch(() => setPathList([]))
      .finally(() => setPathLoading(false));
  }, [tab]);

  // O backend ja manda do scan mais recente para o mais antigo; o Map preserva
  // essa ordem, entao o dominio escaneado por ultimo fica no topo.
  const caminhosPorDominio = useMemo(() => {
    const m = new Map<string, PathSummary[]>();
    for (const p of pathList) m.set(p.host, [...(m.get(p.host) ?? []), p]);
    return Array.from(m.entries());
  }, [pathList]);

  const impactoDoDominio = useMemo(() => impactoPorDominio(pathList), [pathList]);

  // Caminhos do dominio em analise, do mais recente para o mais antigo — a
  // mesma lista da aba Caminhos. O host da lista vem sem "www." (o backend
  // grava assim), entao a comparacao tira o "www." do lado da tela tambem.
  const caminhosEmAnalise = useMemo(() => {
    if (!analysisHost) return [];
    const h = analysisHost.replace(/^www\./, "");
    return pathList.filter(p => p.host === h);
  }, [pathList, analysisHost]);

  // Sem caminho escolhido: a raiz, se o dominio tiver scan dela; senao o caminho
  // mais recente. Abrir um dominio que so tem scans de /login num grafico vazio
  // da raiz seria pior do que nao ter seletor nenhum.
  const caminhoEmAnalise = analysisPath
    ?? (caminhosEmAnalise.some(p => p.path === "/") ? "/" : caminhosEmAnalise[0]?.path ?? null);

  // ── Tab: Por domínio ───────────────────────────────────────────────────────
  const [registeredDomains, setRegisteredDomains] = useState<DomainDto[]>([]);
  const [searchHost, setSearchHost]               = useState("");
  const [activeHost, setActiveHost]               = useState<string | null>(null);
  const [domainList, setDomainList]               = useState<HistorySummary[]>([]);
  const [domainLoading, setDomainLoading]         = useState(false);
  const [domainError, setDomainError]             = useState<string | null>(null);
  const [domainFilter, setDomainFilter]           = useState<"all" | "manual" | "scheduled" | "active" | "passive">("all");

  useEffect(() => {
    api.get<DomainDto[]>("/domains").then(r => setRegisteredDomains(r.data)).catch(() => {});
  }, []);

  async function searchByHost(host: string) {
    const h = host.trim().replace(/^https?:\/\//, "").split("/")[0].toLowerCase();
    if (!h) return;
    setActiveHost(h);
    setDomainFilter("all");
    setDomainLoading(true); setDomainError(null); setDomainList([]);
    try {
      const res = await api.get<HistorySummary[]>(`/history/${h}`);
      setDomainList([...res.data].sort((a, b) =>
        new Date(b.scannedAt).getTime() - new Date(a.scannedAt).getTime()
      ));
    } catch { setDomainError(t("changes.semScans")); }
    finally { setDomainLoading(false); }
  }

  const impactoDe = (s: HistorySummary) => impactoDoDominio.get(s.host.replace(/^www\./, ""));
  // Os três filtros da Visão Geral num lugar só — antes a mesma expressão de
  // modo era repetida para a contagem, para o vazio e para a lista.
  const overviewFiltrada = overviewList
    .filter(s => overviewFilter === "all" ? true : overviewFilter === "active" ? s.activeMode : !s.activeMode)
    .filter(s => overviewImpacto === "all" || impactoDe(s) === overviewImpacto);
  const overviewVisiveis = overviewOrdem === "impacto"
    ? ordenarPorImpacto(overviewFiltrada, impactoDe)
    : overviewFiltrada;

  const rowProps = { scanDetails, toggleScan, changeTypeBadge, sevBadge, riskBadgeStyle: riskColor };

  return (
    <div className={styles.adminWrap}>
      <h2 className={styles.adminTitle}>{t("changes.titulo")}</h2>

      {/* Tabs */}
      <div className={styles.adminTabs} style={{ marginBottom: 16 }}>
        <button
          className={`${styles.adminTab} ${tab === "overview" ? styles.adminTabActive : ""}`}
          onClick={() => setTab("overview")}
        >{t("changes.visaoGeral")}</button>
        <button
          className={`${styles.adminTab} ${tab === "domain" ? styles.adminTabActive : ""}`}
          onClick={() => setTab("domain")}
        >{t("changes.porDominio")}</button>
        <button
          className={`${styles.adminTab} ${tab === "paths" ? styles.adminTabActive : ""}`}
          onClick={() => setTab("paths")}
        >{t("changes.caminhos")}</button>
        <button
          className={`${styles.adminTab} ${tab === "analysis" ? styles.adminTabActive : ""}`}
          onClick={() => setTab("analysis")}
        >{t("changes.analiseScore")}</button>
      </div>

      {/* ── Aba: Recentes ── */}
      {/* ── Aba: Visão Geral ── */}
      {tab === "overview" && (
        <>
          {overviewLoading && <div className={styles.empty}>{t("app.carregando")}</div>}
          {!overviewLoading && overviewList.length === 0 && (
            <div className={styles.empty}>{t("changes.vazio")}</div>
          )}
          {!overviewLoading && overviewList.length > 0 && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 8 }}>
              {/* Filter toggle */}
              <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 12 }}>
                {(["all", "active", "passive"] as const).map(f => (
                  <button
                    key={f}
                    onClick={() => setOverviewFilter(f)}
                    className={`${styles.btn} ${overviewFilter === f ? styles.btnScan : styles.btnGhost}`}
                    style={{ fontSize: 11, padding: "3px 10px" }}
                  >
                    {f === "all" ? t("changes.filtroTodos") : f === "active" ? t("changes.filtroAtivo") : t("changes.filtroPassivo")}
                  </button>
                ))}
                <span className={styles.muted} style={{ fontSize: 11, marginLeft: 6 }}>
                  {t("changes.dominiosContagem", overviewVisiveis.length)}
                </span>
              </div>
              {/* Impacto: filtro por nível (do mais grave ao menos) e ordenação */}
              <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 6, marginBottom: 12 }}>
                <span className={styles.muted} style={{ fontSize: 11, marginRight: 2 }}>{t("changes.filtroImpacto")}</span>
                {(["all", ...[...NIVEIS_IMPACTO].reverse()] as ("all" | NivelImpacto)[]).map(nivel => (
                  <button
                    key={nivel}
                    onClick={() => setOverviewImpacto(nivel)}
                    className={`${styles.btn} ${overviewImpacto === nivel ? styles.btnScan : styles.btnGhost}`}
                    style={{ fontSize: 11, padding: "3px 10px" }}
                  >
                    {nivel === "all" ? t("changes.filtroTodos") : t(`impacto.nivel.${nivel}`)}
                  </button>
                ))}
                <span style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
                  {(["recentes", "impacto"] as const).map(ordem => (
                    <button
                      key={ordem}
                      onClick={() => setOverviewOrdem(ordem)}
                      className={`${styles.btn} ${overviewOrdem === ordem ? styles.btnScan : styles.btnGhost}`}
                      style={{ fontSize: 11, padding: "3px 10px" }}
                    >
                      {ordem === "recentes" ? t("changes.ordenarRecentes") : t("changes.ordenarImpacto")}
                    </button>
                  ))}
                </span>
              </div>
              {overviewVisiveis.length === 0 && (
                <div className={styles.empty}>
                  {overviewImpacto !== "all"
                    ? t("changes.semDominioComImpacto", t(`impacto.nivel.${overviewImpacto}`))
                    : t("changes.semDominioComScan", overviewFilter === "active" ? t("changes.modoAtivo") : t("changes.modoPassivo"))}
                </div>
              )}
              {overviewVisiveis.map(s => {
                const riskCls = riskColor(s.riskLevel);
                // Cor pelo nível de risco (mesma regra do ScoreGauge), não pelo número cru,
                // para Scanner e Histórico mostrarem a mesma cor para o mesmo scan.
                const scoreColor = riskVar(s.riskLevel);
                const pct = Math.max(2, s.score);
                const dt  = new Date(s.scannedAt);
                const dateStr = formatarData(dt, { day: "2-digit", month: "2-digit", year: "numeric" });
                const timeStr = formatarHora(dt, { hour: "2-digit", minute: "2-digit" });
                return (
                  <button
                    key={s.id}
                    onClick={() => { setTab("domain"); setSearchHost(s.host); searchByHost(s.host); }}
                    style={{
                      background: "var(--surface)", border: "1px solid var(--border)",
                      borderRadius: "var(--radius)", padding: "14px 18px",
                      textAlign: "left", cursor: "pointer", width: "100%",
                      transition: "border-color .15s",
                    }}
                    onMouseEnter={e => (e.currentTarget.style.borderColor = "var(--accent)")}
                    onMouseLeave={e => (e.currentTarget.style.borderColor = "var(--border)")}
                  >
                    {/* Row 1: host + score badge */}
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 8 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <code style={{ color: "var(--accent)", fontFamily: "var(--mono)", fontSize: 13, fontWeight: 700 }}>
                          {s.host}
                        </code>
                        <span className={`${styles.tag} ${riskCls}`}>{s.riskLevel}</span>
                        <span title={t("changes.impactoDominioDica")}><ImpactTag level={impactoDe(s)} /></span>
                        {s.activeMode && (
                          <span className={`${styles.tag} ${styles.info}`} style={{ fontSize: "0.65rem" }}>ACTIVE</span>
                        )}
                      </div>
                      <span style={{ fontFamily: "var(--mono)", fontWeight: 700, fontSize: 18, color: scoreColor }}>
                        {s.score}<span style={{ fontSize: 11, color: "var(--text-muted)", fontWeight: 400 }}>/100</span>
                      </span>
                    </div>
                    {/* Row 2: progress bar */}
                    <div style={{
                      height: 4, background: "var(--bg)", borderRadius: 2, overflow: "hidden", marginBottom: 8,
                    }}>
                      <div style={{
                        width: `${pct}%`, height: "100%",
                        background: scoreColor, borderRadius: 2,
                        transition: "width .4s ease",
                      }} />
                    </div>
                    {/* Row 3: date + hint */}
                    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                      <span className={styles.muted} style={{ fontSize: 11 }}>
                        {t("changes.ultimoScan")} {dateStr} {timeStr}
                      </span>
                      <span className={styles.muted} style={{ fontSize: 10 }}>
                        {t("changes.cliqueHistorico")}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </>
      )}

      {/* ── Aba: Caminhos ── */}
      {tab === "paths" && (
        <>
          {pathLoading && <div className={styles.empty}>{t("app.carregando")}</div>}
          {!pathLoading && caminhosPorDominio.length === 0 && (
            <div className={styles.empty}>{t("changes.vazio")}</div>
          )}
          {!pathLoading && caminhosPorDominio.length > 0 && (
            <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 8 }}>
              <div className={styles.settingsCardSub} style={{ marginBottom: 4 }}>
                {t("changes.caminhosDesc")}
              </div>
              {caminhosPorDominio.map(([host, caminhos]) => {
                const aberto = openPathHost === host;
                return (
                  <div key={host} style={{
                    background: "var(--surface)", border: "1px solid var(--border)",
                    borderRadius: "var(--radius)", overflow: "hidden",
                  }}>
                    <button
                      onClick={() => setOpenPathHost(aberto ? null : host)}
                      style={{
                        display: "flex", alignItems: "center", justifyContent: "space-between",
                        width: "100%", padding: "14px 18px", background: "transparent",
                        border: "none", cursor: "pointer", textAlign: "left",
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                        <span style={{ color: "var(--text-muted)", fontSize: 11 }}>{aberto ? "▾" : "▸"}</span>
                        <code style={{ color: "var(--accent)", fontFamily: "var(--mono)", fontSize: 13, fontWeight: 700 }}>
                          {host}
                        </code>
                        <span title={t("changes.impactoDominioDica")}><ImpactTag level={impactoDoDominio.get(host)} /></span>
                      </div>
                      <span className={`${styles.tag} ${styles.info}`}>
                        {t("changes.nCaminhos", caminhos.length)}
                      </span>
                    </button>

                    {aberto && (
                      <div style={{ borderTop: "1px solid var(--border)" }}>
                        {caminhos.map(p => {
                          const corRisco = riskVar(p.riskLevel);
                          const clsRisco = riskColor(p.riskLevel);
                          return (
                            <div key={p.id} style={{
                              display: "flex", alignItems: "center", justifyContent: "space-between",
                              gap: 12, padding: "10px 18px 10px 34px",
                              borderTop: "1px solid var(--border)",
                            }}>
                              <div style={{ minWidth: 0 }}>
                                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                                  <code style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)" }}>
                                    {p.path === "/" ? t("changes.raiz") : p.path}
                                  </code>
                                  <span className={`${styles.tag} ${clsRisco}`}>{p.riskLevel}</span>
                                  <ImpactTag level={p.impact} />
                                  {p.activeMode && (
                                    <span className={`${styles.tag} ${styles.info}`} style={{ fontSize: "0.65rem" }}>ACTIVE</span>
                                  )}
                                </div>
                                <div className={styles.muted} style={{ fontSize: 10, marginTop: 3 }}>
                                  {formatarDataHora(p.scannedAt, { dateStyle: "short", timeStyle: "short" })}
                                </div>
                              </div>
                              <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                                <span style={{ fontFamily: "var(--mono)", fontWeight: 700, fontSize: 16, color: corRisco }}>
                                  {p.score}<span style={{ fontSize: 10, color: "var(--text-muted)", fontWeight: 400 }}>/100</span>
                                </span>
                                <button
                                  className={`${styles.btn} ${styles.btnGhost}`}
                                  style={{ fontSize: 10, padding: "2px 8px" }}
                                  onClick={() => { setTab("analysis"); setAnalysisHost(host); setAnalysisPath(p.path); }}
                                >
                                  {t("changes.verAnalise")}
                                </button>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}

      {/* ── Aba: Por domínio ── */}
      {tab === "domain" && (
        <>
          {registeredDomains.length > 0 && (
            <div className={styles.changesQuickSelect}>
              <span className={styles.muted} style={{ fontSize: 11, letterSpacing: ".5px" }}>{t("changes.dominiosCadastrados")}</span>
              <div className={styles.changesChips}>
                {registeredDomains.map(d => (
                  <button
                    key={d.id}
                    className={`${styles.changesChip} ${activeHost === d.host ? styles.changesChipActive : ""}`}
                    onClick={() => { setSearchHost(d.host); searchByHost(d.host); }}
                  >
                    {d.verified && <span className={styles.ok} style={{ fontSize: 10 }}>✓ </span>}
                    {d.host}
                  </button>
                ))}
              </div>
            </div>
          )}

          <form onSubmit={e => { e.preventDefault(); searchByHost(searchHost); }} className={styles.scheduleForm}>
            <input
              className={styles.urlInput}
              value={searchHost}
              onChange={e => setSearchHost(e.target.value)}
              placeholder={t("scan.placeholder")}
            />
            <button className={`${styles.btn} ${styles.btnScan}`} type="submit" disabled={domainLoading || !searchHost.trim()}>
              {domainLoading ? "..." : t("comum.buscar")}
            </button>
          </form>

          {domainError && <div className={styles.errorBox}>{domainError}</div>}

          {domainList.length > 0 && (() => {
            const filteredDomain = domainList.filter(s => {
              if (domainFilter === "manual")    return s.origin !== "SCHEDULED";
              if (domainFilter === "scheduled") return s.origin === "SCHEDULED";
              if (domainFilter === "active")    return s.activeMode === true;
              if (domainFilter === "passive")   return s.activeMode === false;
              return true;
            });
            return (
              <div className={styles.changesTimeline}>
                <div className={styles.changesMeta}>
                  <code className={styles.code}>{activeHost}</code>
                  <span className={styles.muted}>{domainList.length} scans registrados</span>
                </div>
                {/* Filter bar */}
                <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 12, flexWrap: "wrap" }}>
                  {([
                    { key: "all",       labelKey: "changes.filtroTodos" },
                    { key: "manual",    labelKey: "changes.filtroManual" },
                    { key: "scheduled", labelKey: "changes.filtroAgendado" },
                    { key: "active",    labelKey: "changes.filtroAtivo" },
                    { key: "passive",   labelKey: "changes.filtroPassivo" },
                  ] as const).map(f => (
                    <button
                      key={f.key}
                      onClick={() => setDomainFilter(f.key)}
                      className={`${styles.btn} ${domainFilter === f.key ? styles.btnScan : styles.btnGhost}`}
                      style={{ fontSize: 11, padding: "3px 10px" }}
                    >
                      {t(f.labelKey)}
                    </button>
                  ))}
                  <span className={styles.muted} style={{ fontSize: 11, marginLeft: 4 }}>
                    {t("comum.resultados", filteredDomain.length)}
                  </span>
                </div>
                {filteredDomain.length === 0 ? (
                  <div className={styles.empty}>{t("changes.semFiltro")}</div>
                ) : (
                  filteredDomain.map((s, idx) => (
                    <ScanTimelineRow key={s.id} s={s} idx={idx} isFirst={idx === 0} showHost={false} {...rowProps} />
                  ))
                )}
              </div>
            );
          })()}

          {!domainLoading && !domainError && domainList.length === 0 && activeHost && (
            <div className={styles.empty}>{t("changes.semScanPara")} <code>{activeHost}</code>.</div>
          )}
        </>
      )}

      {/* ── Aba: Análise de Score ── */}
      {tab === "analysis" && (
        <>
          {/* Domain selector */}
          {registeredDomains.length > 0 && (
            <div className={styles.changesQuickSelect}>
              <span className={styles.muted} style={{ fontSize: 11, letterSpacing: ".5px" }}>{t("changes.dominiosCadastrados")}</span>
              <div className={styles.changesChips}>
                {registeredDomains.map(d => (
                  <button
                    key={d.id}
                    className={`${styles.changesChip} ${analysisHost === d.host ? styles.changesChipActive : ""}`}
                    onClick={() => { setAnalysisHost(d.host); setAnalysisPath(null); }}
                  >
                    {d.verified && <span className={styles.ok} style={{ fontSize: 10 }}>✓ </span>}
                    {d.host}
                  </button>
                ))}
              </div>
            </div>
          )}
          <form
            onSubmit={e => {
              e.preventDefault();
              // Antes cortava o caminho com split("/")[0]: buscar site.com/login
              // abria o grafico do dominio inteiro.
              const { host: h, path: p } = separarUrl(analysisSearch);
              if (h) { setAnalysisHost(h); setAnalysisPath(p); }
            }}
            className={styles.scheduleForm}
          >
            <input
              className={styles.urlInput}
              value={analysisSearch}
              onChange={e => setAnalysisSearch(e.target.value)}
              placeholder={t("scan.placeholder")}
            />
            <button
              className={`${styles.btn} ${styles.btnScan}`}
              type="submit"
              disabled={!analysisSearch.trim()}
            >
              {t("comum.buscar")}
            </button>
          </form>

          {analysisHost && (
            <div style={{ marginTop: 16, display: "flex", flexDirection: "column", gap: 12 }}>
              <div className={styles.muted} style={{ fontFamily: "var(--mono)", fontSize: 11 }}>
                ◈ {t("changes.analisando")}{" "}
                <code style={{ color: "var(--accent)" }}>
                  {analysisHost}{caminhoEmAnalise && caminhoEmAnalise !== "/" ? caminhoEmAnalise : ""}
                </code>
              </div>
              {/* Uma serie por pagina: com mais de um caminho, o seletor troca qual
                  pagina o grafico mostra, em vez de misturar todas numa linha so. */}
              {caminhosEmAnalise.length > 1 && (
                <div className={styles.changesChips}>
                  {caminhosEmAnalise.map(p => (
                    <button
                      key={p.path}
                      className={`${styles.changesChip} ${caminhoEmAnalise === p.path ? styles.changesChipActive : ""}`}
                      onClick={() => setAnalysisPath(p.path)}
                      title={`${p.score}/100`}
                    >
                      {p.path === "/" ? t("changes.raiz") : p.path}
                    </button>
                  ))}
                </div>
              )}
              <ScoreHistoryChart host={analysisHost} path={caminhoEmAnalise} showFilter />
              <IntradayChart host={analysisHost} path={caminhoEmAnalise} />
            </div>
          )}

          {!analysisHost && (
            <div className={styles.empty}>{t("changes.selecioneDominio")}</div>
          )}
        </>
      )}
    </div>
  );
}

// ── Domains Page ─────────────────────────────────────────────────────────────

// ── Compliance ─────────────────────────────────────────────────────────────────

interface ComplianceItem {
  reference: string;
  title: string;
  requirement: string;
  status: "PASS" | "FAIL" | "WARN" | "NA";
  findings: string[];
  recommendation: string;
}

interface ComplianceReport {
  overallScore: number;
  riskLevel: string;
  lgpdItems: ComplianceItem[];
  isoItems: ComplianceItem[];
  lgpdPassed: number;
  lgpdFailed: number;
  isoPassed: number;
  isoFailed: number;
}

function CompliancePanel({ compliance }: { compliance: ComplianceReport }) {
  const { t } = useI18n();
  const [tab, setTab] = useState<"lgpd" | "iso">("lgpd");
  const [expanded, setExpanded] = useState<string | null>(null);

  const scoreColor =
    compliance.overallScore >= 80 ? "var(--secure)" :
    compliance.overallScore >= 60 ? "var(--info)" :
    compliance.overallScore >= 40 ? "var(--warning)" : "var(--critical)";

  const riskLevelColor =
    compliance.riskLevel === "COMPLIANT" ? "var(--secure)" :
    compliance.riskLevel === "LOW"       ? "var(--info)"   :
    compliance.riskLevel === "MEDIUM"    ? "var(--warning)":
    "var(--critical)";

  const items = tab === "lgpd" ? compliance.lgpdItems : compliance.isoItems;
  const passed = tab === "lgpd" ? compliance.lgpdPassed : compliance.isoPassed;
  const failed = tab === "lgpd" ? compliance.lgpdFailed : compliance.isoFailed;

  function statusColor(s: string) {
    return s === "PASS" ? "var(--secure)" : s === "FAIL" ? "var(--critical)" : "var(--warning)";
  }
  function statusIcon(s: string) {
    return s === "PASS" ? "✓" : s === "FAIL" ? "✗" : "⚠";
  }

  return (
    <div>
      {/* Header de score */}
      <div style={{ display: "flex", gap: 16, marginBottom: 16, alignItems: "center" }}>
        <div style={{ textAlign: "center" }}>
          <div style={{ fontFamily: "var(--mono)", fontSize: 32, fontWeight: 900, color: scoreColor, lineHeight: 1 }}>
            {compliance.overallScore}%
          </div>
          <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--text-muted)", letterSpacing: ".5px", marginTop: 2 }}>
            COMPLIANCE SCORE
          </div>
        </div>
        <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: 6 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)" }}>{t("compliance.riscoGeral")}</span>
            <span style={{ fontFamily: "var(--mono)", fontSize: 11, fontWeight: 700, color: riskLevelColor }}>{compliance.riskLevel}</span>
          </div>
          <div style={{ display: "flex", gap: 12 }}>
            <span style={{ fontFamily: "var(--mono)", fontSize: 10 }}>
              LGPD: <span style={{ color: "var(--secure)" }}>{compliance.lgpdPassed}✓</span>{" "}
              <span style={{ color: "var(--critical)" }}>{compliance.lgpdFailed}✗</span>
            </span>
            <span style={{ fontFamily: "var(--mono)", fontSize: 10 }}>
              ISO: <span style={{ color: "var(--secure)" }}>{compliance.isoPassed}✓</span>{" "}
              <span style={{ color: "var(--critical)" }}>{compliance.isoFailed}✗</span>
            </span>
          </div>
          {/* Progress bar */}
          <div style={{ height: 4, background: "var(--border2)", borderRadius: 2, overflow: "hidden" }}>
            <div style={{ height: "100%", width: `${compliance.overallScore}%`, background: scoreColor, transition: "width .4s" }} />
          </div>
        </div>
      </div>

      {/* Tabs LGPD / ISO */}
      <div style={{ display: "flex", gap: 4, marginBottom: 12 }}>
        {(["lgpd", "iso"] as const).map(aba => (
          <button key={aba} onClick={() => { setTab(aba); setExpanded(null); }}
            style={{
              fontFamily: "var(--mono)", fontSize: 10, fontWeight: 700, letterSpacing: ".5px",
              padding: "4px 12px", border: "1px solid",
              borderColor: tab === aba ? "var(--accent)" : "var(--border2)",
              background: tab === aba ? "var(--accent)" : "transparent",
              color: tab === aba ? "var(--bg)" : "var(--text-muted)",
              cursor: "pointer", borderRadius: 2
            }}>
            {aba === "lgpd" ? "LGPD" : t("compliance.iso")}
            <span style={{ marginLeft: 6, opacity: .7 }}>
              ({aba === "lgpd" ? compliance.lgpdFailed : compliance.isoFailed} issues)
            </span>
          </button>
        ))}
      </div>

      {/* Summary row */}
      <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--text-muted)", letterSpacing: ".5px", marginBottom: 8 }}>
        {t("compliance.conformes", passed, failed)} {tab === "lgpd" ? t("compliance.lgpdLei") : t("compliance.isoAnexo")}
      </div>

      {/* Items */}
      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        {items.map(item => {
          const key = item.reference;
          const isOpen = expanded === key;
          return (
            <div key={key}
              style={{
                border: "1px solid",
                borderColor: item.status === "PASS" ? "var(--border2)" : "var(--critical)30",
                borderRadius: 4,
                background: item.status === "FAIL" ? "var(--critical)08" : "var(--surface)",
                overflow: "hidden"
              }}>
              <div onClick={() => setExpanded(isOpen ? null : key)}
                style={{ display: "flex", alignItems: "center", gap: 10, padding: "8px 12px", cursor: "pointer", userSelect: "none" }}>
                <span style={{ fontFamily: "var(--mono)", fontSize: 13, color: statusColor(item.status), minWidth: 16 }}>
                  {statusIcon(item.status)}
                </span>
                <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--accent)", minWidth: 60, fontWeight: 700 }}>
                  {item.reference}
                </span>
                <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text)", flex: 1 }}>
                  {item.title}
                </span>
                {item.status === "FAIL" && (
                  <span style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--critical)", background: "var(--critical)20", padding: "1px 6px", borderRadius: 2 }}>
                    {item.findings.length} issue{item.findings.length !== 1 ? "s" : ""}
                  </span>
                )}
                <span style={{ color: "var(--text-muted)", fontSize: 10 }}>{isOpen ? "▲" : "▼"}</span>
              </div>
              {isOpen && (
                <div style={{ borderTop: "1px solid var(--border2)", padding: "10px 12px", display: "flex", flexDirection: "column", gap: 8, userSelect: "text" }}
                     onClick={e => e.stopPropagation()}>
                  <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--text-muted)", lineHeight: 1.5 }}>
                    {item.requirement}
                  </div>
                  {item.findings.length > 0 && (
                    <div>
                      <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--critical)", letterSpacing: ".5px", marginBottom: 4 }}>
                        {t("compliance.naoConformidades")}
                      </div>
                      {item.findings.map((f, i) => (
                        <div key={i} style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text)", padding: "2px 0 2px 8px", borderLeft: "2px solid var(--critical)" }}>
                          {f}
                        </div>
                      ))}
                    </div>
                  )}
                  <div style={{ background: "var(--accent)10", borderRadius: 3, padding: "6px 10px" }}>
                    <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--accent)", letterSpacing: ".5px", marginBottom: 3 }}>
                      {t("compliance.recomendacao")}
                    </div>
                    <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text)", lineHeight: 1.5 }}>
                      {item.recommendation}
                    </div>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface SubdomainInfo {
  host: string;
  alive: boolean;
  httpStatus: number | null;
  ip: string | null;
}

function DomainsPage() {
  const { t } = useI18n();
  const { user } = useAuth();
  const [domains, setDomains]   = useState<DomainDto[]>([]);
  const [loading, setLoading]   = useState(true);
  const [host, setHost]         = useState("");
  const [adding, setAdding]     = useState(false);
  const [error, setError]       = useState<string | null>(null);
  const [verifying, setVerifying] = useState<string | null>(null);
  const [copied, setCopied]     = useState<string | null>(null);
  const [enumerating, setEnumerating] = useState<string | null>(null);
  const [subdomains, setSubdomains]   = useState<Record<string, SubdomainInfo[]>>({});
  const [openEnum, setOpenEnum]       = useState<string | null>(null);

  const isCompany = user?.account?.type === "COMPANY";

  async function load() {
    try { setDomains((await api.get<DomainDto[]>("/domains")).data); }
    catch { setError(t("dominio.erroCarregar")); }
    finally { setLoading(false); }
  }

  useEffect(() => { load(); }, []);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    if (!host.trim()) return;
    setAdding(true); setError(null);
    try { await api.post("/domains", { host: host.trim() }); setHost(""); await load(); }
    catch (err: any) { setError(err?.response?.data?.message ?? t("dominio.erroCadastrar")); }
    finally { setAdding(false); }
  }

  async function remove(id: string, h: string) {
    if (!confirm(t("dominio.confirmarRemocao", h))) return;
    try { await api.delete(`/domains/${id}`); await load(); }
    catch (e: any) { setError(e?.response?.data?.message ?? t("dominio.erroRemover")); }
  }

  async function verify(id: string) {
    setVerifying(id); setError(null);
    try { await api.post(`/domains/${id}/verify`); await load(); }
    catch (e: any) { setError(e?.response?.data?.message ?? t("dominio.erroVerificar")); }
    finally { setVerifying(null); }
  }

  async function enumerate(id: string) {
    setEnumerating(id); setError(null);
    setOpenEnum(id);
    try {
      const res = await api.post<SubdomainInfo[]>(`/domains/${id}/enumerate`);
      setSubdomains(prev => ({ ...prev, [id]: res.data }));
    } catch (e: any) {
      setError(e?.response?.data?.message ?? t("dominio.erroEnumerar"));
      setOpenEnum(null);
    } finally { setEnumerating(null); }
  }

  function copyToken(token: string, id: string) {
    navigator.clipboard.writeText(token);
    setCopied(id);
    setTimeout(() => setCopied(null), 2000);
  }

  function statusColor(s: number | null) {
    if (!s) return "var(--text-muted)";
    if (s < 300) return "var(--secure)";
    if (s < 400) return "var(--info)";
    if (s < 500) return "var(--warning)";
    return "var(--critical)";
  }

  return (
    <div className={styles.adminWrap}>
      <h2 className={styles.adminTitle}>{t("dominio.titulo")}</h2>

      <form onSubmit={add} className={styles.scheduleForm}>
        <input
          className={styles.urlInput}
          value={host}
          onChange={e => setHost(e.target.value)}
          placeholder={t("scan.placeholder")}
          disabled={adding}
        />
        <button className={`${styles.btn} ${styles.btnScan}`} type="submit" disabled={adding || !host.trim()}>
          {adding ? "..." : t("dominio.adicionar")}
        </button>
      </form>

      {error && <div className={styles.errorBox}>{error}</div>}

      {loading ? (
        <div className={styles.empty}>{t("app.carregando")}</div>
      ) : domains.length === 0 ? (
        <div className={styles.empty}>{t("dominio.vazio")}</div>
      ) : (
        <div className={styles.domainList}>
          {domains.map(d => (
            <div key={d.id} className={styles.domainCard}>
              <div className={styles.domainCardHeader}>
                <div className={styles.domainCardLeft}>
                  <span className={d.verified ? styles.ok : styles.bad}>
                    {d.verified ? "✓" : "✗"}
                  </span>
                  <code className={styles.code}>{d.host}</code>
                  <span className={d.verified ? `${styles.tag} ${styles.secure}` : `${styles.tag} ${styles.tagFree}`}>
                    {d.verified ? t("dominio.verificado") : t("dominio.pendente")}
                  </span>
                  {d.verifiedAt && (
                    <span className={styles.muted} style={{ fontSize: 11 }}>
                      em {formatarData(d.verifiedAt)}
                    </span>
                  )}
                </div>
                <div className={styles.actionBtns}>
                  {!d.verified && (
                    <button className={`${styles.btn} ${styles.btnGhost}`}
                      onClick={() => verify(d.id)} disabled={verifying === d.id}>
                      {verifying === d.id ? t("dominio.verificando") : t("dominio.verificar")}
                    </button>
                  )}
                  {/* Enumeração de subdomínios — apenas EMPRESA + domínio verificado */}
                  {d.verified && isCompany && (
                    <button
                      className={`${styles.btn} ${styles.btnGhost}`}
                      onClick={() => openEnum === d.id ? setOpenEnum(null) : enumerate(d.id)}
                      disabled={enumerating === d.id}
                      title={t("dominio.enumerar")}
                    >
                      {enumerating === d.id ? t("dominio.enumerando") : openEnum === d.id ? t("dominio.fechar") : t("dominio.subdominios")}
                    </button>
                  )}
                  <button className={`${styles.btn} ${styles.btnDanger}`} onClick={() => remove(d.id, d.host)}>
                    {t("comum.remover")}
                  </button>
                </div>
              </div>

              {!d.verified && (
                <div className={styles.domainVerifyInstructions}>
                  <div className={styles.domainVerifyStep}>
                    <span className={styles.stepNum}>1</span>
                    <div>
                      <div className={styles.stepTitle}>{t("dominio.crieArquivo")}</div>
                      <code className={styles.stepCode}>https://{d.host}/.well-known/cyberaudit.txt</code>
                    </div>
                  </div>
                  <div className={styles.domainVerifyStep}>
                    <span className={styles.stepNum}>2</span>
                    <div>
                      <div className={styles.stepTitle}>{t("posse.conteudoArquivo")}</div>
                      <div className={styles.tokenRow}>
                        <code className={styles.stepCode}>{d.verificationToken}</code>
                        <button className={styles.copyBtn} onClick={() => copyToken(d.verificationToken, d.id)}>
                          {copied === d.id ? t("posse.copiado") : t("comum.copiar")}
                        </button>
                      </div>
                    </div>
                  </div>
                  <div className={styles.domainVerifyStep}>
                    <span className={styles.stepNum}>3</span>
                    <div>
                      <div className={styles.stepTitle}>{t("dominio.cliqueVerificar")}</div>
                    </div>
                  </div>
                </div>
              )}

              {/* Resultados de enumeração */}
              {openEnum === d.id && subdomains[d.id] && (
                <div style={{ marginTop: 12, borderTop: "1px solid var(--border2)", paddingTop: 12 }}>
                  <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)", letterSpacing: ".5px", marginBottom: 8 }}>
                    {t("dominio.subdominiosDescobertos", subdomains[d.id].length)}
                    <span style={{ marginLeft: 8, color: "var(--secure)" }}>
                      {t("dominio.ativosContagem", subdomains[d.id].filter(s => s.alive).length)}
                    </span>
                  </div>
                  <table className={styles.table} style={{ width: "100%" }}>
                    <thead>
                      <tr>
                        <th>{t("dominio.subdominio")}</th>
                        <th>Status</th>
                        <th>HTTP</th>
                        <th>IP</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {subdomains[d.id].map((s, i) => (
                        <tr key={i}>
                          <td><code style={{ fontFamily: "var(--mono)", fontSize: 11 }}>{s.host}</code></td>
                          <td>
                            <span style={{ color: s.alive ? "var(--secure)" : "var(--text-muted)", fontFamily: "var(--mono)", fontSize: 10 }}>
                              {s.alive ? t("dominio.ativo") : t("dominio.inativo")}
                            </span>
                          </td>
                          <td>
                            {s.httpStatus
                              ? <span style={{ color: statusColor(s.httpStatus), fontFamily: "var(--mono)", fontSize: 11, fontWeight: 700 }}>{s.httpStatus}</span>
                              : <span className={styles.muted}>—</span>}
                          </td>
                          <td><span className={styles.muted} style={{ fontSize: 10 }}>{s.ip ?? "—"}</span></td>
                          <td>
                            {s.alive && (
                              <button
                                className={`${styles.btn} ${styles.btnGhost}`}
                                style={{ fontSize: 10, padding: "2px 8px" }}
                                onClick={() => {
                                  // Copia o host para o scanner (navega para scan tab)
                                  navigator.clipboard.writeText(s.host);
                                }}
                                title={t("dominio.copiarScanner")}
                              >
                                {t("comum.copiar")}
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {subdomains[d.id].length === 0 && (
                    <div className={styles.empty}>{t("dominio.semSubdominios")}</div>
                  )}
                </div>
              )}
              {openEnum === d.id && enumerating === d.id && (
                <div style={{ marginTop: 10, fontFamily: "var(--mono)", fontSize: 11, color: "var(--text-muted)" }}>
                  {t("dominio.consultandoCt")}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Main App ──────────────────────────────────────────────────────────────────



// ── Intraday Score Chart ──────────────────────────────────────────────────────

function IntradayChart({ host, path = null }: { host: string; path?: string | null }) {
  const { t } = useI18n();
  const todayStr = new Date().toISOString().slice(0, 10);
  const [selectedDate, setSelectedDate] = useState(todayStr);
  const [scans, setScans]   = useState<HistorySummary[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!host || !selectedDate) return;
    setLoading(true);
    setScans([]);
    api.get<HistorySummary[]>(`/history/${host}?from=${selectedDate}&to=${selectedDate}${path ? `&path=${encodeURIComponent(path)}` : ""}`)
      .then(res => setScans([...res.data].sort((a, b) =>
        new Date(a.scannedAt).getTime() - new Date(b.scannedAt).getTime()
      )))
      .catch(() => setScans([]))
      .finally(() => setLoading(false));
  }, [host, path, selectedDate]);

  const points = scans.map(s => {
    const dt = new Date(s.scannedAt);
    return {
      ts:    dt.getTime(),
      score: s.score,
      risk:  s.riskLevel,
      label: formatarHora(dt, { hour: "2-digit", minute: "2-digit" }),
    };
  });

  const dateLabel = selectedDate
    ? formatarData(selectedDate + "T12:00:00", {
        weekday: "short", day: "2-digit", month: "2-digit", year: "numeric",
      })
    : "";

  return (
    <Card title={t("grafico.intraday")}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10, flexWrap: "wrap" }}>
        <input
          type="date"
          value={selectedDate}
          max={todayStr}
          onChange={e => setSelectedDate(e.target.value)}
          style={{
            background: "var(--surface)", border: "1px solid var(--border2)",
            borderRadius: "var(--radius-sm)", color: "var(--text)",
            fontFamily: "var(--mono)", fontSize: 11, padding: "3px 8px",
            cursor: "pointer", outline: "none",
          }}
        />
        <span className={styles.muted} style={{ fontSize: 11 }}>{dateLabel}</span>
        {loading && <span className={styles.muted} style={{ fontSize: 11 }}>{t("grafico.carregando")}</span>}
      </div>

      {!loading && points.length === 0 && (
        <div className={styles.empty} style={{ fontSize: 12, padding: "10px 0" }}>
          {t("changes.semScanNoDia")}
        </div>
      )}

      {!loading && points.length === 1 && (
        <div style={{ fontFamily: "var(--mono)", fontSize: 12, padding: "8px 0", color: "var(--text)" }}>
          1 scan · {points[0].label} · Score{" "}
          <strong style={{ color: "var(--info)" }}>{points[0].score}/100</strong>
        </div>
      )}

      {points.length >= 2 && (
        <>
          <div onMouseDown={e => e.preventDefault()} style={{ cursor: "default" }}>
            <ResponsiveContainer width="100%" height={140}>
              <LineChart data={points} margin={{ top: 8, right: 8, left: -28, bottom: 0 }}>
                <XAxis
                  dataKey="ts"
                  type="number"
                  scale="time"
                  domain={["dataMin", "dataMax"]}
                  tickCount={Math.min(points.length, 6)}
                  tickFormatter={(v: number) =>
                    formatarHora(v, { hour: "2-digit", minute: "2-digit" })
                  }
                  tick={{ fill: "var(--text-muted)", fontSize: 10, fontFamily: "var(--mono)" }}
                  axisLine={false}
                  tickLine={false}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: "var(--text-muted)", fontSize: 10, fontFamily: "var(--mono)" }}
                  axisLine={false}
                  tickLine={false}
                  ticks={[0, 25, 50, 75, 100]}
                />
                <Tooltip
                  contentStyle={{
                    background: "var(--surface)",
                    border: "1px solid var(--border)",
                    borderRadius: 4,
                    fontSize: 11,
                    fontFamily: "var(--mono)",
                    color: "var(--text)",
                  }}
                  formatter={(value) => [`${(value as number) ?? 0}/100`, "Score"]}
                  labelFormatter={(_: unknown, payload: readonly any[]) =>
                    payload?.length ? payload[0]?.payload?.label ?? "" : ""
                  }
                  trigger="hover"
                />
                <ReferenceLine y={85} stroke="var(--secure)"   strokeDasharray="3 3" strokeOpacity={0.3} />
                <ReferenceLine y={70} stroke="var(--info)"     strokeDasharray="3 3" strokeOpacity={0.3} />
                <ReferenceLine y={45} stroke="var(--warning)"  strokeDasharray="3 3" strokeOpacity={0.3} />
                <ReferenceLine y={20} stroke="var(--critical)" strokeDasharray="3 3" strokeOpacity={0.3} />
                <Line
                  type="monotone"
                  dataKey="score"
                  stroke="var(--info)"
                  strokeWidth={2}
                  dot={{ r: 3, fill: "var(--info)", strokeWidth: 0 }}
                  activeDot={{ r: 5, fill: "var(--info)", strokeWidth: 0 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className={styles.muted} style={{ fontSize: 10, marginTop: 2 }}>
            {t("grafico.scansNoDia", points.length)}
          </div>
        </>
      )}
    </Card>
  );
}

// ── Score History Chart ───────────────────────────────────────────────────────

/** `impact` nulo ou ausente: scan anterior ao rótulo, ou Backend sem a coluna. */
interface HistorySummary { id: string; url: string; host: string; scannedAt: string; activeMode: boolean; score: number; riskLevel: string; origin?: string; impact?: string | null; }

/** Um caminho scaneado dentro de um dominio, com o score do scan mais recente dele. */
interface PathSummary extends HistorySummary { path: string; }

// ── Security Headers — Card Grid ──────────────────────────────────────────────

/**
 * Metadados dos headers de segurança.
 *
 * Terceira tabela de módulo do arquivo, mesmo formato do TECH_RISK e do
 * AUDIT_ACTION_KEYS: fora de componente não existe `t()`, então guarda CHAVES e
 * quem renderiza resolve.
 *
 * `short` e `example` ficam literais de propósito — são termo técnico e valor de
 * configuração, iguais em qualquer idioma. Traduzir `default-src 'self'` seria
 * dar ao cliente um valor que não funciona.
 */
const HEADER_META: Record<string, { short: string; descKey: string; riskKey: string; example: string; tipKey: string }> = {
  "Content-Security-Policy":   { short: "CSP",        descKey: "hdr.csp.desc",      riskKey: "hdr.csp.risk",      example: "default-src 'self'; script-src 'self'",       tipKey: "hdr.csp.tip" },
  "Strict-Transport-Security": { short: "HSTS",       descKey: "hdr.hsts.desc",     riskKey: "hdr.hsts.risk",     example: "max-age=31536000; includeSubDomains; preload", tipKey: "hdr.hsts.tip" },
  "X-Frame-Options":           { short: "X-Frame",    descKey: "hdr.xframe.desc",   riskKey: "hdr.xframe.risk",   example: "DENY",                                        tipKey: "hdr.xframe.tip" },
  "X-Content-Type-Options":    { short: "MIME Guard", descKey: "hdr.nosniff.desc",  riskKey: "hdr.nosniff.risk",  example: "nosniff",                                     tipKey: "hdr.nosniff.tip" },
  "Referrer-Policy":           { short: "Referrer",   descKey: "hdr.referrer.desc", riskKey: "hdr.referrer.risk", example: "strict-origin-when-cross-origin",             tipKey: "hdr.referrer.tip" },
  "Permissions-Policy":        { short: "Permissions", descKey: "hdr.perms.desc",    riskKey: "hdr.perms.risk",    example: "camera=(), microphone=(), geolocation=()",     tipKey: "hdr.perms.tip" },
  "X-XSS-Protection":          { short: "XSS Filter", descKey: "hdr.xss.desc",      riskKey: "hdr.xss.risk",      example: "1; mode=block",                               tipKey: "hdr.xss.tip" },
  "Cache-Control":             { short: "Cache",      descKey: "hdr.cache.desc",    riskKey: "hdr.cache.risk",    example: "no-store, no-cache",                          tipKey: "hdr.cache.tip" },
};

function HeaderCardsPanel({ headers, host, related, managedPlatform }: { headers: Record<string, string>; host?: string | null; related?: RelatedHostHeaders[]; managedPlatform?: string | null }) {
  const { t } = useI18n();
  const [openSet, setOpenSet] = useState<Set<string>>(new Set());

  const toggle = (key: string) =>
    setOpenSet(prev => {
      const next = new Set(prev);
      next.has(key) ? next.delete(key) : next.add(key);
      return next;
    });

  const entries = Object.entries(headers);
  if (entries.length === 0) return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <div className={styles.empty}>{t("card.header.vazio")}</div>
      <RelatedHostsPanel related={related} />
    </div>
  );

  // Loja em plataforma gerida (VTEX, Shopify, Nuvemshop…) não controla parte dos
  // cabeçalhos: quem serve a resposta é a plataforma. Só nota quando há header
  // pendente — se está tudo OK, não há de quem "dividir a responsabilidade".
  const temPendencia = entries.some(([, v]) => !v.startsWith("OK"));

  // 3 colunas flex independentes — expandir um card não afeta as outras colunas
  const cols: [string, string][][] = [[], [], []];
  entries.forEach(([k, v], i) => cols[i % 3].push([k, v]));

  const renderCard = ([key, val]: [string, string]) => {
        const isOk      = val.startsWith("OK");
        const isMissing = val.startsWith("MISSING");
        const color     = isOk ? "var(--secure)" : isMissing ? "var(--critical)" : "var(--warning)";
        const icon      = isOk ? "✓" : isMissing ? "✗" : "⚠";
        const statusTxt = isOk ? "OK" : isMissing ? "MISSING" : "WEAK";
        const meta      = HEADER_META[key];
        const isOpen    = openSet.has(key);

        return (
          <div
            key={key}
            onClick={() => toggle(key)}
            style={{
              background: "var(--surface)",
              border: `1px solid ${isOpen ? color : "var(--border)"}`,
              borderLeft: `3px solid ${color}`,
              borderRadius: "var(--radius)",
              padding: "12px 14px",
              cursor: "pointer",
              transition: "border-color .15s",
              userSelect: "none",
              display: "flex",
              flexDirection: "column",
              gap: 0,
              minHeight: 130,
            }}
            onMouseEnter={e => !isOpen && ((e.currentTarget as HTMLDivElement).style.borderColor = color)}
            onMouseLeave={e => !isOpen && ((e.currentTarget as HTMLDivElement).style.borderColor = "var(--border)")}
          >
            {/* Top row: name + status */}
            <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 8 }}>
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>
                  {meta?.short ?? key}
                </div>
                <code style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                  {key}
                </code>
              </div>
              <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 1, flexShrink: 0 }}>
                <span style={{ color, fontFamily: "var(--mono)", fontSize: 15, lineHeight: 1 }}>{icon}</span>
                <span style={{ color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700, letterSpacing: ".5px" }}>{statusTxt}</span>
              </div>
            </div>

            {/* Brief description — always visible */}
            {meta && (
              <p style={{ fontSize: 10, color: "var(--text-dim)", margin: "8px 0 0", lineHeight: 1.55, flex: 1 }}>
                {t(meta.descKey)}
              </p>
            )}

            {/* Hint to click */}
            {!isOpen && (
              <span style={{ fontSize: 9, color: "var(--text-muted)", marginTop: 8, fontFamily: "var(--mono)" }}>
                {t("card.cliquePara", isOk ? t("card.header.verDetalhes") : t("card.header.verComoCorrigir"))}
              </span>
            )}

            {/* Expanded detail */}
            {isOpen && meta && (
              <div style={{ marginTop: 10, borderTop: "1px solid var(--border2)", paddingTop: 8 }} onClick={e => e.stopPropagation()}>
                {isOk ? (
                  <p style={{ fontSize: 11, color: "var(--secure)", margin: "0 0 6px", fontFamily: "var(--mono)" }}>
                    {t("card.header.presenteOk")}
                  </p>
                ) : (
                  <p style={{ fontSize: 11, color: "var(--text-dim)", margin: "0 0 8px", lineHeight: 1.5 }}>
                    <span style={{ color }}>{t("card.risco")} </span>{t(meta.riskKey)}
                  </p>
                )}
                <div style={{ marginBottom: 8 }}>
                  <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", letterSpacing: ".5px", display: "block", marginBottom: 4 }}>{t("card.header.valorRecomendado")}</span>
                  <code style={{ fontSize: 10, color: "var(--accent)", fontFamily: "var(--mono)", wordBreak: "break-all", display: "block", background: "var(--bg)", padding: "5px 8px", borderRadius: 3 }}>
                    {meta.example}
                  </code>
                </div>
                <p style={{ fontSize: 10, color: "var(--text-muted)", margin: 0, lineHeight: 1.5, fontStyle: "italic" }}>
                  ◈ {t(meta.tipKey)}
                </p>
              </div>
            )}
            {isOpen && !meta && (
              <div style={{ marginTop: 8, borderTop: "1px solid var(--border2)", paddingTop: 8, fontSize: 11, color: "var(--text-dim)" }}>
                {t("card.header.valorBruto")} <code style={{ fontFamily: "var(--mono)", color: "var(--text)" }}>{val}</code>
              </div>
            )}
          </div>
        );
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      {managedPlatform && temPendencia && (
        <div className={styles.platformNote}>ⓘ {t("card.header.plataforma", managedPlatform)}</div>
      )}
      {host && (
        <div style={{ fontSize: 11, color: "var(--text-muted)", lineHeight: 1.5 }}>
          {t("card.header.doHost")}{" "}
          <code style={{ fontFamily: "var(--mono)", color: "var(--text)" }}>{host}</code>.
          {" "}{t("card.header.outrosHostsIni")}{" "}
          <code style={{ fontFamily: "var(--mono)" }}>server.…</code>{t("card.header.outrosHostsFim")}
        </div>
      )}
      <div style={{ display: "flex", gap: 12 }}>
        {cols.map((col, ci) => (
          <div key={ci} style={{ flex: 1, display: "flex", flexDirection: "column", gap: 10 }}>
            {col.map(renderCard)}
          </div>
        ))}
      </div>
      <RelatedHostsPanel related={related} />
    </div>
  );
}

// ── Related Hosts — Security Headers (informativo, fora do score) ──────────────

function RelatedHostsPanel({ related }: { related?: RelatedHostHeaders[] }) {
  const { t } = useI18n();
  if (!related || related.length === 0) return null;
  return (
    <div style={{ marginTop: 4 }}>
      <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text)", marginBottom: 6 }}>
        {t("card.header.hostsRelacionados")}{" "}
        <span style={{ fontWeight: 400, color: "var(--text-muted)", fontSize: 11 }}>
          {t("card.header.foraDoScore")}
        </span>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {related.map(rh => (
          <div key={rh.host} style={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "var(--radius)", padding: "10px 12px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
              <code style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)" }}>{rh.host}</code>
              <span style={{ fontSize: 11, color: rh.missingCount > 0 ? "var(--critical)" : "var(--secure)" }}>
                {t("card.header.ausentes", rh.missingCount)}
              </span>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {Object.entries(rh.headers ?? {}).map(([k, v]) => {
                const ok = v.startsWith("OK");
                const missing = v.startsWith("MISSING");
                const color = ok ? "var(--secure)" : missing ? "var(--critical)" : "var(--warning)";
                const short = HEADER_META[k]?.short ?? k;
                return (
                  <span key={k} title={`${k}: ${v}`} style={{ fontSize: 10, fontFamily: "var(--mono)", color, border: `1px solid ${color}`, borderRadius: 3, padding: "1px 6px" }}>
                    {ok ? "✓" : missing ? "✗" : "⚠"} {short}
                  </span>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Shared card toggle hook ───────────────────────────────────────────────────

function useCardSet() {
  const [openSet, setOpenSet] = useState<Set<string>>(new Set());
  const toggle = (k: string) =>
    setOpenSet(prev => { const n = new Set(prev); n.has(k) ? n.delete(k) : n.add(k); return n; });
  return { openSet, toggle };
}

/** Distribui items em N colunas flex independentes — expande sem afetar outras colunas */
function ColsGrid({ items, cols = 3, gap = 8 }: { items: React.ReactNode[]; cols?: number; gap?: number }) {
  const columns: React.ReactNode[][] = Array.from({ length: cols }, () => []);
  items.forEach((item, i) => columns[i % cols].push(item));
  return (
    <div style={{ display: "flex", gap, alignItems: "flex-start", marginTop: gap }}>
      {columns.map((col, ci) => (
        <div key={ci} style={{ flex: 1, display: "flex", flexDirection: "column", gap }}>
          {col}
        </div>
      ))}
    </div>
  );
}

// ── Shared card shell ─────────────────────────────────────────────────────────

function ModCard({
  id: _id, color, isOpen, onToggle, top, mid, bottom, minH = 110,
}: {
  id: string; color: string; isOpen: boolean; onToggle: () => void;
  top: React.ReactNode; mid?: React.ReactNode; bottom: React.ReactNode; minH?: number;
}) {
  const { t } = useI18n();
  return (
    <div
      onClick={onToggle}
      style={{
        background: "var(--surface)",
        border: `1px solid ${isOpen ? color : "var(--border)"}`,
        borderLeft: `3px solid ${color}`,
        borderRadius: "var(--radius)",
        padding: "12px 14px",
        cursor: "pointer",
        transition: "border-color .15s",
        userSelect: "none",
        minHeight: minH,
        display: "flex",
        flexDirection: "column",
      }}
      onMouseEnter={e => !isOpen && ((e.currentTarget as HTMLDivElement).style.borderColor = color)}
      onMouseLeave={e => !isOpen && ((e.currentTarget as HTMLDivElement).style.borderColor = "var(--border)")}
    >
      {top}
      {mid && <div style={{ flex: 1 }}>{mid}</div>}
      {!isOpen && (
        <span style={{ fontSize: 9, color: "var(--text-muted)", marginTop: 6, fontFamily: "var(--mono)" }}>
          {t("card.verDetalhes")}
        </span>
      )}
      {isOpen && (
        <div style={{ marginTop: 8, borderTop: "1px solid var(--border2)", paddingTop: 8, userSelect: "text" }}
             onClick={e => e.stopPropagation()}>
          {bottom}
        </div>
      )}
    </div>
  );
}

/** Verde com ✓ quando a verificação rodou e nada achou; amarelo com ⚠ quando não há veredito. */
function EmptyCard({ msg }: { msg: string | CartaoVazio }) {
  const { texto, verificado } = typeof msg === "string" ? { texto: msg, verificado: true } : msg;
  const cor = verificado ? "var(--secure)" : "var(--warning)";
  return (
    <div style={{
      background: "var(--surface)", border: `1px solid ${cor}`,
      borderLeft: `3px solid ${cor}`, borderRadius: "var(--radius)",
      padding: "16px 18px", marginTop: 8, display: "flex", alignItems: "center", gap: 10,
    }}>
      <span style={{ color: cor, fontSize: 18 }}>{verificado ? "✓" : "⚠"}</span>
      <span style={{ color: cor, fontFamily: "var(--mono)", fontSize: 12 }}>{texto}</span>
    </div>
  );
}

const GRID3: React.CSSProperties = { display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8, marginTop: 8, alignItems: "start" };
const GRID2: React.CSSProperties = { display: "grid", gridTemplateColumns: "repeat(2, 1fr)", gap: 8, marginTop: 8, alignItems: "start" };

// ── Transport Security Cards ───────────────────────────────────────────────────

/**
 * A partir de quantos dias restantes o certificado merece alerta — em proporção
 * à vida útil total, espelhando o ScoreService.renewalWarningThreshold do backend.
 *
 * Julgar por dias absolutos fica cada vez mais errado: o CA/Browser Forum está
 * reduzindo o máximo para 200 dias (2026), 100 (2027) e 47 (2029).
 */
function certRenewalThreshold(totalValidityDays?: number | null): number {
  if (!totalValidityDays || totalValidityDays <= 0) return 7;   // vida útil desconhecida
  return Math.min(Math.max(Math.round(totalValidityDays * 0.1), 1), 30);
}

function TransportCardsPanel({ r }: { r: any }) {
  const { t } = useI18n();
  const { openSet, toggle } = useCardSet();
  const tls = r?.tlsDetails;
  const ssl = r?.sslInfo;
  const days = ssl?.daysRemaining ?? null;
  // Proporcional à vida útil do certificado, igual ao ScoreService. Com o limite
  // antigo em dias absolutos (<30 vermelho, <90 amarelo), um Let's Encrypt — que
  // vive 90 dias e renova aos 30 — ficava amarelo quase o ciclo inteiro e vermelho
  // justamente durante a renovação normal.
  const daysColor = days === null
    ? "var(--text-muted)"
    : days <= 0
      ? "var(--critical)"
      : days < certRenewalThreshold(ssl?.totalValidityDays)
        ? "var(--warning)"
        : "var(--secure)";
  const proto = tls?.negotiatedProtocol ?? "—";
  const protoColor = tls?.weakProtocol ? "var(--critical)" : "var(--secure)";
  const certColor = ssl?.valid ? "var(--secure)" : "var(--critical)";

  const cards = [
    {
      key: "protocol", title: t("card.tls.protocolo"), value: proto, color: protoColor,
      icon: tls?.weakProtocol ? "✗" : "✓", status: tls?.weakProtocol ? t("card.fraco") : "OK",
      desc: t("card.tls.protocoloDesc"),
      detail: tls?.weakProtocol
        ? t("card.tls.protocoloFraco")
        : t("card.tls.protocoloOk"),
    },
    {
      key: "cipher", title: t("card.tls.cipher"), value: tls?.cipherSuite ?? "—", color: "var(--info)",
      icon: "◈", status: "INFO",
      desc: t("card.tls.cipherDesc"),
      detail: (tls?.message ?? "") + t("card.tls.pfsNota"),
    },
    {
      key: "cert", title: t("card.cert.valido"), value: ssl?.valid ? t("card.cert.sim") : t("card.cert.nao"), color: certColor,
      icon: ssl?.valid ? "✓" : "✗", status: ssl?.valid ? "OK" : t("card.critico"),
      desc: t("card.cert.validoDesc"),
      detail: ssl?.valid
        ? t("card.cert.validoOk")
        : t("card.cert.validoRuim"),
    },
    {
      key: "expiry", title: t("card.cert.expiracao"), value: ssl?.expirationDate ?? "—", color: daysColor,
      icon: days !== null ? (days < 30 ? "✗" : days < 90 ? "⚠" : "✓") : "—",
      status: days !== null ? (days < 30 ? t("card.urgente") : days < 90 ? t("card.atencao") : "OK") : "—",
      desc: t("card.cert.expiracaoDesc"),
      detail: t("card.cert.expiracaoDica"),
    },
    {
      key: "days", title: t("card.cert.diasRestantes"), value: days !== null ? t("card.cert.diasValor", days) : "—", color: daysColor,
      icon: days !== null ? (days < 30 ? "✗" : days < 90 ? "⚠" : "✓") : "—",
      status: days !== null ? (days < 30 ? t("card.urgente") : days < 90 ? t("card.atencao") : "OK") : "—",
      desc: t("card.cert.diasDesc"),
      detail: days !== null && days < 30
        ? t("card.cert.dias30")
        : days !== null && days < 90
        ? t("card.cert.dias90")
        : t("card.cert.diasOk"),
    },
  ];

  return (
    <div style={GRID3}>
      {cards.map(c => (
        <ModCard key={c.key} id={c.key} color={c.color} isOpen={openSet.has(c.key)} onToggle={() => toggle(c.key)}
          top={
            <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
              <div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text)", fontWeight: 700 }}>{c.title}</div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: c.color, fontWeight: 700, marginTop: 3 }}>{c.value}</div>
              </div>
              <div style={{ flexShrink: 0, textAlign: "right" }}>
                <div style={{ color: c.color, fontSize: 14 }}>{c.icon}</div>
                <div style={{ color: c.color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700 }}>{c.status}</div>
              </div>
            </div>
          }
          mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{c.desc}</p>}
          bottom={<p style={{ fontSize: 11, color: "var(--text-dim)", margin: 0, lineHeight: 1.5 }}>{c.detail}</p>}
        />
      ))}
    </div>
  );
}

// ── DNS / Recon Cards ──────────────────────────────────────────────────────────

function DnsCardsPanel({ r }: { r: any }) {
  const { t } = useI18n();
  const { openSet, toggle } = useCardSet();
  const dns = r?.dnsSecurityResult;

  /**
   * A consulta DNS não chegou ao servidor — os registros podem existir.
   *
   * Sem isto, o painel se contradizia: o cabeçalho dizia "inconclusivo" e os
   * cards logo abaixo afirmavam "AUSENTE" em vermelho. Quem lê acredita no card,
   * não no cabeçalho, e vai reconfigurar um DNS que já estava correto.
   *
   * Vale só para os cards que dependem de DNS. security.txt e robots.txt são
   * verificados por HTTP e continuam válidos mesmo quando o DNS falha.
   */
  const dnsIndisponivel = dns?.lookupFailed === true;
  const semDns = (valor: string) => (dnsIndisponivel ? t("selo.naoVerificado") : valor);

  const cards = [
    {
      key: "spf", title: "SPF", present: dns?.spfPresent, warn: false, dependeDeDns: true,
      value: semDns(dns?.spfPresent ? dns.spfPolicy : t("selo.ausente")),
      desc: t("card.dns.spfDesc"),
      record: dns?.spfRecord,
      tip: t("card.dns.spfDica"),
    },
    {
      key: "dmarc", title: "DMARC", present: dns?.dmarcPresent, warn: false, dependeDeDns: true,
      // A política vem do registro: dmarcPolicy é o NÍVEL (STRONG/MEDIUM/WEAK) e virava
      // "p=medium". Registro duplicado (INVALID) mostra o nível, como o card do SPF.
      value: semDns(dns?.dmarcPresent
        ? (dns.dmarcPolicy !== "INVALID" && politicaDmarc(dns.dmarcRecord)) || dns.dmarcPolicy
        : t("selo.ausente")),
      desc: t("card.dns.dmarcDesc"),
      record: dns?.dmarcRecord,
      tip: t("card.dns.dmarcDica"),
    },
    {
      key: "dkim", title: "DKIM", present: dns?.dkimHintFound, warn: true, dependeDeDns: true,
      value: semDns(dns?.dkimHintFound ? t("card.dns.dkimSeletor", dns.dkimSelector) : t("card.dns.naoDetectado")),
      desc: t("card.dns.dkimDesc"),
      record: null,
      tip: t("card.dns.dkimDica"),
    },
    {
      key: "caa", title: t("card.dns.caa"), present: dns?.caaPresent, warn: true, dependeDeDns: true,
      value: semDns(dns?.caaPresent ? t("card.dns.configurado") : t("selo.ausente")),
      desc: t("card.dns.caaDesc"),
      record: dns?.caaRecord,
      tip: t("card.dns.caaDica"),
    },
    {
      key: "mx", title: t("card.dns.mx"), present: dns?.mxPresent, warn: true, dependeDeDns: true,
      value: semDns(dns?.mxPresent ? t("card.dns.mxServidores", dns.mxRecords?.length ?? 0) : t("card.dns.semMx")),
      desc: t("card.dns.mxDesc"),
      record: dns?.mxRecords?.slice(0, 3).join(", ") ?? null,
      tip: t("card.dns.mxDica"),
    },
    {
      // null = módulo não concluiu. Dizer "AUSENTE" nesse caso afirma sobre o
      // alvo uma coisa que o scanner não chegou a verificar.
      key: "sectxt", title: t("card.dns.securityTxt"),
      present: r?.securityTxtPresent === true, warn: true,
      naoVerificado: r?.securityTxtPresent === null,
      value: r?.securityTxtPresent === null
        ? t("selo.naoVerificado")
        : r?.securityTxtPresent
          ? (r.securityTxtContact || t("card.dns.presente"))
          : t("selo.ausente"),
      desc: t("card.dns.securityTxtDesc"),
      record: r?.securityTxtContact ? `Contact: ${r.securityTxtContact}` : null,
      tip: t("card.dns.securityTxtDica"),
    },
    {
      // Ausência do arquivo é recomendação (warn), path sensível exposto é falha
      // (crítico). Antes os dois casos caíam no mesmo "sem exposições" verde.
      key: "robots", title: t("card.dns.robots"),
      // undefined = scan salvo antes do campo existir: mantém o veredito antigo
      // em vez de pintar de vermelho um histórico que nunca foi avaliado assim.
      present: r?.robotsTxtPresent !== false && r?.robotsTxtPresent !== null
        && !(r?.sensitiveRobotsPaths?.length > 0),
      warn: r?.robotsTxtPresent === false,
      naoVerificado: r?.robotsTxtPresent === null,
      value: r?.robotsTxtPresent === null
        ? t("selo.naoVerificado")
        : r?.robotsTxtPresent === false
        ? t("selo.ausente")
        : r?.sensitiveRobotsPaths?.length > 0
          ? t("card.dns.pathsSensiveis", r.sensitiveRobotsPaths.length)
          : t("card.dns.semExposicoes"),
      desc: t("card.dns.robotsDesc"),
      record: r?.sensitiveRobotsPaths?.slice(0, 3).join(", ") ?? null,
      tip: r?.robotsTxtPresent === false ? t("card.dns.robotsAusenteDica") : t("card.dns.robotsDica"),
    },
  ];

  const cardNodes = cards.map(c => {
    // Três estados, não dois: encontrado, não encontrado e NÃO CONSULTADO.
    // O terceiro usa âmbar de propósito — vermelho afirmaria um problema que
    // não sabemos existir, e verde esconderia que a verificação não ocorreu.
    // Duas origens: o módulo de DNS caiu inteiro, ou este check específico não
    // concluiu (o Backend manda null em vez de um veredito que não tem).
    // A segunda só acontece com security.txt e robots.txt, que são lidos por HTTP: o
    // texto do card fala do site que não respondeu, e não da consulta DNS.
    const arquivoSemResposta = c.naoVerificado === true;
    const naoVerificado = arquivoSemResposta
      || (c.dependeDeDns === true && dnsIndisponivel);

    const color = naoVerificado ? "var(--warning)"
                : c.present     ? "var(--secure)"
                : c.warn        ? "var(--warning)"
                                : "var(--critical)";
    const icon  = naoVerificado ? "?" : c.present ? "✓" : c.warn ? "⚠" : "✗";
    const st    = naoVerificado ? "N/A" : c.present ? "OK" : c.warn ? "WARN" : "MISSING";

    // Por que não entrou na nota. Só aparece quando é o caso, para não virar
    // ruído nos cards que de fato pesaram.
    const notaScore = naoVerificado
      ? t(arquivoSemResposta ? "card.dns.foraDoScoreArquivo" : "card.dns.foraDoScoreFalha")
      : (c.warn && !c.present)
        ? t("card.dns.foraDoScoreRecomendacao")
        : null;

    return (
      <ModCard key={c.key} id={c.key} color={color} isOpen={openSet.has(c.key)} onToggle={() => toggle(c.key)}
        top={
          <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
            <div>
              <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>{c.title}</div>
              <div style={{ fontFamily: "var(--mono)", fontSize: 10, color, marginTop: 2 }}>{c.value}</div>
            </div>
            <div style={{ flexShrink: 0, textAlign: "right" }}>
              <div style={{ color, fontSize: 14 }}>{icon}</div>
              <div style={{ color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700 }}>{st}</div>
            </div>
          </div>
        }
        mid={
          <>
            <p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{c.desc}</p>
            {notaScore && (
              <p style={{ fontSize: 9, color: "var(--warning)", margin: "6px 0 0", lineHeight: 1.5 }}>
                ⚠ {notaScore}
              </p>
            )}
          </>
        }
        bottom={
          <>
            {naoVerificado && (
              <div style={{ marginBottom: 8, fontSize: 10, color: "var(--text-dim)", lineHeight: 1.5 }}>
                {t(arquivoSemResposta ? "card.dns.arquivoSemResposta" : "card.dns.consultaFalhou")}
              </div>
            )}
            {c.record && (
              <div style={{ marginBottom: 8 }}>
                <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", display: "block", marginBottom: 3 }}>{t("card.dns.registro")}</span>
                <code style={{ fontSize: 10, color: "var(--accent)", fontFamily: "var(--mono)", wordBreak: "break-all", display: "block", background: "var(--bg)", padding: "4px 6px", borderRadius: 3 }}>
                  {c.record}
                </code>
              </div>
            )}
            <p style={{ fontSize: 10, color: "var(--text-muted)", margin: 0, lineHeight: 1.5, fontStyle: "italic" }}>◈ {c.tip}</p>
          </>
        }
      />
    );
  });

  return (
    <div>
      {dns?.emailSpoofingRisk && (
        <div style={{
          background: "var(--surface)", borderRadius: "var(--radius)", border: "1px solid var(--border2)",
          padding: "8px 14px", display: "flex", alignItems: "center", gap: 12, marginTop: 8,
        }}>
          <span style={{ fontSize: 10, color: "var(--text-muted)", fontFamily: "var(--mono)", letterSpacing: ".5px" }}>{t("card.dns.riscoSpoofing")}</span>
          <span style={{ fontFamily: "var(--mono)", fontSize: 12, fontWeight: 700, color: dns.emailSpoofingRisk === "LOW" ? "var(--secure)" : dns.emailSpoofingRisk === "MEDIUM" ? "var(--warning)" : "var(--critical)" }}>
            {dns.emailSpoofingRisk}
          </span>
          {dns.summary && <span style={{ fontSize: 10, color: "var(--text-dim)", marginLeft: "auto" }}>{dns.summary}</span>}
        </div>
      )}
      <ColsGrid items={cardNodes} cols={3} />
    </div>
  );
}

// ── Cookie Cards ───────────────────────────────────────────────────────────────

function CookieCardsPanel({ cookies }: { cookies: any[] }) {
  const { t } = useI18n();
  const { openSet, toggle } = useCardSet();
  if (!cookies?.length) return <EmptyCard msg={t("card.cookie.semProblemas")} />;
  return (
    <div style={GRID2}>
      {cookies.map((c, idx) => {
        const key = `${c.name}-${idx}`;
        const color = c.risk === "CRITICAL" ? "var(--critical)" : c.risk === "HIGH" ? "var(--high)" : c.risk === "MEDIUM" ? "var(--warning)" : "var(--low)";
        const avisos = avisosDoCookie(c);
        return (
          <ModCard key={key} id={key} color={color} isOpen={openSet.has(key)} onToggle={() => toggle(key)} minH={90}
            top={
              <>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 6, marginBottom: 8 }}>
                  <code style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700, wordBreak: "break-all" }}>{c.name}</code>
                  <span style={{ color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700, background: `${color}22`, padding: "2px 5px", borderRadius: 3, flexShrink: 0 }}>{c.risk}</span>
                </div>
                <div style={{ display: "flex", gap: 10 }}>
                  <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: c.httpOnly ? "var(--secure)" : "var(--critical)" }}>{c.httpOnly ? "✓" : "✗"} HttpOnly</span>
                  <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: c.secure ? "var(--secure)" : "var(--critical)" }}>{c.secure ? "✓" : "✗"} Secure</span>
                  <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--text-muted)" }}>SS: {c.sameSite || "—"}</span>
                </div>
              </>
            }
            mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{c.issues}</p>}
            bottom={
              <>
                {avisos.includes("httpOnly") && <p style={{ fontSize: 10, color: "var(--text-muted)", margin: "0 0 5px", lineHeight: 1.5 }}>• <strong>{t("card.cookie.httpOnlyAusente")}</strong>: {t("card.cookie.httpOnlyTexto")}</p>}
                {avisos.includes("secure")   && <p style={{ fontSize: 10, color: "var(--text-muted)", margin: "0 0 5px", lineHeight: 1.5 }}>• <strong>{t("card.cookie.secureAusente")}</strong>: {t("card.cookie.secureTexto")}</p>}
                {avisos.includes("sameSite") && <p style={{ fontSize: 10, color: "var(--text-muted)", margin: 0, lineHeight: 1.5 }}>• <strong>{t("card.cookie.sameSiteAusente")}</strong>: {t("card.cookie.sameSiteTexto")}</p>}
              </>
            }
          />
        );
      })}
    </div>
  );
}

// ── Technology Cards ───────────────────────────────────────────────────────────

/**
 * Tabela de módulo, fora de componente — não tem acesso ao `t()`. Por isso guarda
 * CHAVES de catálogo, não texto: quem renderiza resolve. Foi a armadilha que a
 * tradução destes cards revelou.
 */
const TECH_RISK: Record<string, { descKey: string; riskKey: string; icon: string }> = {
  webServer:  { icon: "⬡",  descKey: "card.tech.webServerDesc",  riskKey: "card.tech.webServerRisco" },
  language:   { icon: "⟨⟩", descKey: "card.tech.linguagemDesc",  riskKey: "card.tech.linguagemDica" },
  backend:    { icon: "◻",  descKey: "card.tech.backendDesc",    riskKey: "card.tech.backendRisco" },
  framework:  { icon: "◈",  descKey: "card.tech.frameworkDesc",  riskKey: "card.tech.frameworkRisco" },
  cms:        { icon: "▦",  descKey: "card.tech.cmsDesc",        riskKey: "card.tech.cmsRisco" },
  cdn:        { icon: "◉",  descKey: "card.tech.cdnDesc",        riskKey: "card.tech.cdnRisco" },
  library:    { icon: "◎",  descKey: "card.tech.libraryDesc",    riskKey: "card.tech.libraryRisco" },
};

function TechCardsPanel({ tf }: { tf: any }) {
  const { t } = useI18n();
  const { openSet, toggle } = useCardSet();
  if (!tf || (!tf.webServer && !tf.backend && !tf.framework && !tf.cms && !tf.cdn && !tf.language && !tf.libraries?.length)) {
    return <div className={styles.empty}>{t("card.tech.vazio")}</div>;
  }
  const items: { key: string; cat: string; val: string; type: string }[] = [];
  if (tf.webServer)  items.push({ key: "webServer",  cat: t("card.tech.webServer"), val: tf.webServer,  type: "webServer" });
  if (tf.language)   items.push({ key: "language",   cat: "Language",   val: tf.language,   type: "language" });
  if (tf.backend)    items.push({ key: "backend",    cat: "Backend",    val: tf.backend,    type: "backend" });
  if (tf.framework)  items.push({ key: "framework",  cat: "Framework",  val: tf.framework,  type: "framework" });
  if (tf.cms)        items.push({ key: "cms",        cat: "CMS",        val: tf.cms,        type: "cms" });
  if (tf.cdn)        items.push({ key: "cdn",        cat: "CDN",        val: tf.cdn,        type: "cdn" });
  tf.libraries?.forEach((lib: string, i: number) => items.push({ key: `lib-${i}`, cat: "Library", val: lib, type: "library" }));

  return (
    <div style={GRID3}>
      {items.map(item => {
        const meta = TECH_RISK[item.type] ?? TECH_RISK.library;
        const isOpen = openSet.has(item.key);
        return (
          <ModCard key={item.key} id={item.key} color="var(--info)" isOpen={isOpen} onToggle={() => toggle(item.key)} minH={90}
            top={
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <div>
                  <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", letterSpacing: ".5px" }}>{item.cat.toUpperCase()}</span>
                  <div style={{ fontFamily: "var(--mono)", fontSize: 13, color: "var(--info)", fontWeight: 700, marginTop: 2 }}>{item.val}</div>
                </div>
                <span style={{ fontSize: 16, color: "var(--info)", lineHeight: 1 }}>{meta.icon}</span>
              </div>
            }
            mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{t(meta.descKey)}</p>}
            bottom={<p style={{ fontSize: 11, color: "var(--text-dim)", margin: 0, lineHeight: 1.5 }}><span style={{ color: "var(--warning)" }}>{t("card.risco")} </span>{t(meta.riskKey)}</p>}
          />
        );
      })}
      {tf.evidence?.length > 0 && (
        <div style={{ gridColumn: "1 / -1", background: "var(--surface)", border: "1px solid var(--border)", borderRadius: "var(--radius)", padding: "10px 14px" }}>
          <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", letterSpacing: ".5px" }}>{t("card.tech.evidencias")}</span>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6 }}>
            {tf.evidence.map((e: string, i: number) => (
              <code key={i} style={{ fontSize: 10, color: "var(--text-dim)", fontFamily: "var(--mono)", background: "var(--bg)", padding: "2px 6px", borderRadius: 3 }}>{e}</code>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ── CVE Cards ──────────────────────────────────────────────────────────────────

function CveCardsPanel({ cves, emptyMsg }: { cves: any[]; emptyMsg: CartaoVazio }) {
  const { t } = useI18n();
  const { openSet, toggle } = useCardSet();
  if (!cves?.length) return <EmptyCard msg={emptyMsg} />;
  return (
    <div style={GRID2}>
      {cves.map((cve, i) => {
        const key = `${cve.cveId}-${i}`;
        const color = cve.severity === "CRITICAL" ? "var(--critical)" : cve.severity === "HIGH" ? "var(--high)" : cve.severity === "MEDIUM" ? "var(--warning)" : "var(--low)";
        return (
          <ModCard key={key} id={key} color={color} isOpen={openSet.has(key)} onToggle={() => toggle(key)} minH={90}
            top={
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <div>
                  <a href={cve.referenceUrl} target="_blank" rel="noopener noreferrer"
                     style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--accent)", fontWeight: 700, textDecoration: "none" }}
                     onClick={e => e.stopPropagation()}>{cve.cveId}</a>
                  <span style={{ fontSize: 10, color: "var(--text-muted)", display: "block", marginTop: 2 }}>{cve.affectedSoftware}</span>
                </div>
                <div style={{ textAlign: "right", flexShrink: 0 }}>
                  <span style={{ color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700, background: `${color}22`, padding: "2px 5px", borderRadius: 3, display: "block" }}>{cve.severity}</span>
                  <span style={{ fontFamily: "var(--mono)", fontSize: 11, color, fontWeight: 700 }}>CVSS {cve.cvssScore?.toFixed(1)}</span>
                </div>
              </div>
            }
            mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{cve.description?.slice(0, 110)}{(cve.description?.length ?? 0) > 110 ? "..." : ""}</p>}
            bottom={
              <>
                <p style={{ fontSize: 11, color: "var(--text-dim)", margin: "0 0 8px", lineHeight: 1.5 }}>{cve.description}</p>
                <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 10, color: "var(--text-muted)", fontFamily: "var(--mono)" }}>Publicado: {cve.publishedDate}</span>
                  <a href={cve.referenceUrl} target="_blank" rel="noopener noreferrer"
                     style={{ fontSize: 10, color: "var(--accent)", fontFamily: "var(--mono)", textDecoration: "none" }}
                     onClick={e => e.stopPropagation()}>{t("card.cve.verNvd")}</a>
                </div>
              </>
            }
          />
        );
      })}
    </div>
  );
}

// ── Generic Finding Cards ──────────────────────────────────────────────────────

interface FindingItem {
  id: string;
  title: string;
  subtitle?: string;
  severity: string;
  extraTags?: { label: string; color: string }[];
  summary?: string;
  details: { label: string; value: React.ReactNode }[];
}

function FindingCardsPanel({ items, emptyMsg, cols = 2 }: { items: FindingItem[]; emptyMsg: string | CartaoVazio; cols?: number }) {
  const { openSet, toggle } = useCardSet();
  if (!items.length) return <EmptyCard msg={emptyMsg} />;
  return (
    <div style={{ display: "grid", gridTemplateColumns: `repeat(${cols}, 1fr)`, gap: 8, marginTop: 8, alignItems: "start" }}>
      {items.map(item => {
        const color = item.severity === "CRITICAL" ? "var(--critical)" : item.severity === "HIGH" ? "var(--high)" : item.severity === "MEDIUM" ? "var(--warning)" : item.severity === "LOW" ? "var(--low)" : "var(--info)";
        return (
          <ModCard key={item.id} id={item.id} color={color} isOpen={openSet.has(item.id)} onToggle={() => toggle(item.id)} minH={80}
            top={
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <code style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text)", fontWeight: 700, wordBreak: "break-all" }}>{item.title}</code>
                  {item.subtitle && <span style={{ fontSize: 10, color: "var(--text-muted)", display: "block", marginTop: 2 }}>{item.subtitle}</span>}
                </div>
                <div style={{ flexShrink: 0, display: "flex", flexDirection: "column", gap: 2, alignItems: "flex-end" }}>
                  <span style={{ color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700, background: `${color}22`, padding: "2px 5px", borderRadius: 3 }}>{item.severity}</span>
                  {item.extraTags?.map((tag, i) => (
                    <span key={i} style={{ color: tag.color, fontSize: 9, fontFamily: "var(--mono)", fontWeight: 700, background: `${tag.color}22`, padding: "2px 5px", borderRadius: 3 }}>{tag.label}</span>
                  ))}
                </div>
              </div>
            }
            mid={item.summary ? <p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{item.summary}</p> : undefined}
            bottom={
              <div>
                {item.details.map((d, i) => (
                  <div key={i} style={{ display: "flex", gap: 8, marginBottom: 5, alignItems: "flex-start" }}>
                    <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", letterSpacing: ".5px", flexShrink: 0, paddingTop: 1, minWidth: 70 }}>{d.label}</span>
                    <span style={{ fontSize: 10, color: "var(--text)", fontFamily: "var(--mono)", wordBreak: "break-all" }}>{d.value}</span>
                  </div>
                ))}
              </div>
            }
          />
        );
      })}
    </div>
  );
}

// ── Active Checks Panel ────────────────────────────────────────────────────────

function ActiveChecksPanel({ r, onShowPlans, canActiveScan, onVerifyOwnership }: {
  r: any; onShowPlans: () => void; canActiveScan: boolean; onVerifyOwnership: () => void;
}) {
  const { t } = useI18n();
  const { openSet, toggle } = useCardSet();

  const SecLabel = ({ label }: { label: string }) => (
    <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)", letterSpacing: "1px",
      marginTop: 20, marginBottom: 4, paddingBottom: 6, borderBottom: "1px solid var(--border2)" }}>
      {label}
    </div>
  );

  /* ── UPSELL (scan passivo) ── */
  if (!r.activeMode) {
    const GHOST_COLORS = ["var(--critical)", "var(--secure)", "var(--warning)", "var(--info)", "var(--high)", "var(--secure)"];
    const ghostCards = Array.from({ length: 6 }, (_, i) => (
      <div key={i} style={{
        background: "var(--surface)", border: `1px solid var(--border)`,
        borderLeft: `3px solid ${GHOST_COLORS[i]}`,
        borderRadius: "var(--radius)", padding: 14, minHeight: 110,
      }}>
        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
          <div style={{ height: 10, width: "55%", background: "var(--border2)", borderRadius: 3 }} />
          <div style={{ height: 10, width: "14%", background: "var(--border)", borderRadius: 3 }} />
        </div>
        <div style={{ height: 8, width: "38%", background: "var(--border)", borderRadius: 3, marginBottom: 10 }} />
        <div style={{ height: 7, width: "88%", background: "var(--border)", borderRadius: 3, marginBottom: 4 }} />
        <div style={{ height: 7, width: "72%", background: "var(--border)", borderRadius: 3 }} />
      </div>
    ));

    return (
      <div style={{ position: "relative", borderRadius: "var(--radius)", marginTop: 8, minHeight: 400, overflow: "hidden" }}>
        {/* Blurred ghost */}
        <div style={{ filter: "blur(5px)", pointerEvents: "none", userSelect: "none", opacity: 0.3 }}>
          <ColsGrid items={ghostCards} cols={3} />
        </div>
        {/* Gradient overlay */}
        <div style={{
          position: "absolute", inset: 0,
          background: "linear-gradient(to bottom, transparent 0%, var(--bg) 50%)",
          display: "flex", flexDirection: "column", alignItems: "center",
          justifyContent: "flex-end", padding: "0 24px 32px", textAlign: "center",
        }}>
          <div style={{ fontSize: 30, marginBottom: 10 }}>🔒</div>
          <div style={{ fontFamily: "var(--mono)", fontSize: 14, fontWeight: 700, color: "var(--text)", marginBottom: 8, letterSpacing: ".5px" }}>
            {t("ativo.moduloTitulo")}
          </div>
          <div style={{ fontSize: 11, color: "var(--text-dim)", marginBottom: 8, maxWidth: 400, lineHeight: 1.75 }}>
            {t("ativo.moduloDesc")}{" "}
            <strong style={{ color: "var(--accent)" }}>{t("ativo.scanAtivo")}</strong>.
          </div>
          <div style={{ fontSize: 11, color: "var(--text-dim)", marginBottom: 20, maxWidth: 400, lineHeight: 1.75 }}>
            ⚠ {t("ativo.exigeDono")}
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "7px 32px", marginBottom: 24, textAlign: "left" }}>
            {[t("ativo.wafDetection"), t("ativo.corsAnalysis"), t("ativo.sensitiveFiles"), t("ativo.xssSqli"), t("ativo.portScan"), t("ativo.dbErrorLeak")].map(f => (
              <div key={f} style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text-dim)", display: "flex", alignItems: "center", gap: 6 }}>
                <span style={{ color: "var(--secure)", fontSize: 13 }}>✓</span> {f}
              </div>
            ))}
          </div>
          {/* Quem já tem o plano não precisa de "ver planos" — o que falta é provar
              posse do domínio, e o botão certo abre o mesmo card usado no resto do
              produto para isso, direto com o host deste scan. */}
          <button onClick={canActiveScan ? onVerifyOwnership : onShowPlans} style={{
            background: "var(--accent)", color: "var(--bg)", border: "none",
            borderRadius: "var(--radius)", padding: "10px 26px",
            fontFamily: "var(--mono)", fontSize: 12, fontWeight: 700,
            cursor: "pointer", letterSpacing: ".5px",
          }}>
            {canActiveScan ? t("ativo.verificarPropriedade") : t("bloqueio.verPlanosMaiusculo")}
          </button>
        </div>
      </div>
    );
  }

  /* ── CONTEÚDO ATIVO ── */
  const waf  = r.wafDetectionResult;
  const cors = r.corsResult;
  // As seis verificações deste painel dividem um módulo só na barra lateral, então o
  // aviso precisa vir do estado de cada uma.
  const semResposta = (verificacao: string) => semVeredito(r.moduleStatus, verificacao);
  const vazio = (verificacao: string, msg: string) =>
    cartaoVazio(semResposta(verificacao), msg, t("vazio.naoVerificado"));
  const wafSemResposta = semResposta("WAF");

  const wafColor   = waf?.detected ? "var(--secure)" : wafSemResposta ? "var(--warning)" : "var(--text-muted)";
  const probeColor = waf?.probeResponse === "BLOCKED" ? "var(--secure)" : waf?.probeResponse === "PASSED" ? "var(--warning)" : "var(--text-muted)";
  const confColor  = waf?.confidence === "HIGH" ? "var(--secure)" : waf?.confidence === "MEDIUM" ? "var(--warning)" : "var(--text-muted)";

  const corsAvisos = cors?.tested ? avisosDoCors(cors) : [];
  const corsCards = cors?.tested ? [
    { key: "wildcard", title: t("ativo.wildcardOrigin"),  ok: !corsAvisos.includes("wildcard"),
      value: corsAvisos.includes("wildcard") ? t("ativo.aberto") : cors.wildcardOrigin ? t("ativo.abertoSemCredenciais") : t("ativo.seguro"),
      desc: t("ativo.wildcardDesc"), tip: t("ativo.wildcardDica") },
    { key: "reflects", title: t("ativo.reflectsOrigin"),  ok: !cors.reflectsOrigin,    value: cors.reflectsOrigin    ? t("ativo.reflete")  : t("ativo.seguro"),
      desc: t("ativo.refleteDesc"), tip: t("ativo.refleteDica") },
    { key: "creds",    title: t("ativo.credentials"),      ok: !corsAvisos.includes("creds"),
      value: corsAvisos.includes("creds") ? t("ativo.permitido") : cors.credentialsAllowed ? t("ativo.permitidoOrigemRestrita") : t("ativo.seguro"),
      desc: t("ativo.credentialsDesc"), tip: t("ativo.credentialsDica") },
    { key: "null",     title: t("ativo.nullOrigin"),       ok: !cors.nullOriginAccepted, value: cors.nullOriginAccepted ? t("ativo.aceito")  : t("ativo.seguro"),
      desc: t("ativo.nullOriginDesc"), tip: t("ativo.nullOriginDica") },
  ] : [];

  const probeCards = [
    { key: "surface", title: t("ativo.inputSurface"),  neutral: !r.inputSurfaceDetected, ok: false,
      value: r.inputSurfaceDetected ? "Detectada" : t("ativo.naoDetectada"),
      desc: t("ativo.inputSurfaceDesc"),
      tip: t("ativo.inputSurfaceDica") },
    { key: "xss",     title: t("ativo.xssProbe"),      neutral: !r.xssProbePerformed,    ok: r.xssProbePerformed,
      value: r.xssProbePerformed ? "Executado" : t("ativo.naoExecutado"),
      desc: t("ativo.xssProbeDesc"),
      tip: t("ativo.xssProbeDica") },
    { key: "rxss",    title: t("ativo.reflectedXss"),  neutral: !r.xssProbePerformed,    ok: r.xssProbePerformed ? !r.reflectedXssSuspected : true,
      naoVerificado: semResposta("REFLECTED_XSS"),
      value: semResposta("REFLECTED_XSS") ? t("selo.naoVerificado") : r.xssProbePerformed ? (r.reflectedXssSuspected ? t("ativo.suspeito") : t("selo.limpo")) : t("ativo.semSuperficie"),
      desc: t("ativo.reflectedXssDesc"),
      tip: t("ativo.reflectedXssDica") },
    { key: "dberr",   title: t("ativo.dbErrorLeak"),   neutral: !r.inputSurfaceDetected,  ok: r.inputSurfaceDetected && !r.dbErrorLeakageSuspected,
      naoVerificado: semResposta("DB_ERROR"),
      value: semResposta("DB_ERROR") ? t("selo.naoVerificado") : !r.inputSurfaceDetected ? t("ativo.naoExecutado") : r.dbErrorLeakageSuspected ? t("ativo.suspeito") : t("selo.limpo"),
      desc: t("ativo.dbErrorDesc"),
      tip: t("ativo.dbErrorDica") },
  ];

  const sensitiveItems: FindingItem[] = (r.sensitiveFiles ?? []).map((f: any, i: number) => ({
    id: `sf-${i}`, title: f.path, severity: f.severity,
    extraTags: [{ label: f.exposure, color: f.exposure === "EXPOSED" ? "var(--critical)" : "var(--warning)" }],
    summary: f.contentPreview ? f.contentPreview.slice(0, 90) + "…" : t("ativo.arquivoPublico"),
    details: [
      { label: "PATH",     value: <code style={{ fontFamily: "var(--mono)", fontSize: 10, wordBreak: "break-all" }}>{f.path}</code> },
      { label: "EXPOSURE", value: f.exposure },
      ...(f.contentPreview ? [{ label: "PREVIEW", value: <pre style={{ fontFamily: "var(--mono)", fontSize: 9, margin: 0, whiteSpace: "pre-wrap" as const, wordBreak: "break-all" as const }}>{f.contentPreview}</pre> }] : []),
    ],
  }));

  return (
    <div>
      {/* WAF Detection */}
      <SecLabel label={t("ativo.tituloWaf")} />
      <ColsGrid cols={3} items={[
        <ModCard key="waf-det" id="waf-det" color={wafColor} isOpen={openSet.has("waf-det")} onToggle={() => toggle("waf-det")}
          top={
            <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
              <div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>{t("ativo.wafDetectado")}</div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: wafColor, marginTop: 2 }}>
                  {waf?.detected ? (waf.provider ?? t("comum.sim")) : wafSemResposta ? t("selo.naoVerificado") : t("ativo.naoConfirmado")}
                </div>
              </div>
              <div style={{ textAlign: "right" }}>
                <div style={{ fontSize: 14, color: wafColor }}>{waf?.detected ? "✓" : wafSemResposta ? "?" : "○"}</div>
                <div style={{ fontSize: 9, color: wafColor, fontFamily: "var(--mono)", fontWeight: 700 }}>{waf?.detected ? t("selo.ativo") : wafSemResposta ? "N/A" : t("selo.nenhum")}</div>
              </div>
            </div>
          }
          mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>
            {t("ativo.wafDesc")}
          </p>}
          bottom={<>
            {waf?.provider && <div style={{ marginBottom: 6 }}>
              <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)" }}>PROVIDER </span>
              <span style={{ fontSize: 11, color: "var(--accent)", fontFamily: "var(--mono)" }}>{waf.provider}</span>
            </div>}
            <p style={{ fontSize: 10, color: "var(--text-muted)", fontStyle: "italic", margin: 0 }}>{t("ativo.wafReduz")}</p>
          </>}
        />,
        <ModCard key="waf-conf" id="waf-conf" color={confColor} isOpen={openSet.has("waf-conf")} onToggle={() => toggle("waf-conf")}
          top={
            <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
              <div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>{t("ativo.confianca")}</div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: confColor, marginTop: 2 }}>{waf?.confidence ?? "—"}</div>
              </div>
              <div style={{ textAlign: "right", fontSize: 14, color: confColor }}>
                {waf?.confidence === "HIGH" ? "✓" : waf?.confidence === "MEDIUM" ? "⚠" : "—"}
              </div>
            </div>
          }
          mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>
            {t("ativo.confiancaDesc")}
          </p>}
          bottom={<>
            {waf?.evidence && <div style={{ marginBottom: 8 }}>
              <span style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", display: "block", marginBottom: 3 }}>{t("ativo.evidencia")}</span>
              <code style={{ fontSize: 10, color: "var(--accent)", fontFamily: "var(--mono)", wordBreak: "break-all", display: "block" }}>{waf.evidence}</code>
            </div>}
            <p style={{ fontSize: 10, color: "var(--text-muted)", fontStyle: "italic", margin: 0 }}>{t("ativo.confiancaLegenda")}</p>
          </>}
        />,
        <ModCard key="waf-probe" id="waf-probe" color={probeColor} isOpen={openSet.has("waf-probe")} onToggle={() => toggle("waf-probe")}
          top={
            <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
              <div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>Probe</div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: probeColor, marginTop: 2 }}>{waf?.probeResponse ?? "—"}</div>
              </div>
              <div style={{ textAlign: "right", fontSize: 14, color: probeColor }}>
                {waf?.probeResponse === "BLOCKED" ? "✓" : waf?.probeResponse === "PASSED" ? "⚠" : "—"}
              </div>
            </div>
          }
          mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>
            {t("ativo.probeDesc")}
          </p>}
          bottom={<>
            {waf?.summary && <div style={{ marginBottom: 8, fontSize: 10, color: "var(--text-dim)", lineHeight: 1.5 }}>{waf.summary}</div>}
            <p style={{ fontSize: 10, color: "var(--text-muted)", fontStyle: "italic", margin: 0 }}>{t("ativo.probeLegenda")}</p>
          </>}
        />,
      ]} />

      {/* CORS Analysis */}
      <SecLabel label={t("ativo.tituloCors")} />
      {cors?.tested ? (<>
        {cors.message && (
          <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-dim)", marginBottom: 8,
            padding: "6px 10px", background: "var(--surface)", borderRadius: "var(--radius)", border: "1px solid var(--border2)" }}>
            {cors.message}
          </div>
        )}
        <ColsGrid cols={2} items={corsCards.map(c => {
          const color = c.ok ? "var(--secure)" : "var(--warning)";
          return (
            <ModCard key={c.key} id={`cors-${c.key}`} color={color} isOpen={openSet.has(`cors-${c.key}`)} onToggle={() => toggle(`cors-${c.key}`)}
              top={
                <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                  <div>
                    <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>{c.title}</div>
                    <div style={{ fontFamily: "var(--mono)", fontSize: 10, color, marginTop: 2 }}>{c.value}</div>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <div style={{ fontSize: 14, color }}>{c.ok ? "✓" : "⚠"}</div>
                    <div style={{ fontSize: 9, color, fontFamily: "var(--mono)", fontWeight: 700 }}>{c.ok ? "OK" : "WARN"}</div>
                  </div>
                </div>
              }
              mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{c.desc}</p>}
              bottom={<p style={{ fontSize: 10, color: "var(--text-muted)", fontStyle: "italic", margin: 0 }}>◈ {c.tip}</p>}
            />
          );
        })} />
        {cors.allowOriginValue && (
          <div style={{ marginTop: 8, fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)" }}>
            Allow-Origin: <code style={{ color: "var(--accent)" }}>{cors.allowOriginValue}</code>
          </div>
        )}
      </>) : semResposta("CORS") ? (
        <EmptyCard msg={vazio("CORS", t("ativo.probeNaoExecutado"))} />
      ) : (
        <div style={{ color: "var(--text-muted)", fontFamily: "var(--mono)", fontSize: 11, padding: "10px 0" }}>{t("ativo.probeNaoExecutado")}</div>
      )}

      {/* Sensitive Files */}
      <SecLabel label={`SENSITIVE FILES${r.sensitiveFiles?.length ? ` [${r.sensitiveFiles.length}]` : ""}`} />
      <FindingCardsPanel items={sensitiveItems} emptyMsg={vazio("SENSITIVE_FILES", t("ativo.semArquivosSensiveis"))} cols={2} />

      {/* Application Probes */}
      <SecLabel label={t("ativo.tituloProbes")} />
      <ColsGrid cols={2} items={probeCards.map(p => {
        const color = p.naoVerificado ? "var(--warning)" : p.neutral ? "var(--text-muted)" : p.ok ? "var(--secure)" : "var(--warning)";
        return (
          <ModCard key={p.key} id={`probe-${p.key}`} color={color} isOpen={openSet.has(`probe-${p.key}`)} onToggle={() => toggle(`probe-${p.key}`)}
            top={
              <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                <div>
                  <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", fontWeight: 700 }}>{p.title}</div>
                  <div style={{ fontFamily: "var(--mono)", fontSize: 10, color, marginTop: 2 }}>{p.value}</div>
                </div>
                <div style={{ textAlign: "right" }}>
                  <div style={{ fontSize: 14, color }}>{p.naoVerificado ? "?" : p.neutral ? "○" : p.ok ? "✓" : "⚠"}</div>
                  <div style={{ fontSize: 9, color, fontFamily: "var(--mono)", fontWeight: 700 }}>{p.naoVerificado ? "N/A" : p.neutral ? "—" : p.ok ? "OK" : "WARN"}</div>
                </div>
              </div>
            }
            mid={<p style={{ fontSize: 10, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{p.desc}</p>}
            bottom={<p style={{ fontSize: 10, color: "var(--text-muted)", fontStyle: "italic", margin: 0 }}>◈ {p.tip}</p>}
          />
        );
      })} />

      {/* Port Scan */}
      <SecLabel label={`PORT SCAN [${r.openPorts?.length ?? 0}]`} />
      {r.sharedHostingPorts && r.openPorts?.length ? (
        <div className={styles.platformNote} style={{ marginBottom: 10 }}>ⓘ {t("card.ports.hospedagem")}</div>
      ) : null}
      {r.openPorts?.length ? (
        <table className={styles.table}>
          <thead><tr><th>Port</th><th>Service</th><th>Sev</th><th>ms</th></tr></thead>
          <tbody>
            {r.openPorts.map((p: any, i: number) => (
              <tr key={i}>
                <td><code>{p.port}</code></td>
                <td>{p.service}</td>
                <td><Tag label={p.severity} cls={sevColor(p.severity)} /></td>
                <td className={styles.muted}>{p.latencyMs}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : <EmptyCard msg={vazio("PORT_SCAN", t("ativo.semPortas"))} />}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────

function ScoreHistoryChart({ host, path = null, showFilter = false }: { host: string; path?: string | null; showFilter?: boolean }) {
  const { t } = useI18n();
  const [allData, setAllData] = useState<HistorySummary[]>([]);
  const [fromDate, setFromDate] = useState("");
  const [toDate,   setToDate]   = useState("");
  const [carregado, setCarregado] = useState(false);

  useEffect(() => {
    if (!host) return;
    setAllData([]);
    setFromDate("");
    setToDate("");
    setCarregado(false);
    // Com caminho, a serie e so daquela pagina: a home e o /login do mesmo
    // dominio tem notas diferentes, e misturados viram uma tendencia que nao existe.
    api.get<HistorySummary[]>(`/history/${host}${path ? `?path=${encodeURIComponent(path)}` : ""}`)
      .then(res => {
        // Oldest first for the chart
        setAllData([...res.data].reverse());
      })
      .catch(() => {})
      .finally(() => setCarregado(true));
  }, [host, path]);

  // Without filter (Scanner sidebar): last 30 records. With filter: apply date range.
  const data = showFilter
    ? allData.filter(d => {
        const day = d.scannedAt.slice(0, 10);
        if (fromDate && day < fromDate) return false;
        if (toDate   && day > toDate)   return false;
        return true;
      })
    : allData.slice(-30);

  if (allData.length < 2) {
    // Na barra do scanner, sem grafico e melhor do que um card vazio. Na aba de
    // analise o usuario PEDIU o grafico daquela pagina: sumir sem explicacao
    // parece defeito — e com o historico separado por caminho, pagina com um
    // scan so passou a ser o caso comum.
    if (!showFilter || !carregado) return null;
    return (
      <Card title={t("grafico.historico")}>
        <div className={styles.empty}>
          {allData.length === 0 ? t("grafico.semScansPagina") : t("grafico.umScan", allData[0].score)}
        </div>
      </Card>
    );
  }

  // Um ponto por dia — último scan do dia
  const pointsMap = new Map<string, typeof data[0]>();
  for (const d of data) {
    const day = formatarData(d.scannedAt, { day: "2-digit", month: "2-digit", year: "numeric" });
    pointsMap.set(day, d);
  }
  const points = Array.from(pointsMap.values()).map(d => {
    const dt = new Date(d.scannedAt);
    return {
      ts: dt.getTime(),
      score: d.score,
      risk: d.riskLevel,
      fullLabel: formatarData(dt, { day: "2-digit", month: "2-digit" }) + " " +
                 formatarHora(dt, { hour: "2-digit", minute: "2-digit" }),
    };
  });

  const latest = data[data.length - 1];
  const prev   = data[data.length - 2];
  const delta  = latest && prev ? latest.score - prev.score : 0;
  const deltaStr = delta > 0 ? `+${delta}` : String(delta);
  const deltaColor = delta > 0 ? "var(--secure)" : delta < 0 ? "var(--critical)" : "var(--text-dim)";

  const hasFilter = !!fromDate || !!toDate;

  return (
    <Card title={t("grafico.historico")}>
      <div className={styles.historyChartWrap}>
        {/* Period filter — only in Histórico tab */}
        {showFilter && <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 10 }}>
          <span className={styles.muted} style={{ fontSize: 11 }}>{t("grafico.periodo")}</span>
          <input
            type="date"
            value={fromDate}
            max={toDate || undefined}
            onChange={e => setFromDate(e.target.value)}
            style={{
              background: "var(--surface)", border: "1px solid var(--border2)",
              borderRadius: "var(--radius-sm)", color: "var(--text)",
              fontFamily: "var(--mono)", fontSize: 11, padding: "3px 8px",
              cursor: "pointer", outline: "none",
            }}
          />
          <span className={styles.muted} style={{ fontSize: 11 }}>{t("auditoria.ate")}</span>
          <input
            type="date"
            value={toDate}
            min={fromDate || undefined}
            onChange={e => setToDate(e.target.value)}
            style={{
              background: "var(--surface)", border: "1px solid var(--border2)",
              borderRadius: "var(--radius-sm)", color: "var(--text)",
              fontFamily: "var(--mono)", fontSize: 11, padding: "3px 8px",
              cursor: "pointer", outline: "none",
            }}
          />
          {hasFilter && (
            <button
              className={`${styles.btn} ${styles.btnGhost}`}
              style={{ fontSize: 11, padding: "3px 10px" }}
              onClick={() => { setFromDate(""); setToDate(""); }}
            >
              {t("comum.limpar")}
            </button>
          )}
        </div>}

        {points.length < 2 ? (
          <div className={styles.empty} style={{ fontSize: 12, padding: "12px 0" }}>
            ◈ {data.length === 0
              ? t("grafico.semScans")
              : t("grafico.doisDias")}
          </div>
        ) : (
          <>
            <div className={styles.historyChartMeta}>
              <span className={styles.muted}>
                {points.length} dias · {data.length} scan{data.length !== 1 ? "s" : ""}
                {hasFilter ? " " + t("grafico.filtrado") : " " + t("grafico.todoPeriodo")}
              </span>
              <span style={{ color: deltaColor, fontWeight: 600, fontFamily: "var(--mono)", fontSize: 13 }}>
                {deltaStr} vs anterior
              </span>
            </div>
            <div onMouseDown={e => e.preventDefault()} style={{ cursor: "default" }}>
              <ResponsiveContainer width="100%" height={140}>
                <LineChart data={points} margin={{ top: 8, right: 8, left: -28, bottom: 0 }}>
                  <XAxis
                    dataKey="ts"
                    type="number"
                    scale="time"
                    domain={["dataMin", "dataMax"]}
                    tickCount={Math.min(points.length, 6)}
                    tickFormatter={(v: number) =>
                      formatarData(v, { day: "2-digit", month: "2-digit" })
                    }
                    tick={{ fill: "var(--text-muted)", fontSize: 10, fontFamily: "var(--mono)" }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    domain={[0, 100]}
                    tick={{ fill: "var(--text-muted)", fontSize: 10, fontFamily: "var(--mono)" }}
                    axisLine={false}
                    tickLine={false}
                    ticks={[0, 25, 50, 75, 100]}
                  />
                  <Tooltip
                    contentStyle={{
                      background: "var(--surface)",
                      border: "1px solid var(--border)",
                      borderRadius: 4,
                      fontSize: 11,
                      fontFamily: "var(--mono)",
                      color: "var(--text)",
                    }}
                    formatter={(value) => [`${(value as number) ?? 0}/100`, "Score"]}
                    labelFormatter={(_: unknown, payload: readonly any[]) =>
                      payload?.length ? payload[0]?.payload?.fullLabel ?? "" : ""
                    }
                    trigger="hover"
                  />
                  <ReferenceLine y={85} stroke="var(--secure)"   strokeDasharray="3 3" strokeOpacity={0.3} />
                  <ReferenceLine y={70} stroke="var(--info)"     strokeDasharray="3 3" strokeOpacity={0.3} />
                  <ReferenceLine y={45} stroke="var(--warning)"  strokeDasharray="3 3" strokeOpacity={0.3} />
                  <ReferenceLine y={20} stroke="var(--critical)" strokeDasharray="3 3" strokeOpacity={0.3} />
                  <Line
                    type="monotone"
                    dataKey="score"
                    stroke="var(--accent)"
                    strokeWidth={2}
                    dot={{ r: 3, fill: "var(--accent)", strokeWidth: 0 }}
                    activeDot={{ r: 5, fill: "var(--accent)", strokeWidth: 0 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </>
        )}
      </div>
    </Card>
  );
}

// ── Settings Page (2FA + conta) ───────────────────────────────────────────────

function SettingsPage() {
  const { t } = useI18n();
  const { user, isOwner } = useAuth();

  // TOTP state
  const [totpEnabled, setTotpEnabled]     = useState(false);
  const [emailEnabled, setEmailEnabled]   = useState(false);
  const [require2fa, setRequire2fa]       = useState(false);
  const [loadedSettings, setLoadedSettings] = useState(false);

  // TOTP setup flow
  const [totpSetup, setTotpSetup]         = useState<{ secret: string; qrUri: string; qrImage?: string } | null>(null);
  const [totpConfirmCode, setTotpConfirmCode] = useState("");

  const [msg, setMsg]   = useState<string | null>(null);
  const [err, setErr]   = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Load current 2FA status from /auth/me (UserDto includes totpEnabled, emailOtpEnabled, account.require2fa)
  useEffect(() => {
    api.get<{ totpEnabled: boolean; emailOtpEnabled: boolean; account: { require2fa: boolean } | null }>("/auth/me")
      .then(res => {
        setTotpEnabled(res.data.totpEnabled   ?? false);
        setEmailEnabled(res.data.emailOtpEnabled ?? false);
        setRequire2fa(res.data.account?.require2fa ?? false);
        setLoadedSettings(true);
      }).catch(() => setLoadedSettings(true));
  }, []);

  function flash(m: string, isErr = false) {
    if (isErr) { setErr(m); setMsg(null); } else { setMsg(m); setErr(null); }
    setTimeout(() => { setMsg(null); setErr(null); }, 4000);
  }

  async function startTotp() {
    setBusy(true);
    try {
      const res = await api.post<{ secret: string; qrUri: string }>("/auth/2fa/setup/totp");
      setTotpSetup(res.data);
    } catch { flash(t("config.erroTotp"), true); }
    finally { setBusy(false); }
  }

  async function confirmTotp() {
    if (!totpConfirmCode) return;
    setBusy(true);
    try {
      await api.post("/auth/2fa/setup/totp/confirm", { code: totpConfirmCode });
      setTotpEnabled(true); setTotpSetup(null); setTotpConfirmCode("");
      flash(t("config.totpAtivado"));
    } catch { flash(t("config.codigoInvalido"), true); }
    finally { setBusy(false); }
  }

  async function disableTotp() {
    setBusy(true);
    try {
      await api.delete("/auth/2fa/totp");
      setTotpEnabled(false); flash(t("config.totpDesativado"));
    } catch { flash(t("config.erroDesativarTotp"), true); }
    finally { setBusy(false); }
  }

  async function toggleEmailOtp() {
    setBusy(true);
    try {
      if (emailEnabled) {
        await api.delete("/auth/2fa/email");
        setEmailEnabled(false); flash(t("config.emailOtpDesativado"));
      } else {
        // O backend envia um código de teste antes de ativar. Se o e-mail não
        // sai, a ativação falha aqui — de propósito: ativar assim mesmo trancaria
        // a conta, já que não existe código de backup.
        await api.post("/auth/2fa/email");
        setEmailEnabled(true);
        flash(t("config.emailOtpAtivado"));
      }
    } catch (e: any) {
      flash(e?.response?.data?.message ?? t("config.erroEmailOtp"), true);
    }
    finally { setBusy(false); }
  }

  async function toggleRequire2fa() {
    setBusy(true);
    const next = !require2fa;
    try {
      await api.put("/admin/account/require2fa", { require2fa: next });
      setRequire2fa(next); flash(next ? t("config.require2faOn") : t("config.require2faOff"));
    } catch { flash(t("config.erroAlterar"), true); }
    finally { setBusy(false); }
  }

  if (!loadedSettings) return <div className={styles.settingsPage}><p className={styles.muted}>{t("app.carregando")}</p></div>;

  // QR vem do backend como data URI. Antes era montado em api.qrserver.com com a
  // otpauth:// na query string — ou seja, o SEGREDO TOTP e o e-mail do usuário
  // eram enviados para um terceiro a cada setup de 2FA.
  const qrImageUrl = totpSetup?.qrImage ?? null;

  return (
    <div className={styles.settingsPage}>
      <h2 className={styles.settingsTitle}>{t("config.titulo")}</h2>

      {msg && <div className={styles.infoBox}>{msg}</div>}
      {err && <div className={styles.errorBox}>{err}</div>}

      {/* ── TOTP ── */}
      <div className={styles.settingsCard}>
        <div className={styles.settingsCardHeader}>
          <div>
            <div className={styles.settingsCardTitle}>{t("config.totp")} <span className={styles.settingsBadge2fa}>{t("config.totpApp")}</span></div>
            <div className={styles.settingsCardSub}>{t("config.totpDesc")}</div>
          </div>
          <span className={totpEnabled ? styles.tf2faBadgeOn : styles.tf2faBadgeOff}>{totpEnabled ? t("selo.ativo") : t("selo.inativo")}</span>
        </div>

        {!totpEnabled && !totpSetup && (
          <button className={`${styles.btn} ${styles.btnScan}`} disabled={busy} onClick={startTotp}>
            {t("config.ativarTotp")}
          </button>
        )}

        {totpSetup && (
          <div className={styles.totpSetupBox}>
            <p className={styles.settingsCardSub}>
              {t("config.totpPasso1")}
            </p>
            {qrImageUrl && <img src={qrImageUrl} alt={t("config.qrTotp")} className={styles.totpQr} />}
            <div className={styles.totpSecretBox}>
              <span className={styles.formLabel}>{t("config.chaveManual")}</span>
              <code className={styles.totpSecret}>{totpSetup.secret}</code>
            </div>
            <p className={styles.settingsCardSub}>{t("config.totpPasso2")}</p>
            <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
              <input className={`${styles.formInput} ${styles.tfCodeInput}`}
                type="text" inputMode="numeric" maxLength={6}
                value={totpConfirmCode} onChange={e => setTotpConfirmCode(e.target.value)}
                placeholder="000000" />
              <button className={`${styles.btn} ${styles.btnScan}`} disabled={busy} onClick={confirmTotp}>
                Confirmar
              </button>
              <button className={`${styles.btn} ${styles.btnGhost}`} onClick={() => { setTotpSetup(null); setTotpConfirmCode(""); }}>
                {t("comum.cancelar")}
              </button>
            </div>
          </div>
        )}

        {totpEnabled && (
          <button className={`${styles.btn} ${styles.btnDanger}`} disabled={busy} onClick={disableTotp}>
            {t("config.desativarTotp")}
          </button>
        )}
      </div>

      {/* ── Email OTP ── */}
      <div className={styles.settingsCard}>
        <div className={styles.settingsCardHeader}>
          <div>
            <div className={styles.settingsCardTitle}>{t("config.emailOtp")}</div>
            <div className={styles.settingsCardSub}>{t("config.otpEnviadoPara", user?.email)}</div>
          </div>
          <span className={emailEnabled ? styles.tf2faBadgeOn : styles.tf2faBadgeOff}>{emailEnabled ? t("selo.ativo") : t("selo.inativo")}</span>
        </div>
        <button
          className={`${styles.btn} ${emailEnabled ? styles.btnDanger : styles.btnScan}`}
          disabled={busy}
          onClick={toggleEmailOtp}>
          {emailEnabled ? t("config.desativarEmailOtp") : t("config.ativarEmailOtp")}
        </button>
      </div>

      {/* ── Conta: require2fa (só OWNER) ── */}
      {isOwner() && (
        <div className={styles.settingsCard}>
          <div className={styles.settingsCardHeader}>
            <div>
              <div className={styles.settingsCardTitle}>{t("config.require2faTitulo")} <span className={styles.settingsBadge2fa}>OWNER</span></div>
              <div className={styles.settingsCardSub}>{t("config.obrigatorioDesc")}</div>
            </div>
            <span className={require2fa ? styles.tf2faBadgeOn : styles.tf2faBadgeOff}>{require2fa ? t("config.obrigatorio") : t("config.opcional")}</span>
          </div>
          <button
            className={`${styles.btn} ${require2fa ? styles.btnDanger : styles.btnScan}`}
            disabled={busy}
            onClick={toggleRequire2fa}>
            {require2fa ? t("config.tornarOpcional") : t("config.tornarObrigatorio")}
          </button>
        </div>
      )}

      {/* ── Privacidade e Dados (LGPD) ── */}
      <div className={styles.settingsCard}>
        <div className={styles.settingsCardHeader}>
          <div>
            <div className={styles.settingsCardTitle}>{t("config.privacidade")} <span className={styles.settingsBadge2fa}>LGPD</span></div>
            <div className={styles.settingsCardSub}>{t("config.privacidadeDesc")}</div>
          </div>
        </div>

        {/* Exportar dados */}
        <div className={styles.dangerZoneRow}>
          <div>
            <div className={styles.dangerZoneLabel}>{t("config.exportar")}</div>
            <div className={styles.settingsCardSub}>{t("config.exportarDesc")}</div>
          </div>
          <button className={`${styles.btn} ${styles.btnGhost}`} disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                const res = await api.get<object>("/user/data-export");
                const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: "application/json" });
                const url = window.URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url; a.download = t("config.arquivoDados");
                document.body.appendChild(a); a.click(); a.remove();
                window.URL.revokeObjectURL(url);
              } catch { flash(t("config.erroExportar"), true); }
              finally { setBusy(false); }
            }}>
            {t("config.exportarJson")}
          </button>
        </div>

        {/* Excluir conta */}
        <div className={`${styles.dangerZoneRow} ${styles.dangerZoneBorder}`}>
          <div>
            <div className={`${styles.dangerZoneLabel} ${styles.dangerZoneLabelRed}`}>{t("config.excluir")}</div>
            <div className={styles.settingsCardSub}>{t("config.excluirDesc")}</div>
          </div>
          <DeleteAccountButton onDelete={() => { flash(t("config.contaExcluida")); window.location.href = "/"; }} />
        </div>
      </div>

      {/* ── Fuso horário ── */}
      <TimeZoneSection />

      {/* ── API Keys ── */}
      <ApiKeysSection />

      {/* ── Identidade Visual (EMPRESA) ── */}
      <BrandingSection />
    </div>
  );
}

// ── Fuso horário (dentro de SettingsPage via componente separado) ──────────────

/**
 * O fuso da conta serve ao que o SERVIDOR gera sem navegador na frente: hora em
 * que o agendamento dispara, carimbo do PDF, corte de dia dos filtros por
 * período. O que aparece na tela não passa por aqui — ali o próprio navegador
 * converte o instante UTC que a API manda, e acompanha quem viaja.
 *
 * Por isso o padrão é "automático": a escolha manual existe para quem opera de um
 * fuso e emite relatório para outro.
 */
function TimeZoneSection() {
  const { t } = useI18n();
  const { user, refreshUser } = useAuth();
  const [busy, setBusy] = useState(false);
  const [err, setErr]   = useState<string | null>(null);

  const detectado = Intl.DateTimeFormat().resolvedOptions().timeZone;

  // Intl.supportedValuesOf é ES2022 e pode não existir; sem ele, o seletor cai
  // para o que já se sabe, em vez de sumir da tela.
  const zonas: string[] = (() => {
    try { return (Intl as any).supportedValuesOf?.("timeZone") ?? []; }
    catch { return []; }
  })();
  const lista = zonas.length ? zonas
              : Array.from(new Set([detectado, user?.timezone, "UTC"].filter(Boolean) as string[]));

  const emUso    = user?.timezone ?? detectado;
  const escolhido = user?.timezoneManual ? (user.timezone ?? "") : "auto";

  async function trocar(novo: string) {
    setBusy(true); setErr(null);
    try {
      // Voltar ao automático limpa a marca no servidor; o AuthContext reenvia o
      // fuso do navegador logo em seguida.
      if (novo === "auto") await api.delete("/user/timezone");
      else                 await api.put("/user/timezone", { timezone: novo, manual: true });
      await refreshUser();
    } catch { setErr(t("config.fusoErro")); }
    finally { setBusy(false); }
  }

  return (
    <div className={styles.settingsCard}>
      <div className={styles.settingsCardHeader}>
        <div>
          <div className={styles.settingsCardTitle}>{t("config.fuso")}</div>
          <div className={styles.settingsCardSub}>{t("config.fusoDesc")}</div>
        </div>
        <span className={styles.muted} style={{ fontSize: 11 }}>{emUso}</span>
      </div>

      {err && <div className={styles.errorBox}>{err}</div>}

      <select
        className={styles.roleSelect}
        value={escolhido}
        disabled={busy}
        onChange={e => trocar(e.target.value)}
      >
        <option value="auto">{t("config.fusoAuto")} — {detectado}</option>
        {lista.map(z => <option key={z} value={z}>{z}</option>)}
      </select>

      <div className={styles.settingsCardSub} style={{ marginTop: 8 }}>
        {t("config.fusoOnde")}
      </div>
    </div>
  );
}

// ── API Keys Section (dentro de SettingsPage via componente separado) ──────────

interface ApiKeyDto {
  id: string;
  name: string;
  keyPrefix: string;
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  expiresAt: string | null;
  active: boolean;
  createdByName: string | null;
  plainKey?: string;
}

function ApiKeysSection() {
  const { t } = useI18n();
  const { user } = useAuth();
  const [keys, setKeys]         = useState<ApiKeyDto[]>([]);
  const [loading, setLoading]   = useState(true);
  const [newName, setNewName]   = useState("");
  const [creating, setCreating] = useState(false);
  const [newKey, setNewKey]     = useState<ApiKeyDto | null>(null);
  const [copied, setCopied]     = useState(false);
  const [error, setError]       = useState<string | null>(null);

  // Criar é de plano pago; a lista carrega para todos, porque chave criada quando o
  // plano permitia continua valendo e precisa poder ser revogada (ver apiKeys.ts).
  const podeCriar = podeCriarApiKey(user);
  const painel = painelApiKey(podeCriar, keys, loading);

  async function load() {
    try { setKeys((await api.get<ApiKeyDto[]>("/api-keys")).data); }
    catch { /* silencioso */ }
    finally { setLoading(false); }
  }

  useEffect(() => { load(); }, []);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (!newName.trim()) return;
    setCreating(true); setError(null);
    try {
      const res = await api.post<ApiKeyDto>("/api-keys", { name: newName.trim() });
      setNewKey(res.data);
      setNewName("");
      await load();
    } catch (err: any) { setError(err?.response?.data?.message ?? t("apikey.erroCriar")); }
    finally { setCreating(false); }
  }

  async function revoke(id: string) {
    if (!confirm(t("apikey.confirmaRevogar"))) return;
    try { await api.delete(`/api-keys/${id}`); await load(); }
    catch (e: any) { setError(e?.response?.data?.message ?? t("apikey.erroRevogar")); }
  }

  function copyKey(k: string) {
    navigator.clipboard.writeText(k);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  }

  if (painel === "travado") {
    return (
      <div className={styles.settingsCard}>
        <div className={styles.settingsCardHeader}>
          <div>
            <div className={styles.settingsCardTitle}>{t("apikey.titulo")}</div>
            <div className={styles.settingsCardSub}>{t("apikey.desc")}</div>
          </div>
          <span className={styles.tf2faBadgeOff}>PRO</span>
        </div>
        <div className={styles.settingsCardSub} style={{ color: "var(--text-muted)", marginTop: 4 }}>
          {t("apikey.disponivelPro")}{" "}
          <span style={{ color: "var(--accent)", cursor: "pointer" }}>{t("bloqueio.verPlanos")}</span>
        </div>
      </div>
    );
  }

  return (
    <div className={styles.settingsCard}>
      <div className={styles.settingsCardHeader}>
        <div>
          <div className={styles.settingsCardTitle}>{t("apikey.titulo")}</div>
          <div className={styles.settingsCardSub}>
            {t("apikey.usoIni")} <code style={{ fontFamily: "var(--mono)", fontSize: 11 }}>X-Api-Key: ca_...</code> {t("apikey.usoFim")}
          </div>
        </div>
      </div>

      {/* Modal: nova key gerada */}
      {newKey?.plainKey && (
        <div style={{ background: "var(--secure)15", border: "1px solid var(--secure)50", borderRadius: 6, padding: 14, marginBottom: 12 }}>
          <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--secure)", letterSpacing: ".5px", marginBottom: 6 }}>
            {t("apikey.keyCriada")}
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <code style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text)", flex: 1, wordBreak: "break-all" }}>
              {newKey.plainKey}
            </code>
            <button className={`${styles.btn} ${styles.btnScan}`} style={{ fontSize: 11, whiteSpace: "nowrap" }}
              onClick={() => copyKey(newKey.plainKey!)}>
              {copied ? t("posse.copiado") : t("comum.copiar")}
            </button>
          </div>
          <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--text-muted)", marginTop: 8 }}>
            {t("apikey.exemploCi")}<br />
            <code style={{ color: "var(--accent)" }}>
              curl -H "X-Api-Key: {newKey.plainKey}" "{t("apikey.exemploHost")}/api-keys/ci?url=example.com&threshold=80"
            </code>
          </div>
          <button style={{ marginTop: 8, fontSize: 10, color: "var(--text-muted)", background: "none", border: "none", cursor: "pointer" }}
            onClick={() => setNewKey(null)}>{t("apikey.fechar")}</button>
        </div>
      )}

      {error && <div className={styles.errorBox} style={{ marginBottom: 8 }}>{error}</div>}

      {/* Form nova key — só com plano que permite criar */}
      {painel === "completo" ? (
        <form onSubmit={create} style={{ display: "flex", gap: 8, marginBottom: 12 }}>
          <input className={styles.urlInput} value={newName}
            onChange={e => setNewName(e.target.value)}
            placeholder={t("apikey.phNome", t("apikey.githubCi"))}
            disabled={creating} style={{ flex: 1 }} />
          <button className={`${styles.btn} ${styles.btnScan}`} type="submit"
            disabled={creating || !newName.trim()}>
            {creating ? "..." : t("apikey.gerar")}
          </button>
        </form>
      ) : (
        <div className={styles.settingsCardSub} style={{ color: "var(--text-muted)", marginBottom: 12 }}>
          {t("apikey.disponivelPro")}{" "}
          <span style={{ color: "var(--accent)", cursor: "pointer" }}>{t("bloqueio.verPlanos")}</span>
        </div>
      )}

      {/* Lista de keys */}
      {loading ? (
        <div className={styles.muted}>{t("app.carregando")}</div>
      ) : keys.length === 0 ? (
        <div className={styles.muted} style={{ fontSize: 11 }}>{t("apikey.vazio")}</div>
      ) : (
        <table className={styles.table} style={{ width: "100%" }}>
          <thead>
            <tr><th>{t("comum.nome")}</th><th>{t("apikey.colPrefixo")}</th><th>{t("apikey.colCriada")}</th><th>{t("apikey.ultimoUso")}</th><th>{t("comum.status")}</th><th></th></tr>
          </thead>
          <tbody>
            {keys.map(k => (
              <tr key={k.id} style={{ opacity: k.active ? 1 : .45 }}>
                <td><span style={{ fontFamily: "var(--mono)", fontSize: 11 }}>{k.name}</span></td>
                <td><code style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--accent)" }}>{k.keyPrefix}...</code></td>
                <td><span className={styles.muted} style={{ fontSize: 10 }}>{formatarData(k.createdAt)}</span></td>
                <td><span className={styles.muted} style={{ fontSize: 10 }}>{k.lastUsedAt ? formatarData(k.lastUsedAt) : "—"}</span></td>
                <td>
                  <span style={{
                    fontFamily: "var(--mono)", fontSize: 9, fontWeight: 700,
                    color: k.active ? "var(--secure)" : "var(--text-muted)"
                  }}>
                    {k.active ? t("selo.ativa") : t("selo.revogada")}
                  </span>
                </td>
                <td>
                  {k.active && (
                    <button className={`${styles.btn} ${styles.btnDanger}`} style={{ fontSize: 10, padding: "2px 8px" }}
                      onClick={() => revoke(k.id)}>
                      Revogar
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--text-muted)", marginTop: 10, lineHeight: 1.6 }}>
        {t("apikey.gateCi")} <code style={{ color: "var(--accent)" }}>GET /api-keys/ci?url=example.com&threshold=80</code>
        &nbsp;{t("apikey.gateCiResposta")}
      </div>
    </div>
  );
}

// ── Branding Section (S16 — Branded PDF Reports) ─────────────────────────────

interface BrandingDto {
  brandLogoBase64: string | null;
  brandColor: string | null;
  brandReportName: string | null;
}

function BrandingSection() {
  const { t } = useI18n();
  const { user, isAdmin, isOwner } = useAuth();

  const isCompany = user?.account?.type === "COMPANY";
  const canBranding = isCompany && (isOwner() || isAdmin());
  const canView    = isCompany;

  const [logo, setLogo]         = useState<string | null>(null);
  const [color, setColor]       = useState<string>("#00D3A3");
  const [name, setName]         = useState<string>("");
  const [saving, setSaving]     = useState(false);
  const [saved, setSaved]       = useState(false);
  const [error, setError]       = useState<string | null>(null);
  const [loading, setLoading]   = useState(true);

  useEffect(() => {
    if (!canView) { setLoading(false); return; }
    api.get<BrandingDto>("/account/branding")
      .then(r => r.data)
      .then((d: BrandingDto) => {
        setLogo(d.brandLogoBase64 ?? null);
        setColor(d.brandColor ?? "#00D3A3");
        setName(d.brandReportName ?? "");
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  function handleLogoChange(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 204800) { setError(t("marca.imagemGrande")); return; }
    const reader = new FileReader();
    reader.onload = () => setLogo(reader.result as string);
    reader.readAsDataURL(file);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      await api.put("/account/branding", {
        brandLogoBase64: logo,
        brandColor: color || null,
        brandReportName: name.trim() || null,
      });
      setSaved(true);
      setTimeout(() => setSaved(false), 3000);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : t("marca.erroSalvar"));
    } finally {
      setSaving(false);
    }
  }

  if (!canView) return null;

  return (
    <div className={styles.settingsCard}>
      <div className={styles.settingsCardHeader}>
        <span>{t("marca.titulo")}</span>
        <span className={styles.badge} style={{ background: "var(--accent)", color: "#000" }}>{t("selo.empresa")}</span>
      </div>
      <p className={styles.settingsCardDesc}>
        {t("marca.desc")}
      </p>

      {loading ? (
        <div className={styles.muted}>{t("app.carregando")}</div>
      ) : (
        <form onSubmit={save} style={{ display: "flex", flexDirection: "column", gap: 16 }}>

          {/* ── Logo ── */}
          <div>
            <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)", marginBottom: 6 }}>
              {t("marca.logotipo")}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
              {logo && (
                <img
                  src={logo}
                  alt={t("marca.previewLogo")}
                  style={{ height: 40, maxWidth: 120, objectFit: "contain",
                    border: "1px solid var(--border)", borderRadius: 4, padding: 4, background: "#fff" }}
                />
              )}
              {canBranding && (
                <label style={{
                  cursor: "pointer", fontFamily: "var(--mono)", fontSize: 10,
                  padding: "5px 12px", border: "1px solid var(--border)", borderRadius: 4,
                  background: "var(--surface2)", color: "var(--text)"
                }}>
                  {logo ? t("marca.trocarLogo") : t("marca.selecionarLogo")}
                  <input type="file" accept="image/png,image/jpeg,image/svg+xml"
                    style={{ display: "none" }} onChange={handleLogoChange} />
                </label>
              )}
              {logo && canBranding && (
                <button type="button" className={`${styles.btn}`}
                  style={{ fontSize: 10, padding: "4px 10px", color: "var(--danger)" }}
                  onClick={() => setLogo(null)}>
                  {t("comum.remover")}
                </button>
              )}
            </div>
          </div>

          {/* ── Nome no PDF ── */}
          <div>
            <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)", marginBottom: 6 }}>
              {t("marca.nomeRelatorio")}
            </div>
            <input
              className={styles.input}
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder={t("marca.phNome")}
              maxLength={100}
              disabled={!canBranding}
              style={{ width: "100%", boxSizing: "border-box" }}
            />
          </div>

          {/* ── Cor primária ── */}
          <div>
            <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text-muted)", marginBottom: 6 }}>
              {t("marca.corPrimaria")}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <input
                type="color"
                value={color}
                onChange={e => setColor(e.target.value)}
                disabled={!canBranding}
                style={{ width: 40, height: 32, border: "1px solid var(--border)",
                  borderRadius: 4, cursor: canBranding ? "pointer" : "default",
                  background: "transparent", padding: 2 }}
              />
              <input
                className={styles.input}
                value={color}
                onChange={e => {
                  const v = e.target.value;
                  if (/^#[0-9A-Fa-f]{0,6}$/.test(v)) setColor(v);
                }}
                maxLength={7}
                disabled={!canBranding}
                style={{ width: 100, fontFamily: "var(--mono)", fontSize: 12 }}
              />
              <div style={{
                width: 24, height: 24, borderRadius: 4,
                background: /^#[0-9A-Fa-f]{6}$/.test(color) ? color : "var(--accent)"
              }} />
              <span className={styles.muted} style={{ fontSize: 10 }}>
                {t("marca.corDesc")}
              </span>
            </div>
          </div>

          {/* ── Preview header ── */}
          <div style={{
            borderRadius: 6, overflow: "hidden", border: "1px solid var(--border)",
            fontFamily: "var(--mono)"
          }}>
            <div style={{
              background: "#0D1421", padding: "10px 16px",
              borderLeft: `4px solid ${/^#[0-9A-Fa-f]{6}$/.test(color) ? color : "#00D3A3"}`,
              display: "flex", alignItems: "center", gap: 12
            }}>
              {logo && (
                <img src={logo} alt="" style={{ height: 30, maxWidth: 80, objectFit: "contain" }} />
              )}
              <div>
                <div style={{ fontSize: 13, fontWeight: 700,
                  color: /^#[0-9A-Fa-f]{6}$/.test(color) ? color : "#00D3A3" }}>
                  {name.trim().toUpperCase() || "CYBERAUDIT"}
                </div>
                <div style={{ fontSize: 9, color: "#fff", marginTop: 2 }}>Web Security Report</div>
              </div>
              <div style={{ marginLeft: "auto", fontSize: 8, color: "#4A5568" }}>
                <div>Generated: {new Date().toLocaleDateString("en")}</div> {/* "en" fixo: o PDF é monolíngue em inglês, e a prévia tem de bater com ele. */}
                <div style={{ fontWeight: 700 }}>CONFIDENTIAL</div>
              </div>
            </div>
            <div style={{ background: "var(--surface)", padding: "5px 16px", fontSize: 9, color: "var(--text-muted)" }}>
              {t("marca.previaCabecalho")}
            </div>
          </div>

          {!canBranding && (
            <div className={styles.muted} style={{ fontSize: 10 }}>
              {t("marca.somenteOwnerAdmin")}
            </div>
          )}

          {error && <div style={{ color: "var(--danger)", fontSize: 11 }}>{error}</div>}

          {canBranding && (
            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button className={`${styles.btn} ${styles.btnScan}`} type="submit" disabled={saving}>
                {saving ? t("comum.salvando") : saved ? t("marca.salvo") : t("marca.salvar")}
              </button>
            </div>
          )}
        </form>
      )}
    </div>
  );
}

function DeleteAccountButton({ onDelete }: { onDelete: () => void }) {
  const { t } = useI18n();
  const { logout } = useAuth();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function doDelete() {
    setBusy(true);
    try {
      await api.delete("/user/account");
      logout();
      onDelete();
    } catch (e: any) {
      setErr(e?.response?.data?.message ?? t("config.erroExcluir"));
      setBusy(false);
      setConfirming(false);
    }
  }

  if (!confirming) {
    return (
      <button className={`${styles.btn} ${styles.btnDanger}`} onClick={() => setConfirming(true)}>
        {t("config.excluirConta")}
      </button>
    );
  }

  return (
    <div className={styles.deleteConfirmBox}>
      <div className={styles.deleteConfirmText}>{t("config.confirmaExcluir")}</div>
      {err && <div className={styles.errorBox} style={{ fontSize: 11, padding: "6px 10px" }}>{err}</div>}
      <div style={{ display: "flex", gap: 8 }}>
        <button className={`${styles.btn} ${styles.btnDanger}`} disabled={busy} onClick={doDelete}>
          {busy ? t("config.excluindo") : t("config.simExcluir")}
        </button>
        <button className={`${styles.btn} ${styles.btnGhost}`} onClick={() => { setConfirming(false); setErr(null); }}>
          {t("comum.cancelar")}
        </button>
      </div>
    </div>
  );
}

// ── Public Status Page ────────────────────────────────────────────────────────

interface PublicDomainStatus {
  host: string;
  verified: boolean;
  score: number | null;
  riskLevel: string | null;
  lastScanAt: string | null;
  activeMode: boolean;
  /** Só a contagem — a página é pública, título e correção não saem daqui. */
  issueCounts: { critical: number; high: number; medium: number; low: number };
}
interface PublicStatus {
  accountName: string;
  plan: string;
  generatedAt: string;
  overallScore: number;
  overallRisk: string;
  domains: PublicDomainStatus[];
}

/** Contagem de achados de uma severidade num domínio da página pública. */
function contagem(d: PublicDomainStatus, sev: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"): number {
  const c = d.issueCounts;
  if (!c) return 0;
  return sev === "CRITICAL" ? c.critical
       : sev === "HIGH"     ? c.high
       : sev === "MEDIUM"   ? c.medium
       : c.low;
}

function PublicStatusPage({ token }: { token: string }) {
  const { t } = useI18n();
  const [data, setData] = useState<PublicStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const baseUrl = import.meta.env.VITE_API_URL ?? "http://localhost:8081";
    fetch(`${baseUrl}/public/status/${token}`)
      .then(res => {
        if (!res.ok) throw new Error("not_found");
        return res.json();
      })
      .then(setData)
      .catch(() => setError(t("status.naoEncontrada")))
      .finally(() => setLoading(false));
  }, [token]);

  const riskBadgeCls = (risk?: string | null) => {
    switch (risk) {
      case "CRITICAL": return styles.critical;
      case "HIGH":     return styles.high;
      case "MEDIUM":   return styles.warning;
      case "LOW":      return styles.low;
      case "MINIMAL":  return styles.secure;
      default:         return styles.muted;
    }
  };
  const severityCls = (s: string) => {
    if (s === "CRITICAL") return styles.critical;
    if (s === "HIGH")     return styles.high;
    if (s === "MEDIUM")   return styles.warning;
    if (s === "LOW")      return styles.low;
    return styles.muted;
  };

  if (loading) return (
    <div className={styles.app}>
      <div className={styles.loadingScreen}><span className={styles.logoIcon}>◈</span> {t("app.carregando")}</div>
    </div>
  );

  if (error || !data) return (
    <div className={styles.app}>
      <div className={styles.loginPage}>
        <div className={styles.loginCard}>
          <div className={styles.loginLogo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>
          <div className={styles.loginTitle} style={{ color: "var(--critical)" }}>{t("status.tituloNaoEncontrada")}</div>
          <div className={styles.loginSub}>{error ?? t("status.descNaoEncontrada")}</div>
        </div>
      </div>
    </div>
  );

  return (
    <div className={styles.app}>
      <header className={styles.header}>
        <div className={styles.logo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>
        <div className={styles.headerRight}>
          <span className={styles.muted} style={{ fontSize: 11 }}>{t("status.titulo")}</span>
        </div>
      </header>
      <div className={styles.mainContent} style={{ maxWidth: 860, margin: "0 auto", padding: "32px 20px" }}>
        {/* Account header */}
        <div className={styles.card} style={{ marginBottom: 20 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
            <div>
              <div style={{ fontSize: 18, fontWeight: 700, color: "var(--accent)", letterSpacing: 1 }}>{data.accountName}</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>{t("status.atualizadoEm", data.generatedAt)}</div>
            </div>
            <div style={{ textAlign: "right" }}>
              <div style={{ fontSize: 36, fontWeight: 700, color: data.overallScore >= 75 ? "var(--secure)" : data.overallScore >= 50 ? "var(--warning)" : "var(--critical)" }}>
                {data.overallScore >= 0 ? data.overallScore : "—"}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{t("status.scoreGeral")}</div>
              <span className={`${styles.tag} ${riskBadgeCls(data.overallRisk)}`} style={{ marginTop: 4 }}>{data.overallRisk}</span>
            </div>
          </div>
        </div>

        {/* Domain list */}
        <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: 2, color: "var(--accent)", marginBottom: 12 }}>
          {t("status.dominios", data.domains.length)}
        </div>
        {data.domains.map(d => (
          <div key={d.host} className={styles.card} style={{ marginBottom: 14 }}>
            <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
              <div>
                <div style={{ fontWeight: 700, fontSize: 14, color: "var(--text)" }}>
                  {d.host}
                  {d.verified && <span className={`${styles.tag} ${styles.secure}`} style={{ marginLeft: 8, fontSize: 9 }}>{t("status.verificado")}</span>}
                </div>
                {d.lastScanAt && (
                  <div style={{ fontSize: 10, color: "var(--text-muted)", marginTop: 4 }}>
                    {t("status.ultimoScan", d.lastScanAt, d.activeMode ? t("status.modoAtivo") : t("status.modoPassivo"))}
                  </div>
                )}
              </div>
              {d.score != null ? (
                <div style={{ textAlign: "right" }}>
                  <div style={{ fontSize: 28, fontWeight: 700, color: d.score >= 75 ? "var(--secure)" : d.score >= 50 ? "var(--warning)" : "var(--critical)" }}>
                    {d.score}
                  </div>
                  {d.riskLevel && <span className={`${styles.tag} ${riskBadgeCls(d.riskLevel)}`} style={{ fontSize: 9 }}>{d.riskLevel}</span>}
                </div>
              ) : (
                <span className={styles.muted} style={{ fontSize: 11 }}>{t("status.semScan")}</span>
              )}
            </div>
            {/* Contagem por severidade, sem título nem correção: a página é
                pública e listar os achados entregaria o roteiro de ataque. */}
            {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const).some(s => contagem(d, s) > 0) && (
              <div style={{ marginTop: 10, borderTop: "1px solid var(--border)", paddingTop: 10, display: "flex", flexWrap: "wrap", gap: 8 }}>
                {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const)
                  .filter(s => contagem(d, s) > 0)
                  .map(s => (
                    <div key={s} style={{ display: "flex", alignItems: "center", gap: 5 }}>
                      <span className={`${styles.tag} ${severityCls(s)}`} style={{ fontSize: 8, whiteSpace: "nowrap" }}>{s}</span>
                      <span style={{ fontSize: 11, color: "var(--text)" }}>{contagem(d, s)}</span>
                    </div>
                  ))}
              </div>
            )}
          </div>
        ))}

        <div style={{ textAlign: "center", marginTop: 32, fontSize: 10, color: "var(--text-muted)" }}>
          {t("status.rodapeIni")} <strong style={{ color: "var(--accent)" }}>CyberAudit</strong> {t("status.rodapeFim")}
        </div>
      </div>
    </div>
  );
}

/** Retorno do checkout do Mercado Pago (back_url = /billing/return). Confirma a assinatura. */
function BillingReturnPage() {
  const { t } = useI18n();
  const [state, setState] = useState<"processing" | "active" | "pending">("processing");
  useEffect(() => {
    let stop = false, tries = 0;
    const check = async () => {
      tries++;
      try {
        const res = await api.get("/billing/subscription");
        const sub: any = res.data;
        if (sub && sub.status === "AUTHORIZED") {
          setState("active"); stop = true;
          setTimeout(() => { window.location.href = "/"; }, 1800);
          return;
        }
      } catch { /* ainda processando */ }
      if (!stop && tries >= 12) { setState("pending"); stop = true; }
    };
    check();
    const iv = setInterval(() => { if (stop) { clearInterval(iv); return; } check(); }, 3000);
    return () => { stop = true; clearInterval(iv); };
  }, []);

  return (
    <div className={styles.app}>
      <div className={styles.loginPage}>
        <div className={styles.loginCard} style={{ textAlign: "center" }}>
          <div className={styles.loginLogo}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>
          {state === "processing" && (<>
            <div className={styles.loginTitle}>{t("billing.processando")}</div>
            <div className={styles.loginSub}>{t("billing.confirmando")}</div>
          </>)}
          {state === "active" && (<>
            <div className={styles.loginTitle} style={{ color: "var(--secure)" }}>{t("billing.ativa")}</div>
            <div className={styles.loginSub}>{t("billing.liberado")}</div>
          </>)}
          {state === "pending" && (<>
            <div className={styles.loginTitle} style={{ color: "var(--warning)" }}>{t("billing.quaseLa")}</div>
            <div className={styles.loginSub}>{t("billing.aindaConfirmando")}</div>
            <button className={`${styles.btn} ${styles.btnScan}`} style={{ marginTop: 16 }} onClick={() => { window.location.href = "/"; }}>{t("billing.voltarApp")}</button>
          </>)}
        </div>
      </div>
    </div>
  );
}

/** Módulos informativos liberados p/ guest/FREE mesmo com detailsLocked (sincronizar com ScanEntitlementService no backend). */
const FREE_MODULES = ["transport", "tech", "cert"];

// ── Home / apresentação ─────────────────────────────────────────────────────

const IconeLinkedIn = () => (
  <svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor" aria-hidden="true">
    <path d="M20.45 20.45h-3.55v-5.57c0-1.33-.02-3.04-1.85-3.04-1.85 0-2.14 1.45-2.14 2.94v5.67H9.35V9h3.41v1.56h.05c.48-.9 1.63-1.85 3.36-1.85 3.6 0 4.27 2.37 4.27 5.45v6.29zM5.34 7.43a2.06 2.06 0 1 1 0-4.12 2.06 2.06 0 0 1 0 4.12zM7.12 20.45H3.55V9h3.57v11.45zM22.22 0H1.77C.79 0 0 .77 0 1.72v20.56C0 23.23.79 24 1.77 24h20.45c.98 0 1.78-.77 1.78-1.72V1.72C24 .77 23.2 0 22.22 0z"/>
  </svg>
);

const IconeWhatsApp = () => (
  <svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor" aria-hidden="true">
    <path d="M17.5 14.4c-.3-.15-1.77-.87-2.04-.97-.27-.1-.47-.15-.67.15-.2.3-.77.97-.94 1.17-.17.2-.35.22-.65.07-.3-.15-1.26-.46-2.4-1.48-.9-.8-1.5-1.77-1.67-2.07-.17-.3-.02-.46.13-.6.13-.13.3-.35.45-.52.15-.17.2-.3.3-.5.1-.2.05-.37-.02-.52-.07-.15-.67-1.62-.92-2.22-.24-.58-.49-.5-.67-.5l-.57-.01c-.2 0-.52.07-.8.37-.27.3-1.04 1.02-1.04 2.5s1.07 2.9 1.22 3.1c.15.2 2.1 3.2 5.08 4.49.71.3 1.26.49 1.7.63.71.22 1.36.2 1.87.12.57-.08 1.77-.72 2.02-1.42.25-.7.25-1.29.17-1.42-.07-.13-.27-.2-.57-.35zM12.05 21.5h-.02a9.4 9.4 0 0 1-4.8-1.32l-.34-.2-3.57.93.96-3.48-.22-.36a9.38 9.38 0 0 1-1.44-5c0-5.18 4.22-9.4 9.42-9.4a9.36 9.36 0 0 1 9.4 9.42c0 5.18-4.22 9.4-9.4 9.4zM20.5 3.5A11.8 11.8 0 0 0 12.04 0C5.46 0 .1 5.35.1 11.92c0 2.1.55 4.15 1.6 5.96L0 24l6.3-1.65a11.9 11.9 0 0 0 5.73 1.46h.01c6.58 0 11.94-5.35 11.94-11.92a11.85 11.85 0 0 0-3.48-8.4z"/>
  </svg>
);

const IconeEmail = () => (
  <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
    <rect x="2" y="4" width="20" height="16" rx="2" />
    <path d="m2 6 10 7L22 6" />
  </svg>
);

/**
 * Página de apresentação: o que a ferramenta faz, seu propósito e quem está por
 * trás — mais a caixa de scan que leva ao Scanner.
 *
 * O conteúdo pessoal (nome, bio, links) vive no catálogo como TEXTO editável, para
 * ser trocado num lugar só e nos dois idiomas. A caixa de scan é simples de
 * propósito: URL + botão; as opções ACTIVE/EMAIL/PDF ficam no Scanner. Ao enviar,
 * `onScan` chama o mesmo fluxo do Scanner, que troca de aba (ver `iniciarScan`).
 */
function HomePage({ url, setUrl, scanLoading, onScan, authed, onLogin }: {
  url: string;
  setUrl: (v: string) => void;
  scanLoading: boolean;
  onScan: () => void;
  authed: boolean;
  onLogin: () => void;
}) {
  const { t } = useI18n();

  const features = [
    { icon: "⬡", titulo: t("home.feat1Titulo"), desc: t("home.feat1Desc") },
    { icon: "◈", titulo: t("home.feat2Titulo"), desc: t("home.feat2Desc") },
    { icon: "⚑", titulo: t("home.feat3Titulo"), desc: t("home.feat3Desc") },
  ];

  return (
    <div className={styles.home}>
      {/* ── Hero ── */}
      <section className={styles.homeHero}>
        <span className={styles.homeEyebrow}>{t("home.tag")}</span>
        <h1 className={styles.homeTitle}>{t("home.heroTitulo")}</h1>
        <p className={styles.homeLead}>{t("home.heroSub")}</p>

        <div className={styles.homeScanBox}>
          <div className={styles.inputWrap}>
            <span className={styles.inputPrefix}>https://</span>
            <input
              className={styles.urlInput}
              value={url}
              onChange={e => setUrl(e.target.value)}
              placeholder={t("scan.placeholder")}
              onKeyDown={e => e.key === "Enter" && !scanLoading && onScan()}
            />
          </div>
          <button className={`${styles.btn} ${styles.btnScan}`} onClick={onScan} disabled={scanLoading}>
            {t("home.scanBotao")}
          </button>
        </div>
        {/* "Grátis, sem cadastro" só faz sentido para quem ainda não tem conta —
            quem já está logado não é o público dessa mensagem. */}
        {!authed && <div className={styles.homeScanHint}>{t("home.scanDica")}</div>}

        {!authed && (
          <button className={styles.homeGhostCta} onClick={onLogin}>{t("home.entrarCta")}</button>
        )}
      </section>

      {/* ── O que faz ── */}
      <section className={styles.homeSection}>
        <h2 className={styles.homeSectionTitle}>{t("home.comoTitulo")}</h2>
        <div className={styles.homeFeatures}>
          {features.map((f, i) => (
            <div key={i} className={styles.homeFeatureCard}>
              <span className={styles.homeFeatureIcon}>{f.icon}</span>
              <h3 className={styles.homeFeatureTitle}>{f.titulo}</h3>
              <p className={styles.homeFeatureDesc}>{f.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* ── Quem está por trás ── */}
      <section className={`${styles.homeSection} ${styles.homeAbout}`}>
        <h2 className={styles.homeSectionTitle}>{t("home.sobreTitulo")}</h2>
        <div className={styles.homeAboutCard}>
          <div className={styles.homeAvatar} aria-hidden="true">{t("home.nome").slice(0, 1)}</div>
          <div className={styles.homeAboutText}>
            <div className={styles.homeName}>{t("home.nome")}</div>
            <div className={styles.homeRole}>{t("home.papel")}</div>
            <div className={styles.homeBio}>
              {t("home.bio").split("\n\n").map((par, i) => <p key={i}>{par}</p>)}
            </div>
            <div className={styles.homeContacts}>
              <a className={styles.homeContact} href={t("home.linkedinUrl")} target="_blank" rel="noopener noreferrer">
                <IconeLinkedIn /> LinkedIn
              </a>
              <a className={styles.homeContact} href={t("home.whatsappUrl")} target="_blank" rel="noopener noreferrer">
                <IconeWhatsApp /> WhatsApp
              </a>
              <a className={styles.homeContact} href={`mailto:${t("home.email")}`}>
                <IconeEmail /> {t("home.email")}
              </a>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}

export default function App() {
  const { t, lang } = useI18n();
  const { user, loading, logout, isAdmin, isAuthenticated, refreshUser } = useAuth();
  // Abre na Home (apresentação); a decisão final por sessão mora no efeito de
  // landing abaixo — visitante fica na Home, logado cai no Scanner para trabalhar.
  const [view, setView] = useState<View>("home");
  const [url, setUrl] = useState("github.com");
  const [active, setActive] = useState(false);
  const [scanLoading, setScanLoading] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgressStep[]>([]);
  const [pdfLoading, setPdfLoading] = useState(false);
  const [lastScanId, setLastScanId] = useState<string | null>(null);
  const [feedbackTarget, setFeedbackTarget] = useState<FeedbackTarget | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">(
    () => (typeof document !== "undefined" && document.documentElement.getAttribute("data-theme") === "light") ? "light" : "dark"
  );
  const toggleTheme = () => {
    // Efeitos colaterais FORA do updater (StrictMode invoca o updater 2x → cancelaria o flip).
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("cyberaudit.theme", next); } catch { /* ignore */ }
    setTheme(next);
  };
  const [notify, setNotify] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  /**
   * Idioma em que o laudo na tela foi gerado.
   *
   * O texto dos achados é montado pelo Backend no idioma da requisição e guardado
   * pronto, então ele não acompanha a troca de idioma como o resto da interface.
   * Guardar o idioma de origem é o que permite avisar em vez de fingir.
   */
  const [resultLang, setResultLang] = useState<Lang | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ownership, setOwnership] = useState<OwnershipState | null>(null);
  const [guestRefreshKey, setGuestRefreshKey] = useState(0);
  const [openModule, setOpenModule] = useState<string | null>(null);
  const [openModuleInfo, setOpenModuleInfo] = useState<string | null>(null);
  const moduleContentRef = useRef<HTMLDivElement>(null);
  // Abre o módulo e rola a página até o detalhe (não precisa rolar na mão).
  const selectModule = (key: string) => {
    setOpenModule(key);
    // pequeno delay p/ o React renderizar o novo conteúdo antes de rolar
    setTimeout(() => {
      moduleContentRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 60);
  };
  // Volta ao topo (aba Scanner) SEM perder o scan atual — usado no clique da logo.
  // A Home tem botão próprio na navegação; a logo leva para a área de trabalho.
  const goHome = () => {
    setView("scan");
    window.scrollTo({ top: 0, behavior: "smooth" });
  };
  const abortRef = useRef<AbortController | null>(null);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const [showPlans, setShowPlans] = useState(false);

  // Verifica se o sistema já foi configurado (primeiro OWNER criado)
  const [setupConfigured, setSetupConfigured] = useState<boolean | null>(null);
  useEffect(() => {
    api.get<{ configured: boolean }>("/auth/setup-status")
      .then(res => setSetupConfigured(res.data.configured))
      .catch(() => setSetupConfigured(true)); // fail-safe: se API cair, assume configurado
  }, []);

  useEffect(() => { if (user && view === "login") setView("scan"); }, [user]);
  useEffect(() => () => { pollRef.current && clearInterval(pollRef.current); }, []);

  // Decisão de abertura, uma vez por sessão: visitante fica na Home; quem já está
  // logado abre direto no Scanner. Um ref garante que só a PRIMEIRA resolução do
  // auth decide — depois disso o clique em HOME ou na logo continua valendo.
  const landingDecidedRef = useRef(false);
  useEffect(() => {
    if (loading || landingDecidedRef.current) return;
    landingDecidedRef.current = true;
    if (user) setView("scan");
  }, [loading, user]);

  /**
   * ACTIVE desliga sozinho quando a sessão não pode rodar scan ativo.
   *
   * O checkbox já ficava DESABILITADO para FREE — mas desabilitar não desmarca.
   * Quem ligava o toggle como visitante (ali ele é clicável, porque a regra olha
   * `!!user && !canActiveScan`) e depois entrava numa conta FREE ficava com ele
   * marcado e sem como desmarcar: cada scan saía com `active=true` e voltava 402,
   * e a conta simplesmente parava de escanear. Mesmo efeito para um PRO que caia
   * para FREE com a sessão aberta.
   *
   * A permissão é a fonte da verdade, não a interface. Mora aqui, junto dos outros
   * hooks, porque `canActiveScan` é calculado depois dos returns antecipados — e
   * hook depois de return condicional quebra a ordem entre renders.
   */
  useEffect(() => {
    if (user && user.account?.activeScanAllowed !== true) setActive(false);
  }, [user]);

  // Limpa resultado ao trocar de conta (login/logout)
  const prevUserIdRef = useRef<string | null | undefined>(undefined);
  useEffect(() => {
    const currentId = user?.id ?? null;
    if (prevUserIdRef.current !== undefined && prevUserIdRef.current !== currentId) {
      setResult(null); setResultLang(null); setError(null); setOwnership(null); setOpenModule(null);
      stopPoll();
    }
    prevUserIdRef.current = currentId;
  }, [user]);

  const stopPoll = useCallback(() => { if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; } }, []);

  // Sem parâmetro de propósito: é passada direto como onClick, e um parâmetro
  // posicional receberia o evento do clique no lugar do alvo.
  async function handleScan() {
    await iniciarScan(url);
  }

  /**
   * Limpa a tela e dispara o scan de `alvo`.
   *
   * O alvo é explícito porque nem sempre é o que está na caixa de busca: refazer o
   * laudo depois de trocar de idioma tem de reescanear o host DAQUELE laudo, mesmo
   * que o usuário já tenha digitado outra coisa.
   */
  async function iniciarScan(alvo: string) {
    // Um scan sempre pertence ao Scanner: disparar da Home (ou de um caminho
    // sugerido) troca de aba para o resultado aparecer no lugar certo.
    setView("scan");
    setUrl(alvo);
    abortRef.current?.abort(); stopPoll();
    setResult(null); setResultLang(null); setError(null); setOwnership(null);
    // Zerado aqui, e não ao fim do scan anterior: o feed do scan que acabou
    // continuaria na tela enquanto o novo ainda não respondeu o primeiro polling.
    setScanProgress([]);
    setScanLoading(true);
    await runAsync(alvo);
  }

  async function runAsync(alvo: string) {
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const res = await api.post("/scan/async", null, { params: { url: alvo, active, refresh: true, notify: notify && canEmailNotify }, signal: controller.signal });
      const scanId = res.data.scanId as string;
      pollRef.current = setInterval(async () => {
        try {
          const status: AsyncStatus = (await api.get(`/scan/async/${scanId}`)).data;
          // Backend antigo não manda `progress`; o feed só não aparece.
          if (status.progress) setScanProgress(status.progress);
          if (status.state === "DONE") {
            stopPoll(); setResult(status.result); setResultLang(lang); setLastScanId(scanId);
            setOpenModule("issues"); setScanLoading(false); setGuestRefreshKey(k => k + 1);
            // Sem isto, remainingScans no header ficava parado no valor do login/boot:
            // cada scan concluído consome a cota no backend, mas ninguém pedia o /auth/me
            // de novo para a UI saber disso — o badge "10/10" nunca se movia.
            void refreshUser();
          }
          else if (status.state === "ERROR") {
            stopPoll(); setScanLoading(false);
            if (status.errorCode === "OWNERSHIP_REQUIRED" && status.errorHost) {
              // Checagem AO VIVO do .well-known feita durante o scan (ScanOrchestrator) —
              // diferente do bloqueio de cadastro (ver handleError): aqui reconferir o
              // arquivo já basta, não precisa registrar o domínio em Domínios.
              setOwnership({ message: status.errorMessage ?? "", host: status.errorHost, token: null, passiveResult: null, accountFlow: false });
              return;
            }
            // Nada aceitou conexão (ou o domínio deixou de resolver) já dentro do scan:
            // o Backend não dá nota e manda o código (BUG-16).
            if (alvoInacessivel(status.errorCode)) {
              setError(avisoAlvoInacessivel(status.errorMessage, t("scan.erroInacessivel", status.errorHost ?? alvo)));
              return;
            }
            const msg = status.errorMessage ?? "";
            const isUnreachable = msg.includes("UnknownHostException") || msg.includes("Name or service not known") || msg.includes("nodename nor servname provided") || msg.includes("No address associated");
            setError(isUnreachable ? t("scan.erroInacessivel", alvo) : t("scan.erroProcessar", msg));
          }
        } catch { stopPoll(); setError(t("scan.falhaStatus")); setScanLoading(false); }
        // 1s, não 2s: o feed é a única coisa que se move na tela, e a resposta é
        // uma leitura de mapa em memória. A dois segundos, blocos inteiros de
        // verificações apareciam concluídos de uma vez.
      }, 1000);
    } catch (err: any) { handleError(err); setScanLoading(false); }
  }

  function handleError(err: any) {
    const aborted = err?.name === "CanceledError" || err?.code === "ERR_CANCELED";
    if (aborted) { setError(t("scan.cancelado")); return; }
    if (err?.response?.status === 401) { setError(t("scan.requerAuth")); setView("login"); return; }
    const data = err?.response?.data;
    // ACCOUNT_DOMAIN_NOT_VERIFIED: PlanLimitService.checkActiveScan recusou ANTES de
    // qualquer scan rodar — a conta (PRO/EMPRESA) não tem este host cadastrado e
    // verificado em Domínios. Remédio é cadastrar+verificar lá, não só reconferir o
    // arquivo (por isso accountFlow: true — ver OwnershipCard).
    const isAccountOwnership = err?.response?.status === 403 && data?.error === "ACCOUNT_DOMAIN_NOT_VERIFIED";
    // OWNERSHIP_REQUIRED: checagem ao vivo do ScanOrchestrator. Normalmente chega pelo
    // polling (ver runAsync), mas alguma resposta síncrona ainda pode cair aqui.
    const isGuestOwnership = err?.response?.status === 403 && (data?.error === "OWNERSHIP_REQUIRED" || data?.message?.includes("proprietário verificado") || data?.message?.includes("OWNERSHIP"));
    if (isAccountOwnership || isGuestOwnership) {
      const host = data?.host ?? url.replace(/^https?:\/\//, "").split("/")[0];
      setOwnership({ message: data?.message ?? "", host, token: null, passiveResult: data?.passiveResult ?? null, accountFlow: isAccountOwnership });
      return;
    }
    // 422 do alvo que não existe ou não respondeu (BUG-16): no POST do async, é o
    // domínio que não resolve no DNS.
    if (alvoInacessivel(data?.error)) {
      setError(avisoAlvoInacessivel(data?.message, t("scan.erroInacessivel", data?.host ?? url)));
      return;
    }
    const message = data?.message ?? err?.message ?? "";
    const isUnreachable = message.toLowerCase().includes("connect timed out") || message.toLowerCase().includes("connection refused") || message.toLowerCase().includes("unknown host") || message.toLowerCase().includes("name or service not known") || message.toLowerCase().includes("no route to host") || message.toLowerCase().includes("network is unreachable") || err?.response?.status === 400;
    if (isUnreachable) { setError(t("scan.erroInacessivel", url)); return; }
    // A mensagem do Backend é escrita para ser lida ("Scan ativo requer plano PRO
    // ou superior."). O JSON cru só entra quando não existe mensagem nenhuma —
    // antes ele aparecia SEMPRE, chaves e status HTTP no meio, e engolia a única
    // parte da resposta que o cliente conseguia entender.
    if (err?.response) {
      setError(message ? message : t("scan.erroHttp", err.response.status, JSON.stringify(data)));
      return;
    }
    setError(t("scan.falha", err.message));
  }

  async function handlePdf() {
    setPdfLoading(true);
    const ts = new Date().toISOString().slice(0, 10);
    const filename = `cyberaudit-${url.replace(/[^a-z0-9]/gi, "-")}-${ts}.pdf`;
    try {
      let res;
      if (lastScanId) {
        // Fast path: use the result already in memory — no re-scan
        res = await api.get(`/scan/report/pdf/${lastScanId}`, { responseType: "blob" });
      } else {
        // Fallback: full re-scan (used when page is refreshed or result not in memory)
        res = await api.get("/scan/report/pdf", { params: { url, active }, responseType: "blob" });
      }
      downloadBlob(new Blob([res.data], { type: "application/pdf" }), filename);
    } catch (e: any) {
      if (e?.response?.data instanceof Blob) {
        const text = await e.response.data.text();
        try { const json = JSON.parse(text); setError(t("scan.pdfErro", json.message ?? json.error ?? text)); }
        catch { setError(t("scan.pdfErro", text || t("scan.erroDesconhecido"))); }
      } else { setError(t("scan.pdfErroStatus", e?.response?.status, e.message)); }
    } finally { setPdfLoading(false); }
  }

  const inviteToken = getInviteTokenFromUrl();
  if (inviteToken) return <div className={styles.app}><LanguagePicker flutuante /><AcceptInvitePage token={inviteToken} /></div>;

  const statusToken = getStatusTokenFromUrl();
  if (statusToken) return (<><LanguagePicker flutuante /><PublicStatusPage token={statusToken} /></>);

  // Antes de qualquer checagem de sessão: quem chega por este link está
  // justamente sem conseguir entrar.
  const resetToken = getResetTokenFromUrl();
  if (resetToken) return (<><LanguagePicker flutuante /><RedefinirSenha token={resetToken} /></>);

  if (isBillingReturnPath()) return <BillingReturnPage />;

  // Aguarda tanto a verificação de setup quanto a validação de auth
  if (setupConfigured === null || loading)
    return (<div className={styles.app}><div className={styles.loadingScreen}><span className={styles.logoIcon}>◈</span> {t("app.carregando")}</div></div>);

  // Wizard de configuração inicial (apenas quando não há usuários no sistema)
  if (!setupConfigured)
    return <div className={styles.app}><LanguagePicker flutuante /><SetupPage /></div>;

  if (view === "login") return <div className={styles.app}><LanguagePicker flutuante /><LoginPage onBack={() => setView("scan")} /></div>;

  const r = result;
  const risk = r?.score?.riskLevel;
  const tf = r?.techFingerprint;
  const badgeHost = (r?.finalUrl ?? r?.url ?? "").replace(/^https?:\/\//, "").split("/")[0];
  // Caminho do scan pela URL PEDIDA, que e a que o historico grava (ScanRecord.url) —
  // assim o grafico da barra lateral mostra a serie DESTA pagina, e nao a do
  // dominio inteiro. O badgeHost continua so dominio: selo publico e contestacao
  // sao por dominio.
  const badgePath = separarUrl(r?.url ?? "").path ?? "/";
  // Módulo bloqueado p/ este plano (guest/FREE): não é Issues nem um módulo liberado.
  const modGated = (key: string) => !!r?.detailsLocked && key !== "issues" && !FREE_MODULES.includes(key);
  /**
   * Módulo com alguma verificação que não concluiu (timeout ou erro).
   *
   * A lista vem pronta do Backend, que é quem sabe qual verificação alimenta qual
   * módulo. Montá-la aqui exigiria uma tabela paralela, e tabela paralela envelhece
   * em silêncio — foi assim que o cardápio de planos ficou desatualizado.
   */
  const modDegradado = (key: string) => !!r?.degradedModules?.includes(key);
  /**
   * A mensagem de "nada encontrado" de um módulo, ou o aviso de que ele não foi
   * verificado.
   *
   * O ⚠ da barra lateral consertava só o rótulo: o painel do módulo continuava
   * dizendo "Nenhum SSRF detectado" — afirmação positiva sobre o que ninguém
   * checou, e a mais perigosa das duas porque é a que o cliente lê por extenso.
   *
   * Vale para todo módulo que pode sair sem veredito: os de sonda ativa, que num scan
   * passivo caem nesse caso sempre, e os passivos quando o site não responde (BUG-25).
   */
  const vazioDe = (key: string, msg: string) =>
    cartaoVazio(modDegradado(key), msg, t("vazio.naoVerificado"));
  /** Cor do título de um módulo sem achados, a mesma do cartão vazio dele. */
  const corVazia = (key: string) => modDegradado(key) ? "var(--warning)" : "var(--secure)";
  /** Sonda de injeção numa URL sem parâmetro: não rodou, então também não é verde. */
  const vazioDeInjecao = (key: string, msg: string) =>
    r?.inputSurfaceDetected === true ? vazioDe(key, msg) : cartaoVazio(true, msg, t("ativo.injecaoNaoExecutada"));
  const badgeUrl = `${import.meta.env.VITE_API_URL ?? "http://localhost:8081"}/badge/${badgeHost}?score=${r?.score?.score ?? 0}&risk=${r?.score?.riskLevel ?? "UNKNOWN"}`;

  // ── Module card computed values ──────────────────────────────────────────
  const headerEntries = Object.entries(r?.headers ?? {});
  const missingH      = headerEntries.filter(([, v]) => v.startsWith("MISSING")).length;
  const weakH         = headerEntries.filter(([, v]) => v.startsWith("WEAK")).length;
  const headerColor   = missingH === 0 && weakH === 0 ? "var(--secure)"
    : missingH > 2 ? "var(--critical)" : missingH > 0 ? "var(--warning)" : "var(--info)";
  const issueCount    = r?.score?.issues?.length ?? 0;
  const issueColor    = issueCount === 0 ? "var(--secure)" : worstVar(r?.score?.issues ?? []);
  const cookieCount   = r?.cookieIssues?.length ?? 0;
  const cookieColor   = cookieCount === 0 ? "var(--secure)"
    : (r?.cookieIssues ?? []).some(c => c.risk?.toUpperCase() === "HIGH") ? "var(--high)"
    : (r?.cookieIssues ?? []).some(c => c.risk?.toUpperCase() === "MEDIUM") ? "var(--warning)" : "var(--info)";
  const dangerMethods = r?.dangerousHttpMethods?.filter(m => m.enabled) ?? [];
  const httpColor     = dangerMethods.length === 0 ? corVazia("http") : "var(--warning)";
  const redirectVuln  = r?.openRedirectFindings?.filter(f => f.vulnerable) ?? [];
  const redirectColor = redirectVuln.length > 0 ? "var(--critical)" : corVazia("redirect");
  const dirExposed    = r?.directoryListingFindings?.filter(f => f.listingEnabled) ?? [];
  const dirColor      = dirExposed.length > 0 ? "var(--warning)" : corVazia("dirlist");
  const cveCount      = r?.cveFindings?.length ?? 0;
  const maxCvss       = cveCount > 0 ? Math.max(...(r?.cveFindings ?? []).map(c => c.cvssScore)) : 0;
  const cveColor      = cveCount === 0 ? corVazia("cve") : maxCvss >= 9 ? "var(--critical)" : maxCvss >= 7 ? "var(--high)" : maxCvss >= 4 ? "var(--warning)" : "var(--info)";
  const ct            = r?.certTransparency;
  const certColor     = !ct ? "var(--text-muted)" : ct.unexpectedIssuer ? "var(--critical)" : ct.wildcardDetected ? "var(--warning)" : "var(--info)";
  const takeoverVuln  = r?.subdomainTakeover?.filter(tk => tk.status === "VULNERABLE") ?? [];
  const takeoverColor = takeoverVuln.length > 0 ? "var(--critical)" : (r?.subdomainTakeover?.length ?? 0) > 0 ? "var(--warning)" : corVazia("takeover");
  const dns           = r?.dnsSecurityResult;
  // Consulta que não chegou não conta como registro faltando: contar mostraria
  // "0/3" em vermelho para um domínio que pode estar perfeitamente configurado.
  const reconIndisponivel = dns?.lookupFailed === true;
  const reconProbs    = (dns && !reconIndisponivel)
    ? [!dns.spfPresent, !dns.dmarcPresent, !dns.caaPresent].filter(Boolean).length : 0;
  const reconColor    = reconIndisponivel ? "var(--warning)"
    : reconProbs >= 2 ? "var(--critical)" : reconProbs >= 1 ? "var(--warning)" : "var(--secure)";
  const changeCount   = r?.changes?.length ?? 0;
  const changesColor  = (r?.changes ?? []).some(c => c.changeType === "DEGRADED") ? "var(--critical)" : changeCount > 0 ? "var(--warning)" : "var(--secure)";
  // Permissões de plano (equipe da plataforma já recebe tudo pelo backend; guest = sem user)
  const canChanges              = user?.account?.changesModuleAllowed    === true;
  const canHistory              = user?.account?.historyChartAllowed     === true;
  const canActiveScan           = user?.account?.activeScanAllowed       === true;
  const canDomains              = user?.account?.domainRegistrationAllowed === true;
  // -1 = ilimitado; 0 = plano não agenda
  const canSchedules            = (user?.account?.scheduledScanLimit ?? 0) !== 0;
  const activeScanVerifiedOnly  = user?.account?.activeScanOnVerifiedOnly === true;
  // Entrega de laudo: paga, e no Pro pessoal só sobre domínio verificado. A tela
  // não sabe quais domínios são verificados, então avisa da regra — quem recusa
  // de fato é o PlanLimitService.
  const canPdf                  = user?.account?.pdfExportAllowed        === true;
  const canEmailNotify          = user?.account?.emailNotifyAllowed      === true;
  const reportVerifiedOnly      = user?.account?.reportOnVerifiedOnly    === true;
  // Compliance: EMPRESA (qualquer plano) + PRO PESSOAL (incentivo de upsell) + OWNER/ADMIN
  const canCompliance = isAdmin()
      || user?.account?.type === "COMPANY"
      || user?.account?.plan === "PRO"
      || user?.account?.plan === "ENTERPRISE";
  // Gestão de usuários: exclusivo para contas COMPANY com role OWNER ou ADMIN
  // Painel Admin visível para qualquer OWNER/ADMIN (audit logs disponíveis independente do tipo de conta)
  const canViewAdmin = isAdmin();
  const techFirst     = tf?.webServer ?? tf?.framework ?? tf?.cms ?? tf?.language ?? "—";
  const apiDocsCount   = r?.apiDocsExposure?.length ?? 0;
  const apiDocsColor   = apiDocsCount === 0 ? corVazia("apidocs") : (r?.apiDocsExposure ?? []).some(f => f.severity === "HIGH") ? "var(--high)" : "var(--warning)";
  const gqlFindings    = r?.graphQlIntrospection ?? [];
  const gqlColor       = gqlFindings.length === 0 ? corVazia("graphql") : gqlFindings.some(f => f.severity === "HIGH") ? "var(--high)" : "var(--warning)";
  const jwtFindings    = r?.jwtSecurity ?? [];
  const jwtColor       = jwtFindings.length === 0 ? "var(--secure)" : jwtFindings.some(f => f.severity === "CRITICAL") ? "var(--critical)" : jwtFindings.some(f => f.severity === "HIGH") ? "var(--high)" : "var(--warning)";
  // Sondas de injeção (XSS, path traversal, SSRF, db error) só rodam quando há
  // superfície de input — um ?param na URL para injetar. Sem ela foram SKIPPED,
  // sem requisição. Pintar de verde afirmaria um teste que não aconteceu — o
  // mesmo falso verde do robots.txt. inputSurfaceDetected é o gate no backend.
  const injectionProbed = r?.inputSurfaceDetected === true;
  const ptFindings     = r?.pathTraversal ?? [];
  const ptColor        = !injectionProbed ? "var(--text-muted)" : ptFindings.length === 0 ? corVazia("traversal") : "var(--critical)";
  const ssrfFindings   = r?.ssrfFindings ?? [];
  const ssrfColor      = !injectionProbed ? "var(--text-muted)" : ssrfFindings.length === 0 ? corVazia("ssrf") : "var(--critical)";
  const hhFindings     = r?.hostHeaderFindings ?? [];
  const hhColor        = hhFindings.length === 0 ? corVazia("hostheader") : "var(--high)";
  const smFindings     = r?.sourceMapFindings ?? [];
  const smColor        = smFindings.length === 0 ? corVazia("sourcemap") : smFindings.some(f => f.severity === "HIGH") ? "var(--high)" : "var(--warning)";
  const crlfFindings   = r?.crlfFindings ?? [];
  const crlfColor      = crlfFindings.length === 0 ? corVazia("crlf") : "var(--high)";
  const tlsColor       = !(r?.sslInfo?.valid) ? "var(--critical)" : r?.tlsDetails?.weakProtocol ? "var(--warning)" : "var(--secure)";

  // Painel de busca — reusado no início (standalone) e no topo da coluna de resultados.
  const searchPanel = (
    <div className={styles.scanPanel}>
      <div className={styles.scanForm}>
        <div className={styles.inputWrap}>
          <span className={styles.inputPrefix}>https://</span>
          <input className={styles.urlInput} value={url} onChange={e => setUrl(e.target.value)} placeholder={t("scan.placeholder")} onKeyDown={e => e.key === "Enter" && !scanLoading && handleScan()} />
        </div>
        <div className={styles.toggles}>
          <label className={styles.toggle} title={
            user && !canActiveScan
              ? t("scan.activeRequerPro")
              : activeScanVerifiedOnly
              ? t("scan.activeSoVerificados")
              : t("scan.activeDescricao")
          }>
            <input type="checkbox" checked={active}
              disabled={scanLoading || (!!user && !canActiveScan)}
              onChange={e => setActive(e.target.checked)} />
            <span className={`${styles.toggleLabel} ${user && !canActiveScan ? styles.disabledLabel : ""}`}>
              ACTIVE{user && !canActiveScan ? " ⛔" : ""}
            </span>
          </label>
          {user && (
            <label className={styles.toggle} title={
              !canEmailNotify
                ? t("scan.emailRequerPro")
                : reportVerifiedOnly
                ? t("scan.emailSoVerificados")
                : t("scan.emailDescricao")
            }>
              <input type="checkbox" checked={notify && canEmailNotify}
                disabled={scanLoading || !canEmailNotify}
                onChange={e => setNotify(e.target.checked)} />
              <span className={`${styles.toggleLabel} ${!canEmailNotify ? styles.disabledLabel : ""}`}>
                EMAIL{!canEmailNotify ? " ⛔" : ""}
              </span>
            </label>
          )}
        </div>
        {activeScanVerifiedOnly && active && (
          <div style={{ fontSize: 10, color: "var(--warning)", fontFamily: "var(--mono)", marginTop: 4, letterSpacing: ".3px" }}>
            {fraseComLinks(t("scan.avisoActiveVerificado"), [<strong>{t("nav.dominios")}</strong>])}
          </div>
        )}
        {/* Só aparece quando a entrega é possível: e-mail marcado, ou já há
            resultado na tela para exportar em PDF. */}
        {reportVerifiedOnly && (notify || !!r) && (
          <div style={{ fontSize: 10, color: "var(--warning)", fontFamily: "var(--mono)", marginTop: 4, letterSpacing: ".3px" }}>
            {fraseComLinks(t("scan.avisoEntregaVerificada"), [<strong>{t("nav.dominios")}</strong>])}
          </div>
        )}
        <div className={styles.actions}>
          {scanLoading
            ? <button className={`${styles.btn} ${styles.btnCancel}`} onClick={() => { abortRef.current?.abort(); stopPoll(); setScanLoading(false); }}>{t("scan.cancelar")}</button>
            : <button className={`${styles.btn} ${styles.btnScan}`} onClick={handleScan}>{t("scan.botao")}</button>}
          <button
            className={`${styles.btn} ${styles.btnGhost}`}
            onClick={handlePdf}
            disabled={pdfLoading || scanLoading || (!!user && !canPdf)}
            title={
              user && !canPdf
                ? t("scan.pdfRequerPro")
                : reportVerifiedOnly
                ? t("scan.pdfSoVerificados")
                : ""
            }
          >{pdfLoading ? "..." : t("scan.pdf")}</button>
        </div>
      </div>
      {active && <div className={styles.activeWarning}>{t("scan.avisoModoAtivo")}</div>}
      {scanLoading && <div className={styles.progressBar}><div className={styles.progressFill} /></div>}
      {scanLoading && <ScanProgressFeed etapas={scanProgress} />}
      {error && <div className={styles.errorBox}>{error}</div>}
    </div>
  );

  return (
    <div className={styles.app}>
      {showPlans && <PlansModal onClose={() => setShowPlans(false)} />}
      {feedbackTarget && <FeedbackModal target={feedbackTarget} onClose={() => setFeedbackTarget(null)} />}

      <header className={styles.header}>
        <div className={styles.logo} onClick={goHome} title={t("nav.voltarInicio")} role="button" style={{ cursor: "pointer" }}><span className={styles.logoIcon}>◈</span><span className={styles.logoText}>CyberAudit</span></div>
        <nav className={styles.headerNav}>
          <button className={`${styles.navBtn} ${view === "home" ? styles.navBtnActive : ""}`} onClick={() => { setView("home"); window.scrollTo({ top: 0, behavior: "smooth" }); }}>{t("nav.home")}</button>
          <button className={`${styles.navBtn} ${view === "scan" ? styles.navBtnActive : ""}`} onClick={() => setView("scan")}>{t("nav.scanner")}</button>
          {canViewAdmin && (<button className={`${styles.navBtn} ${view === "admin" ? styles.navBtnActive : ""}`} onClick={() => setView("admin")}>{t("nav.admin")}</button>)}
          {isAuthenticated() && (<button className={`${styles.navBtn} ${view === "schedules" ? styles.navBtnActive : ""}`} onClick={() => setView("schedules")}>{t("nav.agendamentos")}</button>)}
          {isAuthenticated() && (<button className={`${styles.navBtn} ${view === "domains" ? styles.navBtnActive : ""}`} onClick={() => setView("domains")}>{t("nav.dominios")}</button>)}
          {isAuthenticated() && (<button className={`${styles.navBtn} ${view === "changes" ? styles.navBtnActive : ""}`} onClick={() => setView("changes")}>{t("nav.historico")}</button>)}
          {isAuthenticated() && (<button className={`${styles.navBtn} ${view === "settings" ? styles.navBtnActive : ""}`} onClick={() => setView("settings")}>{t("nav.seguranca")}</button>)}
        </nav>
        <div className={styles.headerRight}>
          <LanguagePicker />
          <button
            className={styles.themeToggle}
            onClick={toggleTheme}
            title={theme === "dark" ? t("nav.temaClaro") : t("nav.temaEscuro")}
            aria-label={t("nav.alternarTema")}
          >
            {theme === "dark" ? "☀" : "☾"}
          </button>
          {isAuthenticated() ? (
            <div className={styles.userInfo}>
              {user?.account?.plan && (
                <button
                  className={`${styles.tag} ${styles.planBadgeBtn} ${
                    user.account.plan === "ENTERPRISE" ? styles.secure :
                    user.account.plan === "PRO"        ? styles.info   : styles.tagFree
                  }`}
                  onClick={() => setShowPlans(true)}
                  title={t("nav.verPlanos")}
                >
                  {user.account.plan}
                </button>
              )}
              {user?.dailyLimit != null && user?.remainingScans != null && (
                <span className={styles.scanQuota} title={t("nav.scansRestantes")}>
                  {user.remainingScans}/{user.dailyLimit}
                </span>
              )}
              <span className={`${styles.tag} ${user?.role === "OWNER" ? styles.secure : styles.info}`}>{user?.role}</span>
              <span className={styles.userName}>{user?.name}</span>
              <button className={`${styles.btn} ${styles.btnGhost}`} onClick={logout}>{t("nav.sair")}</button>
            </div>
          ) : (
            <button className={`${styles.btn} ${styles.btnScan}`} onClick={() => setView("login")}>{t("login.entrar")}</button>
          )}
        </div>
      </header>

      <main className={styles.main}>
        {view === "home" && (
          <HomePage
            url={url}
            setUrl={setUrl}
            scanLoading={scanLoading}
            onScan={handleScan}
            authed={isAuthenticated()}
            onLogin={() => setView("login")}
          />
        )}
        {!isAuthenticated() && view === "scan" && <GuestBanner onLogin={() => setView("login")} refreshKey={guestRefreshKey} />}
        {isAuthenticated() && view === "scan" && <AvisoRespostasFeedback />}
        {view === "admin" && canViewAdmin && <AdminPanel onUpgrade={() => setShowPlans(true)} />}
        {view === "schedules" && isAuthenticated() && (canSchedules
          ? <SchedulesPage />
          : <PagePlanLocked
              titulo={t("trava.agendamentos")}
              descricao={t("trava.agendamentosDesc")}
              onUpgrade={() => setShowPlans(true)} />)}
        {view === "domains" && isAuthenticated() && (canDomains
          ? <DomainsPage />
          : <PagePlanLocked
              titulo={t("trava.dominios")}
              descricao={t("trava.dominiosDesc")}
              onUpgrade={() => setShowPlans(true)} />)}
        {view === "changes" && isAuthenticated() && (canChanges
          ? <ChangesPage />
          : <PagePlanLocked
              titulo={t("trava.historico")}
              descricao={t("trava.historicoDesc")}
              onUpgrade={() => setShowPlans(true)} />)}
        {view === "settings" && isAuthenticated() && <SettingsPage />}

        {view === "scan" && (
          <>
            {(!r || scanLoading) && searchPanel}

            {ownership && <OwnershipCard state={ownership} onDismiss={() => setOwnership(null)} />}

            {r && !scanLoading && (
              <div key={`${r.url}-${r.activeMode}-${r.score?.score}`} className={styles.dashboard}>

                {/* ── Left Nav ── */}
                  <nav className={styles.sidebarNav}>
                    <div className={styles.sidebarTarget}>
                      <div
                        className={styles.sidebarTargetScore}
                        style={{ color: riskVar(risk) }}
                      >
                        {r.score?.score}<span className={styles.sidebarTargetScoreMax}>/100</span>
                      </div>
                      <div className={styles.sidebarTargetMeta}>
                        <div className={`${styles.sidebarTargetRisk} ${riskColor(risk)}`}>{risk}</div>
                        {ehNivelImpacto(r.impact) && <div><ImpactTag level={r.impact} /></div>}
                        <div className={styles.sidebarTargetUrl}>
                          {badgeHost}
                          {badgePath !== "/" && <span style={{ color: "var(--accent)" }}>{badgePath}</span>}
                        </div>
                      </div>
                    </div>
                    <div className={styles.sidebarNavGroup}>{t("grupo.visaoGeral")}</div>
                    <SidebarNavItem icon="⚠" title="Issues"
                      color={issueColor}
                      metric={issueCount === 0 ? "✓" : issueCount}
                      label={issueCount === 0 ? "SECURE" : (r.score?.issues?.[0]?.severity ?? "FOUND")}
                      active={openModule === "issues"}
                      degraded={modDegradado("issues")}
                      onClick={() => selectModule("issues")}/>

                    <div className={styles.sidebarNavGroup}>{t("grupo.httpHeaders")}</div>
                    <SidebarNavItem icon="⬡" title="Security Headers"
                      color={headerColor}
                      metric={missingH + weakH === 0 ? "✓" : missingH + weakH}
                      label={missingH + weakH === 0 ? "SECURE" : missingH > 2 ? "CRITICAL" : "MEDIUM"}
                      active={openModule === "headers"}
                      locked={modGated("headers")}
                      degraded={modDegradado("headers")}
                      onClick={() => selectModule("headers")}/>
                    <SidebarNavItem icon="⬟" title="Transport Security"
                      color={tlsColor}
                      metric={r.sslInfo?.valid ? (r.sslInfo.daysRemaining ?? "?") + "d" : "✗"}
                      label={!r.sslInfo?.valid ? t("selo.certInvalido") : r.tlsDetails?.weakProtocol ? t("selo.protocoloFraco") : "SECURE"}
                      active={openModule === "transport"}
                      degraded={modDegradado("transport")}
                      onClick={() => selectModule("transport")}/>
                    <SidebarNavItem icon="⚙" title="HTTP Methods"
                      color={httpColor}
                      metric={dangerMethods.length === 0 ? "✓" : dangerMethods.length}
                      label={dangerMethods.length === 0 ? "SECURE" : "DANGEROUS"}
                      active={openModule === "http"}
                      locked={modGated("http")}
                      degraded={modDegradado("http")}
                      onClick={() => selectModule("http")}/>
                    <SidebarNavItem icon="↪" title="Open Redirect"
                      color={redirectColor}
                      metric={redirectVuln.length === 0 ? "✓" : redirectVuln.length}
                      label={redirectVuln.length === 0 ? "SECURE" : "VULNERABLE"}
                      active={openModule === "redirect"}
                      locked={modGated("redirect")}
                      degraded={modDegradado("redirect")}
                      onClick={() => selectModule("redirect")}/>
                    <SidebarNavItem icon="◫" title="Directory Listing"
                      color={dirColor}
                      metric={dirExposed.length === 0 ? "✓" : dirExposed.length}
                      label={dirExposed.length === 0 ? "SECURE" : "EXPOSED"}
                      active={openModule === "dirlist"}
                      locked={modGated("dirlist")}
                      degraded={modDegradado("dirlist")}
                      onClick={() => selectModule("dirlist")}/>

                    <div className={styles.sidebarNavGroup}>{t("grupo.dns")}</div>
                    <SidebarNavItem icon="◉" title="Reconnaissance"
                      color={reconColor}
                      metric={reconIndisponivel ? "—"
                        : dns ? `${[dns.spfPresent, dns.dmarcPresent, dns.caaPresent].filter(Boolean).length}/3` : "—"}
                      label={reconIndisponivel ? t("selo.naoVerificado")
                        : dns?.emailSpoofingRisk ? `SPOOFING: ${dns.emailSpoofingRisk}` : "UNKNOWN"}
                      active={openModule === "recon"}
                      locked={modGated("recon")}
                      degraded={modDegradado("recon")}
                      onClick={() => selectModule("recon")}/>
                    <SidebarNavItem icon="◑" title="Cert Transparency"
                      color={certColor}
                      metric={ct ? ct.totalCertificates : "—"}
                      label={!ct ? "N/A" : ct.unexpectedIssuer ? t("selo.issuerAlerta") : ct.wildcardDetected ? "WILDCARD" : "INFO"}
                      active={openModule === "cert"}
                      degraded={modDegradado("cert")}
                      onClick={() => selectModule("cert")}/>
                    <SidebarNavItem icon="◎" title="Subdomain Takeover"
                      color={takeoverColor}
                      metric={takeoverVuln.length === 0 ? "✓" : takeoverVuln.length}
                      label={takeoverVuln.length === 0 ? "SECURE" : "VULNERABLE"}
                      active={openModule === "takeover"}
                      locked={modGated("takeover")}
                      degraded={modDegradado("takeover")}
                      onClick={() => selectModule("takeover")}/>

                    <div className={styles.sidebarNavGroup}>{t("grupo.aplicacao")}</div>
                    <SidebarNavItem icon="⟨⟩" title="Technology"
                      color="var(--info)"
                      metric={techFirst}
                      label="DETECTED"
                      active={openModule === "tech"}
                      degraded={modDegradado("tech")}
                      onClick={() => selectModule("tech")}/>
                    <SidebarNavItem icon="☰" title="Cookie Security"
                      color={cookieColor}
                      metric={cookieCount === 0 ? "✓" : cookieCount}
                      label={cookieCount === 0 ? "SECURE" : t("selo.issuesEncontradas")}
                      active={openModule === "cookies"}
                      locked={modGated("cookies")}
                      degraded={modDegradado("cookies")}
                      onClick={() => selectModule("cookies")}/>
                    <SidebarNavItem icon="◈" title="API Docs"
                      color={apiDocsColor}
                      metric={apiDocsCount === 0 ? "✓" : apiDocsCount}
                      label={apiDocsCount === 0 ? "SECURE" : "EXPOSED"}
                      active={openModule === "apidocs"}
                      locked={modGated("apidocs")}
                      degraded={modDegradado("apidocs")}
                      onClick={() => selectModule("apidocs")}/>
                    <SidebarNavItem icon="◈" title="GraphQL"
                      color={gqlColor}
                      metric={gqlFindings.length === 0 ? "✓" : gqlFindings.length}
                      label={gqlFindings.length === 0 ? "SECURE" : gqlFindings.some(f => f.playgroundExposed) ? "PLAYGROUND" : "INTROSPECTION"}
                      active={openModule === "graphql"}
                      locked={modGated("graphql")}
                      degraded={modDegradado("graphql")}
                      onClick={() => selectModule("graphql")}/>
                    <SidebarNavItem icon="◈" title="JWT Security"
                      color={jwtColor}
                      metric={jwtFindings.length === 0 ? "✓" : jwtFindings.length}
                      label={jwtFindings.length === 0 ? "SECURE" : jwtFindings.some(f => f.severity === "CRITICAL") ? "CRITICAL" : t("selo.issuesEncontradas")}
                      active={openModule === "jwt"}
                      locked={modGated("jwt")}
                      degraded={modDegradado("jwt")}
                      onClick={() => selectModule("jwt")}/>
                    <SidebarNavItem icon="◈" title="Path Traversal"
                      color={ptColor}
                      metric={!injectionProbed ? "–" : ptFindings.length === 0 ? "✓" : ptFindings.length}
                      label={!injectionProbed ? "N/A" : ptFindings.length === 0 ? "SECURE" : "VULNERABLE"}
                      active={openModule === "traversal"}
                      locked={modGated("traversal")}
                      degraded={modDegradado("traversal")}
                      onClick={() => selectModule("traversal")}/>
                    <SidebarNavItem icon="◈" title="SSRF"
                      color={ssrfColor}
                      metric={!injectionProbed ? "–" : ssrfFindings.length === 0 ? "✓" : ssrfFindings.length}
                      label={!injectionProbed ? "N/A" : ssrfFindings.length === 0 ? "SECURE" : "VULNERABLE"}
                      active={openModule === "ssrf"}
                      locked={modGated("ssrf")}
                      degraded={modDegradado("ssrf")}
                      onClick={() => selectModule("ssrf")}/>
                    <SidebarNavItem icon="◈" title="CRLF Injection"
                      color={crlfColor}
                      metric={crlfFindings.length === 0 ? "✓" : crlfFindings.length}
                      label={crlfFindings.length === 0 ? "SECURE" : "VULNERABLE"}
                      active={openModule === "crlf"}
                      locked={modGated("crlf")}
                      degraded={modDegradado("crlf")}
                      onClick={() => selectModule("crlf")}/>
                    <SidebarNavItem icon="◈" title="Source Map/Debug"
                      color={smColor}
                      metric={smFindings.length === 0 ? "✓" : smFindings.length}
                      label={smFindings.length === 0 ? "SECURE" : smFindings.some(f => f.severity === "HIGH") ? "HIGH" : "MEDIUM"}
                      active={openModule === "sourcemap"}
                      locked={modGated("sourcemap")}
                      degraded={modDegradado("sourcemap")}
                      onClick={() => selectModule("sourcemap")}/>
                    <SidebarNavItem icon="◈" title="Host Header"
                      color={hhColor}
                      metric={hhFindings.length === 0 ? "✓" : hhFindings.length}
                      label={hhFindings.length === 0 ? "SECURE" : "VULNERABLE"}
                      active={openModule === "hostheader"}
                      locked={modGated("hostheader")}
                      degraded={modDegradado("hostheader")}
                      onClick={() => selectModule("hostheader")}/>
                    <SidebarNavItem icon="◈" title="CVE Correlation"
                      color={cveColor}
                      metric={cveCount === 0 ? "✓" : cveCount}
                      label={cveCount === 0 ? "SECURE" : maxCvss >= 9 ? "CRITICAL" : maxCvss >= 7 ? "HIGH" : maxCvss >= 4 ? "MEDIUM" : "LOW"}
                      active={openModule === "cve"}
                      locked={modGated("cve")}
                      degraded={modDegradado("cve")}
                      onClick={() => selectModule("cve")}/>

                    {/* ── Compliance ── */}
                    {canCompliance && r.compliance && (<>
                      <div className={styles.sidebarNavGroup}>{t("grupo.compliance")}</div>
                      <SidebarNavItem icon="⊕" title="LGPD / ISO 27001"
                        color={
                          r.compliance.riskLevel === "COMPLIANT" ? "var(--secure)" :
                          r.compliance.riskLevel === "LOW"       ? "var(--info)"   :
                          r.compliance.riskLevel === "MEDIUM"    ? "var(--warning)":
                          "var(--critical)"
                        }
                        metric={`${r.compliance.overallScore}%`}
                        label={r.compliance.riskLevel}
                        active={openModule === "compliance"}
                        locked={modGated("compliance")}
                        degraded={modDegradado("compliance")}
                        onClick={() => selectModule("compliance")}/>
                    </>)}

                    {changeCount > 0 && canChanges && (<>
                      <div className={styles.sidebarNavGroup}>{t("grupo.monitoramento")}</div>
                      <SidebarNavItem icon="△" title="Changes"
                        color={changesColor}
                        metric={changeCount}
                        label={changesColor === "var(--critical)" ? "DEGRADED" : "CHANGED"}
                        active={openModule === "changes"}
                        locked={modGated("changes")}
                        degraded={modDegradado("changes")}
                        onClick={() => selectModule("changes")}/>
                    </>)}

                    <div className={styles.sidebarNavGroup}>{t("grupo.active")}</div>
                    <SidebarNavItem icon="▣" title="Active Checks"
                      color={r.activeMode ? "var(--info)" : "var(--accent)"}
                      metric={!r.activeMode ? "🔒" : r.wafDetectionResult?.detected ? "WAF" : `${r.openPorts?.length ?? 0}p`}
                      label={!r.activeMode ? "PASSIVE" : r.wafDetectionResult?.detected ? t("selo.wafDetectado") : "ACTIVE"}
                      active={openModule === "active"}
                      locked={modGated("active")}
                      /* Em passivo o próprio item já diz PASSIVE com 🔒, que informa mais
                         que "não verificado" — explica o motivo. O ⚠ fica para o
                         ativo, onde só aparece se a sonda de fato falhou. */
                      degraded={r.activeMode && modDegradado("active")}
                      onClick={() => selectModule("active")}/>

                  </nav>

                  <ModuleInfoModal moduleKey={openModuleInfo} onClose={() => setOpenModuleInfo(null)} />

                  {/* ── Right: Overview + Content ── */}
                  <div className={styles.dashboardRight}>

                    <div className={styles.scanPanelInline}>{searchPanel}</div>

                    {/* O laudo foi gerado em outro idioma: avisa em vez de fingir que
                        acompanhou a troca, e oferece o único conserto real, que é
                        refazer o scan. Ver o comentário do LanguagePicker. */}
                    {/* `r.lang` é a verdade — o idioma que o Backend usou de fato.
                        `resultLang` cobre o resultado que veio de uma versão do
                        Backend sem o carimbo, e some quando essa versão sair do ar. */}
                    <AvisoIdiomaDoLaudo
                      langDoLaudo={r.lang ?? resultLang}
                      onRefazer={() => void iniciarScan(r.finalUrl ?? r.url ?? url)}
                    />

                    <div className={styles.row}>
                      <Card>
                        <div className={styles.overviewCard}>
                          <ScoreGauge score={r.score?.score ?? 0} risk={risk ?? "CRITICAL"} />
                          <div className={styles.overviewMeta}>
                            <div className={`${styles.riskBadge} ${riskColor(risk)}`}>{risk}</div>
                            <KV label="URL"            value={r.finalUrl ?? r.url} />
                            <KV label="HTTP"           value={r.httpStatus} />
                            <KV label="HTTPS REDIRECT" value={boolIcon(r.redirectsToHttps)} />
                            <KV label="ACTIVE MODE"    value={boolIcon(r.activeMode)} />
                            <KV label="SERVER EXPOSED" value={boolIcon(!r.serverVersionExposed, t("selo.limpo"), t("selo.exposto"))} />
                            <div className={styles.badgePreview}>
                              <img src={badgeUrl} alt="security badge" className={styles.badgeImg} />
                            </div>
                          </div>
                        </div>
                      </Card>
                      <Card title={t("resultado.breakdown")}>
                        {r.detailsLocked ? <LockedGhost onUpgrade={() => setShowPlans(true)} /> : (
                        <div className={styles.notesList}>
                          {(r.score?.notes ?? []).map((n, i) => (
                            <div key={i} className={`${styles.noteRow} ${n.includes("-") ? styles.noteMinus : styles.noteOk}`}>
                              <span>{n.includes("-") ? "▼" : "◈"}</span>{n}
                            </div>
                          ))}
                        </div>
                        )}
                      </Card>
                      {/* Terceira coluna empilhada: a distribuição é curta e sempre
                          sobrava espaço embaixo dela — é ali que o rótulo cabe sem
                          esticar a linha. */}
                      <div className={styles.rowStack}>
                        <Card title={t("resultado.distribuicao")} className={styles.sevDistCard}>
                          <div className={styles.sevDist}>
                            {(["CRITICAL","HIGH","MEDIUM","LOW"] as const).map(sev => {
                              const count = (r.score?.issues ?? []).filter(i => (i.severity ?? "").toUpperCase() === sev).length;
                              const total = r.score?.issues?.length ?? 0;
                              const pct   = total > 0 ? Math.round((count / total) * 100) : 0;
                              const color = sev === "CRITICAL" ? "var(--critical)" : sev === "HIGH" ? "var(--high)" : sev === "MEDIUM" ? "var(--warning)" : "var(--low)";
                              return (
                                <div key={sev} className={styles.sevDistRow}>
                                  <span className={styles.sevDistLabel} style={{ color }}>{sev}</span>
                                  <div className={styles.sevDistBar}>
                                    <div className={styles.sevDistFill} style={{ width: `${pct}%`, background: color }} />
                                  </div>
                                  <span className={styles.sevDistCount} style={{ color: count > 0 ? color : "var(--text-muted)" }}>{count}</span>
                                </div>
                              );
                            })}
                            <div className={styles.sevDistTotal}>
                              <span>{t("resultado.issuesTotais", r.score?.issues?.length ?? 0)}</span>
                              <span>{t("resultado.issuesGraves", (r.score?.issues ?? []).filter(i => ["CRITICAL","HIGH"].includes((i.severity ?? "").toUpperCase())).length)}</span>
                            </div>
                          </div>
                        </Card>
                        {(ehNivelImpacto(r.impact) || r.impactUndetermined) && (
                          <Card title={t("impacto.titulo")}>
                            <ImpactPanel
                              level={r.impact}
                              signals={r.impactSignals}
                              indicators={r.impactIndicators}
                              undetermined={r.impactUndetermined}
                              httpStatus={r.httpStatus}
                              managedPlatform={r.managedPlatform}
                              suggestedPaths={r.suggestedPaths}
                              onScan={(alvo) => void iniciarScan(alvo)}
                              locked={!!r.detailsLocked}
                              onUpgrade={() => setShowPlans(true)}
                              onOpenModule={selectModule}
                            />
                          </Card>
                        )}
                      </div>
                    </div>

                    {badgeHost && canHistory && <ScoreHistoryChart host={badgeHost} path={badgePath} />}

                    <div className={styles.sidebarContent} ref={moduleContentRef}>

                    {!openModule && (
                      <div className={styles.sidebarEmpty}>{t("resultado.selecioneModulo")}</div>
                    )}

                    {openModule === "issues" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": issueColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>⚠</span>
                          <span className={styles.sidebarContentTitleText}>Issues</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("issues")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                          {isAuthenticated() && (
                            <button className={styles.moduleInfoTrigger} onClick={() => setFeedbackTarget({ host: badgeHost, scanId: lastScanId, module: null, findingLabel: null })} title={t("resultado.contestarTitulo")}>{t("resultado.contestar")}</button>
                          )}
                        </div>
                        {issueCount
                          ? <div className={styles.issuesList}>{r.score.issues.map((i, idx) => <IssueItem key={`${i.id}-${idx}`} issue={i} locked={r.detailsLocked} onUpgrade={() => setShowPlans(true)} onContest={isAuthenticated() ? (label) => setFeedbackTarget({ host: badgeHost, scanId: lastScanId, module: null, findingLabel: label }) : undefined} />)}</div>
                          : <div className={styles.empty}>{t("resultado.semIssues")}</div>}
                      </>
                    )}

                    {r.detailsLocked && openModule && openModule !== "issues" && !FREE_MODULES.includes(openModule) ? (
                      <ModuleLocked onUpgrade={() => setShowPlans(true)} />
                    ) : (
                    <>
                    {openModule === "headers" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": headerColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>⬡</span>
                          <span className={styles.sidebarContentTitleText}>Security Headers</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("headers")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <HeaderCardsPanel headers={r.headers ?? {}} host={r.analyzedHost ?? (r.finalUrl ?? r.url ?? "").replace(/^https?:\/\//, "").split("/")[0]} related={r.relatedHostHeaders} managedPlatform={r.managedPlatform} />
                      </>
                    )}

                    {openModule === "transport" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": tlsColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>⬟</span>
                          <span className={styles.sidebarContentTitleText}>Transport Security</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("transport")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <TransportCardsPanel r={r} />
                      </>
                    )}

                    {openModule === "tech" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": "var(--info)" } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>⟨⟩</span>
                          <span className={styles.sidebarContentTitleText}>Technology Fingerprint</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("tech")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <TechCardsPanel tf={tf} />
                      </>
                    )}

                    {openModule === "compliance" && canCompliance && r.compliance && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color":
                          r.compliance.riskLevel === "COMPLIANT" ? "var(--secure)" :
                          r.compliance.riskLevel === "LOW"       ? "var(--info)" :
                          r.compliance.riskLevel === "MEDIUM"    ? "var(--warning)" : "var(--critical)"
                        } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>⊕</span>
                          <span className={styles.sidebarContentTitleText}>LGPD / ISO 27001:2022</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("compliance")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <CompliancePanel compliance={r.compliance} />
                      </>
                    )}

                    {openModule === "changes" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": changesColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>△</span>
                          <span className={styles.sidebarContentTitleText}>Changes Since Last Scan</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("changes")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <div className={styles.changesList}>
                          {(r.changes ?? []).map((c, i) => (
                            <div key={i} className={`${styles.changeRow} ${styles["change" + c.changeType]}`}>
                              <div className={styles.changeHeader}>
                                <span className={`${styles.changeType} ${styles["ct" + c.changeType]}`}>{c.changeType}</span>
                                <Tag label={c.severity} cls={sevColor(c.severity)} />
                                <span className={styles.changeCategory}>{c.category}</span>
                                <span className={styles.changeField}>{c.field}</span>
                              </div>
                              <div className={styles.changeDesc}>{c.description}</div>
                              {c.oldValue && c.newValue && (
                                <div className={styles.changeDiff}>
                                  <span className={styles.changeDiffOld}>{c.oldValue}</span>
                                  <span className={styles.changeDiffArrow}>→</span>
                                  <span className={styles.changeDiffNew}>{c.newValue}</span>
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      </>
                    )}

                    {openModule === "cookies" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": cookieColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>☰</span>
                          <span className={styles.sidebarContentTitleText}>Cookie Security</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("cookies")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <CookieCardsPanel cookies={r.cookieIssues ?? []} />
                      </>
                    )}

                    {openModule === "http" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": httpColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>⚙</span>
                          <span className={styles.sidebarContentTitleText}>HTTP Methods</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("http")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("http", t("vazio.httpMethods"))}
                          items={(r.dangerousHttpMethods ?? []).map((m: any, i: number) => ({
                            id: `${m.method}-${i}`, title: m.method, subtitle: `HTTP ${m.statusCode}`,
                            severity: m.severity, summary: m.risk,
                            details: [{ label: "STATUS", value: `HTTP ${m.statusCode}` }, { label: t("col.risco"), value: m.risk }],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "redirect" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": redirectColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>↪</span>
                          <span className={styles.sidebarContentTitleText}>Open Redirect</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("redirect")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("redirect", t("vazio.openRedirect"))}
                          items={redirectVuln.map((f: any, i: number) => ({
                            id: `redirect-${i}`, title: `?${f.parameter}=`, severity: "HIGH",
                            summary: t("achado.redirecionaPara", f.redirectedTo),
                            details: [{ label: t("col.parametro"), value: `?${f.parameter}=` }, { label: t("col.destino"), value: f.redirectedTo }],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "dirlist" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": dirColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◫</span>
                          <span className={styles.sidebarContentTitleText}>Directory Listing</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("dirlist")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("dirlist", t("vazio.directoryListing"))}
                          items={dirExposed.map((f: any, i: number) => ({
                            id: `dir-${i}`, title: f.path, severity: f.severity,
                            summary: t("achado.dirListExposta"),
                            details: [{ label: "PATH", value: f.path }, { label: t("col.evidencia"), value: f.evidence }],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "recon" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": reconColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◉</span>
                          <span className={styles.sidebarContentTitleText}>Reconnaissance</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("recon")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <DnsCardsPanel r={r} />
                      </>
                    )}

                    {openModule === "cve" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": cveColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>CVE Correlation</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("cve")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <CveCardsPanel cves={r.cveFindings ?? []} emptyMsg={vazioDe("cve", t("card.cve.vazio"))} />
                      </>
                    )}

                    {openModule === "apidocs" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": apiDocsColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>API Docs Exposure</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("apidocs")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("apidocs", t("vazio.apiDocs"))}
                          items={(r?.apiDocsExposure ?? []).map((f: any, i: number) => ({
                            id: `apidoc-${i}`, title: f.path, severity: f.severity,
                            extraTags: [{ label: f.type, color: "var(--info)" }],
                            summary: f.description,
                            details: [{ label: "PATH", value: f.path }, { label: t("col.tipo"), value: f.type }, ...(f.evidence ? [{ label: t("col.evidencia"), value: f.evidence }] : [])],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "graphql" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": gqlColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>GraphQL Introspection</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("graphql")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("graphql", t("vazio.graphql"))}
                          items={gqlFindings.map((f: any, i: number) => ({
                            id: `gql-${i}`, title: f.endpoint, severity: f.severity,
                            extraTags: [
                              ...(f.playgroundExposed ? [{ label: "PLAYGROUND", color: "var(--critical)" }] : []),
                              ...(f.introspectionEnabled ? [{ label: "INTROSPECTION", color: "var(--warning)" }] : []),
                            ],
                            summary: f.typeCount > 0 ? t("achado.tiposExpostos", f.typeCount) : t("col.endpointGraphql"),
                            details: [
                              { label: "ENDPOINT", value: f.endpoint },
                              ...(f.typeCount > 0 ? [{ label: t("col.tipos"), value: `${f.typeCount}` }] : []),
                              ...(f.evidence ? [{ label: t("col.evidencia"), value: f.evidence }] : []),
                            ],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "jwt" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": jwtColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>JWT Security</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("jwt")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={t("vazio.jwt")}
                          items={jwtFindings.map((jwt: any, i: number) => ({
                            id: `jwt-${i}`, title: jwt.source, severity: jwt.severity,
                            summary: (jwt.issues ?? []).join(" · "),
                            details: [
                              { label: "ALG", value: jwt.algorithm },
                              { label: "EXP", value: !jwt.hasExpiry ? "MISSING" : jwt.expired ? "EXPIRED" : t("selo.presente") },
                              { label: "ISS", value: jwt.hasIssuer ? "✓" : t("selo.ausente") },
                              { label: "AUD", value: jwt.hasAudience ? "✓" : t("selo.ausente") },
                              ...(jwt.evidence ? [{ label: t("col.evidencia"), value: jwt.evidence }] : []),
                            ],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "traversal" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": ptColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>Path Traversal / LFI</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("traversal")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDeInjecao("traversal", t("vazio.pathTraversal"))}
                          items={ptFindings.map((pt: any, i: number) => ({
                            id: `pt-${i}`, title: `?${pt.parameter}=`, severity: "CRITICAL",
                            summary: t("achado.arquivoAlvo", pt.target),
                            details: [
                              { label: t("col.parametro"), value: `?${pt.parameter}=` },
                              { label: t("col.alvo"), value: pt.target },
                              { label: "PAYLOAD", value: pt.payload },
                              ...(pt.evidence ? [{ label: t("col.evidencia"), value: pt.evidence }] : []),
                            ],
                          }))}
                        />
                      </>
                    )}

                                      {openModule === "ssrf" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": ssrfColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>SSRF</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("ssrf")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDeInjecao("ssrf", t("vazio.ssrf"))}
                          items={ssrfFindings.map((f: any, i: number) => ({
                            id: `ssrf-${i}`, title: `param: ${f.parameter}`, severity: "CRITICAL",
                            summary: t("achado.indicador", f.indicator),
                            details: [
                              { label: t("col.parametro"), value: f.parameter },
                              { label: t("col.indicador"), value: f.indicator },
                              { label: "PAYLOAD", value: f.payload },
                              ...(f.evidence ? [{ label: t("col.evidencia"), value: f.evidence }] : []),
                            ],
                          }))}
                        />
                      </>
                    )}
                    {openModule === "crlf" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": "var(--high)" } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◈</span>
                          <span className={styles.sidebarContentTitleText}>CRLF Injection</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("crlf")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("crlf", t("vazio.crlf"))}
                          items={crlfFindings.map((f: any, i: number) => ({
                            id: `crlf-${i}`, title: `param: ${f.parameter}`, severity: "HIGH",
                            subtitle: t("achado.tipo", f.injectionType),
                            details: [
                              { label: t("col.parametro"), value: f.parameter },
                              { label: t("col.tipo"), value: f.injectionType },
                              { label: "PAYLOAD", value: f.payload },
                              ...(f.evidence ? [{ label: t("col.evidencia"), value: f.evidence }] : []),
                            ],
                          }))}
                        />
                      </>
                    )}
                  {openModule === "sourcemap" && (
                    <>
                      <div className={styles.sidebarContentTitle} style={{ "--mc-color": smColor } as React.CSSProperties}>
                        <span className={styles.sidebarContentIcon}>◈</span>
                        <span className={styles.sidebarContentTitleText}>Source Map / Debug</span>
                        <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("sourcemap")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                      </div>
                      <FindingCardsPanel
                        emptyMsg={vazioDe("sourcemap", t("vazio.sourceMap"))}
                        items={smFindings.map((f: any, i: number) => ({
                          id: `sm-${i}`, title: `[${f.type}]`, severity: f.severity,
                          summary: f.url,
                          details: [
                            { label: t("col.tipo"), value: f.type },
                            { label: "URL", value: f.url },
                            ...(f.evidence ? [{ label: t("col.evidencia"), value: f.evidence }] : []),
                          ],
                        }))}
                      />
                    </>
                  )}
                  {openModule === "hostheader" && (
                    <>
                      <div className={styles.sidebarContentTitle} style={{ "--mc-color": hhColor } as React.CSSProperties}>
                        <span className={styles.sidebarContentIcon}>◈</span>
                        <span className={styles.sidebarContentTitleText}>Host Header Injection</span>
                        <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("hostheader")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                      </div>
                      <FindingCardsPanel
                        emptyMsg={vazioDe("hostheader", t("vazio.hostHeader"))}
                        items={hhFindings.map((f: any, i: number) => ({
                          id: `hh-${i}`, title: f.injectedHeader, severity: "HIGH",
                          summary: t("achado.refletidoEm", f.reflectionPoint),
                          details: [
                            { label: "HEADER", value: f.injectedHeader },
                            { label: t("col.refletidoEm"), value: f.reflectionPoint },
                            { label: t("col.valorInjetado"), value: f.injectedValue },
                            ...(f.evidence ? [{ label: t("col.evidencia"), value: f.evidence }] : []),
                          ],
                        }))}
                      />
                    </>
                  )}
                  {openModule === "cert" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": certColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◑</span>
                          <span className={styles.sidebarContentTitleText}>Certificate Transparency</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("cert")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        {ct ? (
                          <>
                            {/* Stats as interactive cards */}
                            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 8, marginTop: 8, marginBottom: 12 }}>
                              {[
                                { label: t("ct.certificados"), value: ct.totalCertificates, color: "var(--info)", icon: "◑", detail: t("ct.detTotal") },
                                { label: t("ct.subdominiosHistoricos"), value: ct.uniqueSubdomains, color: ct.uniqueSubdomains > 20 ? "var(--warning)" : "var(--info)", icon: "◎", detail: t("ct.detSubdominios") },
                                { label: "Wildcard", value: ct.wildcardDetected ? t("selo.sim") : t("selo.nao"), color: ct.wildcardDetected ? "var(--warning)" : "var(--secure)", icon: ct.wildcardDetected ? "⚠" : "✓", detail: ct.wildcardDetected ? t("ct.detWildcardSim") : t("ct.detWildcardNao") },
                                { label: t("ct.emitidoRecente"), value: ct.recentlyIssued ? t("selo.sim") : "—", color: ct.recentlyIssued ? "var(--warning)" : "var(--secure)", icon: ct.recentlyIssued ? "⚠" : "✓", detail: ct.recentlyIssued ? t("ct.detRecenteSim") : t("ct.detRecenteNao") },
                              ].map((stat, i) => (
                                <div key={i} style={{ background: "var(--surface)", border: `1px solid var(--border)`, borderLeft: `3px solid ${stat.color}`, borderRadius: "var(--radius)", padding: "10px 12px" }}>
                                  <div style={{ fontFamily: "var(--mono)", fontSize: 18, color: stat.color, fontWeight: 700 }}>{stat.value}</div>
                                  <div style={{ fontSize: 9, color: "var(--text-muted)", fontFamily: "var(--mono)", marginTop: 3, letterSpacing: ".3px" }}>{stat.label.toUpperCase()}</div>
                                  <p style={{ fontSize: 9, color: "var(--text-dim)", margin: "6px 0 0", lineHeight: 1.5 }}>{stat.detail}</p>
                                </div>
                              ))}
                            </div>
                            {ct.unexpectedIssuer && (
                              <div className={styles.ctAlert}>{t("ct.issuerNaoAutorizado")} {ct.unexpectedIssuers.map((iss, i) => <Tag key={i} label={iss} cls={styles.critical} />)}</div>
                            )}
                            {ct.issuers?.length > 0 && (
                              <Section title={`Issuers [${ct.issuers.length}]`} defaultOpen={true}>
                                <div className={styles.ctTagList}>{ct.issuers.map((iss, i) => <Tag key={i} label={iss} cls={styles.info} />)}</div>
                              </Section>
                            )}
                            {ct.wildcardDomains?.length > 0 && (
                              <Section title={`Wildcards [${ct.wildcardDomains.length}]`} defaultOpen={false}>
                                <div className={styles.ctTagList}>
                                  {ct.wildcardDomains.map((w, i) => (
                                    <div key={i} className={styles.findingRow}><div className={styles.findingPath}><code>{w}</code><Tag label="WILDCARD" cls={styles.warning} /></div></div>
                                  ))}
                                </div>
                              </Section>
                            )}
                            {ct.recentCerts?.length > 0 && (
                              <Section title={t("ct.certificadosRecentes", ct.recentCerts.length)} defaultOpen={false}>
                                <table className={styles.table}>
                                  <thead><tr><th>{t("ct.commonName")}</th><th>Issuer</th><th>{t("ct.validoDe")}</th><th>{t("ct.validoAte")}</th></tr></thead>
                                  <tbody>
                                    {ct.recentCerts.map((c, i) => (
                                      <tr key={i}>
                                        <td><code className={styles.code}>{c.commonName}{c.wildcard && <Tag label="WC" cls={styles.warning} />}</code></td>
                                        <td className={styles.muted}>{c.issuer}</td>
                                        <td className={styles.muted}>{c.notBefore}</td>
                                        <td className={(c.notAfter < new Date().toISOString().split("T")[0]) ? styles.bad : styles.ok}>{c.notAfter}</td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </Section>
                            )}
                            {ct.discoveredSubdomains?.length > 0 && (
                              <Section title={`${t("ct.subdominiosHistoricos")} [${ct.discoveredSubdomains.length}]`} defaultOpen={false}>
                                <div className={styles.ctSubdomainGrid}>{ct.discoveredSubdomains.map((s, i) => <code key={i} className={styles.ctSubdomain}>{s}</code>)}</div>
                              </Section>
                            )}
                          </>
                        ) : <div className={styles.empty}>{t("resultado.naoAnalisado")}</div>}
                      </>
                    )}

                    {openModule === "takeover" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": takeoverColor } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>◎</span>
                          <span className={styles.sidebarContentTitleText}>Subdomain Takeover</span>
                        
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("takeover")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <FindingCardsPanel
                          emptyMsg={vazioDe("takeover", t("vazio.takeover"))}
                          cols={1}
                          items={(r.subdomainTakeover ?? []).map((tk: any, i: number) => ({
                            id: `takeover-${i}`, title: tk.subdomain, severity: tk.severity,
                            extraTags: [{ label: tk.status, color: tk.status === "VULNERABLE" ? "var(--critical)" : "var(--warning)" }],
                            summary: `${tk.vulnerability} — via ${tk.service}`,
                            details: [
                              { label: t("col.subdominio"), value: tk.subdomain },
                              { label: "STATUS", value: tk.status },
                              { label: t("col.servico"), value: tk.service },
                              { label: "CNAME →", value: tk.cnameTarget },
                              { label: t("col.vulnerabilidade"), value: tk.vulnerability },
                              ...(tk.evidence ? [{ label: t("col.evidencia"), value: tk.evidence }] : []),
                            ],
                          }))}
                        />
                      </>
                    )}

                    {openModule === "active" && (
                      <>
                        <div className={styles.sidebarContentTitle} style={{ "--mc-color": "var(--info)" } as React.CSSProperties}>
                          <span className={styles.sidebarContentIcon}>▣</span>
                          <span className={styles.sidebarContentTitleText}>Active Checks</span>
                          <button className={styles.moduleInfoTrigger} onClick={() => setOpenModuleInfo("active")} title={t("resultado.saibaMaisTitulo")}>{t("resultado.saibaMais")}</button>
                        </div>
                        <ActiveChecksPanel r={r} onShowPlans={() => setShowPlans(true)}
                          canActiveScan={canActiveScan}
                          onVerifyOwnership={() => setOwnership({ message: "", host: badgeHost, token: null, passiveResult: null, accountFlow: true })}
                        />
                      </>
                    )}
                    </>
                    )}

                    </div>
                  </div>
              </div>
            )}
          </>
        )}
      </main>
    </div>
  );}
