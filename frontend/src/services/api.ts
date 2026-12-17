import type {
  AlertDelivery,
  AssetOwner,
  AsyncIngestAccepted,
  AuthLoginResponse,
  AuthStatusResponse,
  AuthUser,
  BreakGlassAction,
  BreakGlassPlaybook,
  DeployWindow,
  HealthResponse,
  IncidentRegisterEntry,
  KnownIp,
  RagMatch,
  RegisterVerifyResult,
  SecurityFinding,
  SimulatorScenario,
} from "../types/api";

const BASE = "/api";

let authToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setAuthToken(token: string | null) {
  authToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };
  if (authToken && !headers.Authorization) {
    headers.Authorization = `Bearer ${authToken}`;
  }

  const resp = await fetch(`${BASE}${path}`, {
    ...init,
    headers,
  });
  if (!resp.ok) {
    if (resp.status === 401 && !path.startsWith("/auth/login") && !path.startsWith("/auth/register")) {
      unauthorizedHandler?.();
    }
    let detail = `HTTP ${resp.status}`;
    try {
      const data = (await resp.json()) as { detail?: string };
      if (data?.detail) detail = data.detail;
    } catch {
      // ignore non-json errors
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

async function downloadFile(path: string, fallbackFilename: string): Promise<void> {
  const headers: Record<string, string> = {};
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
  }
  const resp = await fetch(`${BASE}${path}`, { headers });
  if (!resp.ok) {
    if (resp.status === 401) {
      unauthorizedHandler?.();
    }
    throw new Error(`Export failed (HTTP ${resp.status})`);
  }
  const blob = await resp.blob();
  const disposition = resp.headers.get("Content-Disposition") ?? "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const filename = match?.[1] ?? fallbackFilename;
  const blobUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = blobUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(blobUrl);
}

export const api = {
  getHealth: () => request<HealthResponse>("/health"),

  // Findings & Triage
  getFindings: (severity?: string) =>
    request<SecurityFinding[]>(severity ? `/findings?severity=${encodeURIComponent(severity)}` : "/findings"),
  getFinding: (findingUid: string) => request<SecurityFinding>(`/findings/${encodeURIComponent(findingUid)}`),
  runTriage: (findingUid: string) =>
    request("/triage/run", {
      method: "POST",
      body: JSON.stringify({ finding_uid: findingUid }),
    }),
  ingestEventBridge: (payload: Record<string, unknown>, asyncMode = false) =>
    request<SecurityFinding | AsyncIngestAccepted>(
      asyncMode ? "/ingest/eventbridge?async_mode=true" : "/ingest/eventbridge",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  ingestAsff: (payload: Record<string, unknown>, asyncMode = false) =>
    request<SecurityFinding[] | AsyncIngestAccepted>(
      asyncMode ? "/ingest/asff?async_mode=true" : "/ingest/asff",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),

  // Context Store
  getKnownIps: () => request<KnownIp[]>("/context/known-ips"),
  addKnownIp: (payload: { cidr_or_ip: string; label: string; category: string; trusted: boolean; notes?: string }) =>
    request<KnownIp>("/context/known-ips", { method: "POST", body: JSON.stringify(payload) }),
  deleteKnownIp: (id: number) => request<{ deleted: number }>(`/context/known-ips/${id}`, { method: "DELETE" }),

  getAssetOwners: () => request<AssetOwner[]>("/context/asset-owners"),
  addAssetOwner: (payload: {
    resource_pattern: string;
    service_name: string;
    owner_team: string;
    owner_name: string;
    oncall_phone?: string;
    slack_channel?: string;
    is_pci_scope: boolean;
  }) => request<AssetOwner>("/context/asset-owners", { method: "POST", body: JSON.stringify(payload) }),
  deleteAssetOwner: (id: number) => request<{ deleted: number }>(`/context/asset-owners/${id}`, { method: "DELETE" }),

  getDeployWindows: () => request<DeployWindow[]>("/context/deploy-windows"),
  triggerBitbucketWebhook: (payload: Record<string, unknown>) =>
    request<DeployWindow>("/webhooks/bitbucket", { method: "POST", body: JSON.stringify(payload) }),
  seedContextDefaults: () =>
    request<{ known_ips_added: number; asset_owners_added: number; deploy_windows_added: number }>(
      "/context/seed-defaults",
      { method: "POST" },
    ),

  // Alerting & Break-Glass
  getAlerts: () => request<AlertDelivery[]>("/actions/alerts"),
  sendP3SlackDigest: () => request<AlertDelivery>("/actions/slack-digest", { method: "POST" }),
  getBreakGlassPlaybooks: () => request<BreakGlassPlaybook[]>("/actions/break-glass/playbooks"),
  getBreakGlassHistory: () => request<BreakGlassAction[]>("/actions/break-glass/history"),
  executeBreakGlass: (payload: {
    finding_uid: string;
    playbook_id: string;
    approved_by?: string;
    approval_reason: string;
    target_override?: string;
  }) =>
    request<BreakGlassAction>("/actions/break-glass/execute", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Incident Register (WORM)
  getRegister: () => request<IncidentRegisterEntry[]>("/register"),
  verifyRegister: () => request<RegisterVerifyResult>("/register/verify"),

  // Simulator
  getSimulatorScenarios: () => request<SimulatorScenario[]>("/simulate/scenarios"),
  runScenario: (scenarioKey: string) =>
    request<SecurityFinding>("/simulate/run", {
      method: "POST",
      body: JSON.stringify({ scenario_key: scenarioKey }),
    }),
  runAllScenarios: () => request<SecurityFinding[]>("/simulate/run-all", { method: "POST" }),

  // Authentication & RBAC
  getAuthStatus: () => request<AuthStatusResponse>("/auth/status"),
  registerAccount: (payload: {
    email: string;
    full_name: string;
    password: string;
    role?: "Incident Manager" | "Viewer";
  }) =>
    request<AuthLoginResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  loginAccount: (payload: { email: string; password: string }) =>
    request<AuthLoginResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getCurrentUser: () => request<AuthUser>("/auth/me"),
  verifyAuthUser: (email: string) => request<AuthUser>(`/auth/verify?email=${encodeURIComponent(email)}`),
  getUsers: () => request<AuthUser[]>("/auth/users"),
  updateUserRole: (userId: number, role: "Incident Manager" | "Viewer") =>
    request<AuthUser>(`/auth/users/${userId}/role`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    }),

  // RAG Past-Incident Memory
  getSimilarIncidents: (findingUid: string, topK = 3) =>
    request<RagMatch[]>(`/rag/similar/${encodeURIComponent(findingUid)}?top_k=${topK}`),
  seedRagMemory: () => request<{ enabled: boolean; indexed_documents: number }>("/rag/seed-defaults", { method: "POST" }),

  // Forensic & Compliance Report Exports
  downloadFindingReport: (findingUid: string, format: "pdf" | "md") =>
    downloadFile(
      `/reports/finding/${encodeURIComponent(findingUid)}?format=${format}`,
      `${findingUid}-report.${format}`,
    ),
  downloadComplianceReport: (format: "pdf" | "md") =>
    downloadFile(`/reports/compliance?format=${format}`, `blue-team-compliance-audit.${format}`),
};
