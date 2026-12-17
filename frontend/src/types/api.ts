export interface HealthResponse {
  status: string;
  app_name: string;
  database_connected: boolean;
  database_backend?: string;
  ollama_base_url: string;
  ollama_configured_model: string;
  ollama_available: boolean;
  alert_dry_run: boolean;
  alert_cooldown_minutes?: number;
  p3_digest_schedule_enabled?: boolean;
  p3_digest_interval_minutes?: number;
  sse_clients_connected?: number;
  rag_enabled?: boolean;
  rag_indexed_count?: number;
  embedding_model_name?: string;
  rbac_enforced?: boolean;
  break_glass_live_enabled: boolean;
  aws_live_configured: boolean;
}

export interface KnownIp {
  id: number;
  cidr_or_ip: string;
  label: string;
  category: string;
  trusted: boolean;
  notes: string | null;
  created_at: string;
}

export interface AssetOwner {
  id: number;
  resource_pattern: string;
  service_name: string;
  owner_team: string;
  owner_name: string;
  oncall_phone: string | null;
  slack_channel: string | null;
  is_pci_scope: boolean;
  created_at: string;
}

export interface DeployWindow {
  id: number;
  repository_slug: string;
  service_name: string;
  pipeline_uuid: string;
  build_number: number | null;
  state: string;
  actor_name: string | null;
  branch: string | null;
  runner_ip: string | null;
  started_at: string;
  ended_at: string | null;
  created_at: string;
}

export interface TriageResult {
  id: number;
  finding_id: number;
  severity_score: "P1" | "P2" | "P3";
  matched_rule: string;
  scoring_reason: string;
  ip_status: "trusted_known_ip" | "untrusted_ip" | "no_ip_present";
  deploy_status: "active_deploy" | "no_active_deploy";
  is_pci_scope: boolean;
  enrichment: Record<string, unknown>;
  recommended_channel: string;
  recommended_break_glass: string | null;
  plain_english_summary: string;
  recommended_next_steps: string[];
  model_name: string;
  generation_mode: string;
  digested_at?: string | null;
  created_at: string;
}

export interface AsyncIngestAccepted {
  status: string;
  queued: number;
  finding_uids: string[];
  message: string;
}

export interface RagMatch {
  doc_id: string;
  title: string;
  severity_score: "P1" | "P2" | "P3" | string;
  matched_rule: string;
  service_name: string;
  root_cause: string;
  verified_fix: string;
  source_kind: string;
  similarity_score: number;
  finding_uid?: string | null;
  verified: boolean;
}

export interface SecurityFinding {
  id: number;
  finding_uid: string;
  external_finding_id: string;
  source_detector: string;
  ingest_channel: string;
  rule_or_type: string;
  raw_severity_label: string;
  raw_severity_score: number | null;
  title: string;
  description: string;
  account_id: string | null;
  region: string | null;
  resource_type: string | null;
  resource_id: string | null;
  service_name: string | null;
  source_ip: string | null;
  actor: string | null;
  access_key_id: string | null;
  is_simulated: boolean;
  triage_status: string;
  observed_at: string;
  created_at: string;
  triage_result: TriageResult | null;
}

export interface AlertDelivery {
  id: number;
  finding_id: number | null;
  channel: string;
  severity_score: string;
  recipient: string;
  status: string;
  dedup_key?: string | null;
  message_preview: string;
  provider_response: string | null;
  created_at: string;
}

export interface BreakGlassPlaybook {
  playbook_id: string;
  title: string;
  ssm_document: string;
  description: string;
  rollback: string;
}

export interface BreakGlassAction {
  id: number;
  action_uid: string;
  finding_id: number;
  playbook_id: string;
  target_resource: string;
  approved_by: string;
  approval_reason: string;
  execution_mode: string;
  status: string;
  ssm_command_payload: Record<string, unknown>;
  outcome_detail: string;
  created_at: string;
}

export interface IncidentRegisterEntry {
  id: number;
  incident_uid: string;
  finding_id: number;
  event_kind: string;
  severity_score: string;
  source_detector: string;
  summary: string;
  prev_hash: string;
  record_hash: string;
  worm_exported: boolean;
  worm_uri: string | null;
  created_at: string;
}

export interface RegisterVerifyResult {
  valid: boolean;
  total_entries: number;
  broken_incident_uid: string | null;
}

export interface SimulatorScenario {
  key: string;
  title: string;
  detector: string;
  description: string;
  expected_severity: "P1" | "P2" | "P3";
}

export interface AuthUser {
  id: number;
  email: string;
  full_name: string;
  role: string;
  created_at: string;
}

export interface AuthLoginResponse {
  access_token: string;
  token_type: string;
  user: AuthUser;
  message: string;
}

export interface AuthSession {
  access_token: string;
  user: AuthUser;
}

export interface AuthStatusResponse {
  has_users: boolean;
  total_users: number;
}
