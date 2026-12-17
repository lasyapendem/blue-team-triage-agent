import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";

const MOCK_RESPONSES: Record<string, unknown> = {
  "/api/health": {
    status: "ok",
    app_name: "Blue Team Security Triage Agent",
    database_connected: true,
    database_backend: "sqlite",
    ollama_base_url: "http://localhost:11434",
    ollama_configured_model: "qwen2.5:7b",
    ollama_available: true,
    alert_dry_run: true,
    alert_cooldown_minutes: 15,
    p3_digest_schedule_enabled: true,
    p3_digest_interval_minutes: 1440,
    sse_clients_connected: 1,
    rag_enabled: true,
    rag_indexed_count: 5,
    embedding_model_name: "sentence-transformers/all-MiniLM-L6-v2",
    rbac_enforced: true,
    break_glass_live_enabled: false,
    aws_live_configured: false,
  },
  "/api/findings": [
    {
      id: 1,
      finding_uid: "fnd-demo-001",
      external_finding_id: "eb-001",
      source_detector: "eventbridge",
      ingest_channel: "eventbridge",
      rule_or_type: "deploy_key_outside_pipeline",
      raw_severity_label: "HIGH",
      raw_severity_score: 80,
      title: "Deploy key AKIAIOSFODNN7EXAMPLE used outside Bitbucket pipeline",
      description: "Unauthorized ECS deploy outside CI/CD schedule.",
      account_id: "123456789012",
      region: "us-east-1",
      resource_type: "AwsIamAccessKey",
      resource_id: "arn:aws:iam::123456789012:user/bitbucket-deploy-bot",
      service_name: "payout-service",
      source_ip: "203.0.113.77",
      actor: "bitbucket-deploy-bot",
      access_key_id: "AKIAIOSFODNN7EXAMPLE",
      is_simulated: true,
      triage_status: "triaged",
      observed_at: "2026-12-10T10:00:00Z",
      created_at: "2026-12-10T10:00:00Z",
      triage_result: {
        id: 1,
        finding_id: 1,
        severity_score: "P1",
        matched_rule: "deploy_key_outside_pipeline",
        scoring_reason: "Deploy credential used outside Bitbucket schedule from untrusted IP.",
        ip_status: "untrusted_ip",
        deploy_status: "no_active_deploy",
        is_pci_scope: true,
        enrichment: {},
        recommended_channel: "phone_page",
        recommended_break_glass: "disable_key",
        plain_english_summary: "Critical P1 finding on payout-service from untrusted IP 203.0.113.77.",
        recommended_next_steps: ["Disable key immediately", "Verify CloudTrail history"],
        model_name: "qwen2.5:7b",
        generation_mode: "ollama",
        created_at: "2026-12-10T10:00:01Z",
      },
    },
  ],
  "/api/context/known-ips": [],
  "/api/context/asset-owners": [],
  "/api/context/deploy-windows": [],
  "/api/actions/alerts": [],
  "/api/actions/break-glass/playbooks": [
    {
      playbook_id: "disable_key",
      title: "Disable Compromised IAM Key",
      ssm_document: "BlueTeam-DisableIamAccessKey",
      description: "Disable compromised key via SSM Automation.",
      rollback: "Issue replacement key via Secrets Manager.",
    },
  ],
  "/api/actions/break-glass/history": [],
  "/api/register": [
    {
      id: 1,
      incident_uid: "inc-20261210-001",
      finding_id: 1,
      event_kind: "triage_recorded",
      severity_score: "P1",
      source_detector: "eventbridge",
      summary: "Deploy key used outside Bitbucket pipeline",
      prev_hash: "0000000000000000",
      record_hash: "abcdef1234567890",
      worm_exported: true,
      worm_uri: "file:///tmp/register/inc-001.json",
      created_at: "2026-12-10T10:00:01Z",
    },
    {
      id: 2,
      incident_uid: "inc-20261210-002",
      finding_id: 1,
      event_kind: "triage_recorded",
      severity_score: "P3",
      source_detector: "eventbridge",
      summary: "Bitbucket pipeline expected deploy",
      prev_hash: "abcdef1234567890",
      record_hash: "1122334455667788",
      worm_exported: true,
      worm_uri: "file:///tmp/register/inc-002.json",
      created_at: "2026-12-10T10:05:01Z",
    },
  ],
  "/api/register/verify": {
    valid: true,
    total_entries: 2,
    broken_incident_uid: null,
  },
  "/api/auth/status": { has_users: true, total_users: 1 },
  "/api/rag/similar/fnd-demo-001?top_k=3": [
    {
      doc_id: "HIST-BT-001",
      title: "Compromised Bitbucket CI/CD Deploy Key Used Outside Pipeline Window",
      severity_score: "P1",
      matched_rule: "deploy_key_outside_pipeline",
      service_name: "payout-service",
      root_cause: "Key invoked ECS from unknown IP.",
      verified_fix: "Disable key via Break-Glass and migrate to OIDC.",
      source_kind: "historical_runbook",
      similarity_score: 0.89,
      finding_uid: null,
      verified: true,
    },
  ],
  "/api/simulate/scenarios": [
    {
      key: "deploy_key_outside_pipeline",
      title: "1. Deploy Key Used Outside Bitbucket Pipeline (P1)",
      detector: "EventBridge + CloudTrail",
      description: "Simulated key leak test",
      expected_severity: "P1",
    },
  ],
};

describe("Blue Team Security Triage Minimal UI", () => {
  beforeEach(() => {
    localStorage.clear();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === "/api/auth/login") {
          const body = JSON.parse(String(init?.body ?? "{}")) as { email?: string; password?: string };
          if (body.email === "lasya@blueteam.local" && body.password === "BlueTeam@2026") {
            return {
              ok: true,
              status: 200,
              json: async () => ({
                access_token: "test.jwt.token",
                token_type: "bearer",
                user: {
                  id: 1,
                  email: "lasya@blueteam.local",
                  full_name: "Lasya",
                  role: "Incident Manager",
                  created_at: "2026-12-10T10:00:00Z",
                },
                message: "Signed in successfully.",
              }),
            } as Response;
          }
          return {
            ok: false,
            status: 401,
            json: async () => ({ detail: "Invalid email or password." }),
          } as Response;
        }
        if (url === "/api/auth/me" || url.startsWith("/api/auth/verify")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              id: 1,
              email: "lasya@blueteam.local",
              full_name: "Lasya",
              role: "Incident Manager",
              created_at: "2026-12-10T10:00:00Z",
            }),
          } as Response;
        }
        // Protected routes must carry the Bearer JWT token once signed in
        if (url !== "/api/auth/status" && url !== "/api/health") {
          const headers = (init?.headers ?? {}) as Record<string, string>;
          expect(headers.Authorization).toBe("Bearer test.jwt.token");
        }
        const data = MOCK_RESPONSES[url] ?? [];
        return {
          ok: true,
          status: 200,
          json: async () => data,
        } as Response;
      }),
    );
  });

  it("validates Sign-In page, signs in, opens Settings & incident popup, tests What-If, Pagination & Sign-Out", async () => {
    render(<App />);

    // Split-screen Sign-In renders initially and settles /api/auth/status
    await waitFor(() => {
      expect(screen.getByText(/Sign in to Blue Team Console/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Stop waking engineers for expected cloud deployments\./i)).toBeInTheDocument();

    // Empty submit shows validation message
    fireEvent.click(screen.getByRole("button", { name: /^Sign In$/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/valid work email/i);

    // Wrong password must fail against backend verification
    fireEvent.change(screen.getByLabelText(/Work Email/i), { target: { value: "lasya@blueteam.local" } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: "WrongPass" } });
    fireEvent.click(screen.getByRole("button", { name: /^Sign In$/i }));
    await waitFor(() => {
      expect(screen.getByRole("alert")).toHaveTextContent(/Invalid email or password\./i);
    });

    // Valid registered credentials succeed
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: "BlueTeam@2026" } });
    fireEvent.click(screen.getByRole("button", { name: /^Sign In$/i }));

    // Initial skeleton shows after sign in before fetch resolves
    await waitFor(() => {
      expect(
        screen.getByText(/A deployment key was used outside normal release hours from an unfamiliar location\./i),
      ).toBeInTheDocument();
    });
    expect(screen.queryByLabelText("Loading indicator")).not.toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Bottom-left Settings opens System Settings & Runtime modal with Ollama qwen2.5:7b details
    fireEvent.click(screen.getByRole("button", { name: /Settings/i }));
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: /Settings/i })).toBeInTheDocument();
    });
    expect(screen.getByText("qwen2.5:7b")).toBeInTheDocument();
    expect(screen.getByText("SQLite WAL Connected")).toBeInTheDocument();
    expect(screen.getByText("JWT HS256 · Incident Manager")).toBeInTheDocument();
    expect(screen.getByText("15 min dedup")).toBeInTheDocument();
    expect(screen.getByText("Scheduled (1440m)")).toBeInTheDocument();
    expect(screen.getByText("ChromaDB · 5 docs")).toBeInTheDocument();
    // Settings modal locks background scroll and unlocks cleanly on close
    expect(document.body.style.overflow).toBe("hidden");
    fireEvent.click(screen.getByRole("button", { name: /Close settings/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.body.style.overflow).toBe("");

    // Clicking the incident row opens the investigation modal popup
    fireEvent.click(
      screen.getByText(/A deployment key was used outside normal release hours from an unfamiliar location\./i),
    );
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: /Incident Investigation Details/i })).toBeInTheDocument();
    });
    expect(screen.getByText(/Critical P1 finding on payout-service from untrusted IP 203\.0\.113\.77\./i)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText("HIST-BT-001")).toBeInTheDocument();
    });
    expect(screen.getByText("89% match")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export PDF/i })).toBeInTheDocument();

    // Interactive What-If Sandbox switches deploy_key_outside_pipeline P1 -> P3 when BOTH deploy & IP are active
    const deployCheckbox = screen.getByLabelText(/Bitbucket Deploy Active/i);
    const ipCheckbox = screen.getByLabelText(/Trusted Office \/ Runner IP/i);
    fireEvent.click(deployCheckbox);
    fireEvent.click(ipCheckbox);
    expect(screen.getByText("expected_deploy_activity")).toBeInTheDocument();

    // Switch to Engineer View
    fireEvent.click(screen.getByRole("button", { name: /Engineer View/i }));
    expect(screen.getByText("AWS Telemetry & Rule Proof")).toBeInTheDocument();

    // Close popup modal cleanly
    fireEvent.click(screen.getByRole("button", { name: /Close incident dialog/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Open Incident Register & test Tamper Preview + real verify
    (globalThis.scrollTo as ReturnType<typeof vi.fn>).mockClear();
    fireEvent.click(screen.getAllByRole("button", { name: /Incident Register/i })[0]);
    await waitFor(() => {
      expect(screen.getByText("inc-20261210-001")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /Export Audit PDF/i })).toBeInTheDocument();
    expect(globalThis.scrollTo).toHaveBeenCalledWith({ top: 0, left: 0, behavior: "auto" });

    fireEvent.click(screen.getByRole("button", { name: /Test Tamper Detection \(Preview\)/i }));
    expect(screen.getByText(/Simulated 1-Character Tamper Test/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Verify Hash-Chain Integrity/i }));
    await waitFor(() => {
      expect(screen.getByText(/SHA-256 Hash Chain VALID across all 2 immutable entries/i)).toBeInTheDocument();
    });

    // Pagination renders on Triage Queue
    expect(screen.getByText(/Page 1 of 1/i)).toBeInTheDocument();

    // Open Alerting & Break-Glass and test animated dropdown listbox + scroll lock
    fireEvent.click(screen.getAllByRole("button", { name: /Alerting & Break-Glass/i })[0]);
    const dropdownTrigger = screen.getByRole("button", { name: /Target Security Finding/i });
    fireEvent.click(dropdownTrigger);
    expect(screen.getByRole("listbox")).toBeInTheDocument();
    expect(document.body.style.overflow).toBe("hidden");

    // Sign out cleanly returns to Sign-In screen
    fireEvent.click(screen.getByRole("button", { name: /Sign out/i }));
    expect(screen.getByText(/Sign in to Blue Team Console/i)).toBeInTheDocument();
  });
});
