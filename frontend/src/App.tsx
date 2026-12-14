import { useCallback, useEffect, useState } from "react";
import { PageSkeleton } from "./components/LoadingSkeleton";
import { DashboardLayout, type NavTab, type ViewMode } from "./layouts/DashboardLayout";
import { ActionsBreakGlassPage } from "./pages/ActionsBreakGlassPage";
import { ContextStorePage } from "./pages/ContextStorePage";
import { IncidentRegisterPage } from "./pages/IncidentRegisterPage";
import { SignInPage } from "./pages/SignInPage";
import { SimulatorPage } from "./pages/SimulatorPage";
import { TriageQueuePage } from "./pages/TriageQueuePage";
import { api } from "./services/api";
import type {
  AlertDelivery,
  AssetOwner,
  AuthUser,
  BreakGlassAction,
  BreakGlassPlaybook,
  DeployWindow,
  HealthResponse,
  IncidentRegisterEntry,
  KnownIp,
  RegisterVerifyResult,
  SecurityFinding,
  SimulatorScenario,
} from "./types/api";

const AUTH_SESSION_KEY = "blue_team_auth_session";

export function App() {
  const [authUser, setAuthUser] = useState<AuthUser | null>(() => {
    try {
      // Remove any legacy non-DB cached email
      localStorage.removeItem("blue_team_auth_email");
      const raw = localStorage.getItem(AUTH_SESSION_KEY);
      if (raw) return JSON.parse(raw) as AuthUser;
    } catch {
      // ignore malformed storage
    }
    return null;
  });

  const [activeTab, setActiveTab] = useState<NavTab>("triage");
  const [viewMode, setViewMode] = useState<ViewMode>("human");
  const [loading, setLoading] = useState<boolean>(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [findings, setFindings] = useState<SecurityFinding[]>([]);
  const [knownIps, setKnownIps] = useState<KnownIp[]>([]);
  const [assetOwners, setAssetOwners] = useState<AssetOwner[]>([]);
  const [deployWindows, setDeployWindows] = useState<DeployWindow[]>([]);
  const [alerts, setAlerts] = useState<AlertDelivery[]>([]);
  const [playbooks, setPlaybooks] = useState<BreakGlassPlaybook[]>([]);
  const [breakGlassHistory, setBreakGlassHistory] = useState<BreakGlassAction[]>([]);
  const [registerEntries, setRegisterEntries] = useState<IncidentRegisterEntry[]>([]);
  const [verifyResult, setVerifyResult] = useState<RegisterVerifyResult | null>(null);
  const [scenarios, setScenarios] = useState<SimulatorScenario[]>([]);

  const [bgTargetFindingUid, setBgTargetFindingUid] = useState<string | null>(null);
  const [bgTargetPlaybookId, setBgTargetPlaybookId] = useState<string | null>(null);

  const refreshAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [h, f, ips, owners, deploys, al, pbs, bgh, reg, sc] = await Promise.all([
        api.getHealth(),
        api.getFindings(),
        api.getKnownIps(),
        api.getAssetOwners(),
        api.getDeployWindows(),
        api.getAlerts(),
        api.getBreakGlassPlaybooks(),
        api.getBreakGlassHistory(),
        api.getRegister(),
        api.getSimulatorScenarios(),
      ]);
      setHealth(h);
      setFindings(f);
      setKnownIps(ips);
      setAssetOwners(owners);
      setDeployWindows(deploys);
      setAlerts(al);
      setPlaybooks(pbs);
      setBreakGlassHistory(bgh);
      setRegisterEntries(reg);
      setScenarios(sc);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach Blue Team backend");
    } finally {
      setLoading(false);
      setHasLoadedOnce(true);
    }
  }, []);

  useEffect(() => {
    if (!authUser) return;
    let cancelled = false;
    api
      .verifyAuthUser(authUser.email)
      .then(() => {
        if (!cancelled) void refreshAll();
      })
      .catch(() => {
        if (!cancelled) handleSignOut();
      });
    return () => {
      cancelled = true;
    };
  }, [authUser, refreshAll]);

  const handleSignIn = (user: AuthUser) => {
    try {
      localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(user));
    } catch {
      // ignore storage errors
    }
    setHasLoadedOnce(false);
    setLoading(true);
    setAuthUser(user);
  };

  const handleSignOut = () => {
    try {
      localStorage.removeItem(AUTH_SESSION_KEY);
    } catch {
      // ignore storage errors
    }
    setAuthUser(null);
  };

  if (!authUser) {
    return <SignInPage onSignIn={handleSignIn} />;
  }

  const p1Count = findings.filter((f) => f.triage_result?.severity_score === "P1").length;

  return (
    <DashboardLayout
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      viewMode={viewMode}
      onChangeViewMode={setViewMode}
      health={health}
      p1Count={p1Count}
      loading={loading}
      onRefresh={() => void refreshAll()}
      userEmail={authUser.email}
      onSignOut={handleSignOut}
    >
      {error && (
        <div className="mb-4 rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm text-rose-800">
          Backend notice: {error}
        </div>
      )}

      {!hasLoadedOnce && loading ? (
        <PageSkeleton tab={activeTab} />
      ) : (
        <>
          {activeTab === "triage" && (
            <TriageQueuePage
              findings={findings}
              viewMode={viewMode}
              onGoToSimulator={() => setActiveTab("simulator")}
              onJumpToBreakGlass={(uid, playbook) => {
                setBgTargetFindingUid(uid);
                setBgTargetPlaybookId(playbook);
                setActiveTab("actions");
              }}
            />
          )}

          {activeTab === "context" && (
            <ContextStorePage
              knownIps={knownIps}
              assetOwners={assetOwners}
              deployWindows={deployWindows}
              onSeedDefaults={async () => {
                await api.seedContextDefaults();
                await refreshAll();
              }}
              onAddIp={async (payload) => {
                await api.addKnownIp(payload);
                await refreshAll();
              }}
              onDeleteIp={async (id) => {
                await api.deleteKnownIp(id);
                await refreshAll();
              }}
              onAddOwner={async (payload) => {
                await api.addAssetOwner(payload);
                await refreshAll();
              }}
              onDeleteOwner={async (id) => {
                await api.deleteAssetOwner(id);
                await refreshAll();
              }}
              onSimulateDeploy={async (payload) => {
                await api.triggerBitbucketWebhook(payload);
                await refreshAll();
              }}
            />
          )}

          {activeTab === "actions" && (
            <ActionsBreakGlassPage
              findings={findings}
              alerts={alerts}
              playbooks={playbooks}
              breakGlassHistory={breakGlassHistory}
              preselectedFindingUid={bgTargetFindingUid}
              preselectedPlaybookId={bgTargetPlaybookId}
              viewMode={viewMode}
              onExecuteBreakGlass={async (payload) => {
                await api.executeBreakGlass(payload);
                await refreshAll();
              }}
              onSendSlackDigest={async () => {
                await api.sendP3SlackDigest();
                await refreshAll();
              }}
            />
          )}

          {activeTab === "register" && (
            <IncidentRegisterPage
              entries={registerEntries}
              verifyResult={verifyResult}
              viewMode={viewMode}
              onVerifyChain={async () => {
                const res = await api.verifyRegister();
                setVerifyResult(res);
              }}
            />
          )}

          {activeTab === "simulator" && (
            <SimulatorPage
              scenarios={scenarios}
              viewMode={viewMode}
              onRunScenario={async (key) => {
                const finding = await api.runScenario(key);
                await refreshAll();
                return finding;
              }}
              onRunAllScenarios={async () => {
                const list = await api.runAllScenarios();
                await refreshAll();
                return list;
              }}
              onOpenTriageQueue={() => setActiveTab("triage")}
            />
          )}
        </>
      )}
    </DashboardLayout>
  );
}

export default App;
