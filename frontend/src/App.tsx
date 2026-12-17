import { useCallback, useEffect, useState } from "react";
import { PageSkeleton } from "./components/LoadingSkeleton";
import { DashboardLayout, type NavTab, type ViewMode } from "./layouts/DashboardLayout";
import { ActionsBreakGlassPage } from "./pages/ActionsBreakGlassPage";
import { ContextStorePage } from "./pages/ContextStorePage";
import { IncidentRegisterPage } from "./pages/IncidentRegisterPage";
import { SignInPage } from "./pages/SignInPage";
import { SimulatorPage } from "./pages/SimulatorPage";
import { TriageQueuePage } from "./pages/TriageQueuePage";
import { api, setAuthToken, setUnauthorizedHandler } from "./services/api";
import type {
  AlertDelivery,
  AssetOwner,
  AuthSession,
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

function scrollPageToTop() {
  try {
    window.scrollTo({ top: 0, left: 0, behavior: "auto" });
  } catch {
    window.scrollTo(0, 0);
  }
  document.documentElement.scrollTop = 0;
  document.body.scrollTop = 0;
}

export function App() {
  const [authSession, setAuthSession] = useState<AuthSession | null>(() => {
    try {
      // Remove any legacy non-DB cached email or tokenless pre-1.1 session
      localStorage.removeItem("blue_team_auth_email");
      const raw = localStorage.getItem(AUTH_SESSION_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<AuthSession>;
        if (parsed?.access_token && parsed?.user?.email) {
          setAuthToken(parsed.access_token);
          return parsed as AuthSession;
        }
        localStorage.removeItem(AUTH_SESSION_KEY);
      }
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

  const handleSignOut = useCallback(() => {
    setAuthToken(null);
    try {
      localStorage.removeItem(AUTH_SESSION_KEY);
    } catch {
      // ignore storage errors
    }
    setAuthSession(null);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(handleSignOut);
    return () => setUnauthorizedHandler(null);
  }, [handleSignOut]);

  useEffect(() => {
    if (!authSession) return;
    setAuthToken(authSession.access_token);
    let cancelled = false;
    api
      .getCurrentUser()
      .then((freshUser) => {
        if (cancelled) return;
        if (freshUser.role !== authSession.user.role || freshUser.full_name !== authSession.user.full_name) {
          const updated: AuthSession = { access_token: authSession.access_token, user: freshUser };
          try {
            localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(updated));
          } catch {
            // ignore storage errors
          }
          setAuthSession(updated);
        }
        void refreshAll();
      })
      .catch(() => {
        if (!cancelled) handleSignOut();
      });
    return () => {
      cancelled = true;
    };
  }, [authSession?.access_token, refreshAll, handleSignOut]);

  const handleSignIn = (session: AuthSession) => {
    setAuthToken(session.access_token);
    try {
      localStorage.setItem(AUTH_SESSION_KEY, JSON.stringify(session));
    } catch {
      // ignore storage errors
    }
    setHasLoadedOnce(false);
    setLoading(true);
    setAuthSession(session);
  };

  const isSignedIn = Boolean(authSession);

  useEffect(() => {
    scrollPageToTop();
  }, [activeTab, isSignedIn]);

  const handleSelectTab = (tab: NavTab) => {
    setActiveTab(tab);
    scrollPageToTop();
  };

  if (!authSession) {
    return <SignInPage onSignIn={handleSignIn} />;
  }

  const authUser = authSession.user;
  const p1Count = findings.filter((f) => f.triage_result?.severity_score === "P1").length;

  return (
    <DashboardLayout
      activeTab={activeTab}
      onSelectTab={handleSelectTab}
      viewMode={viewMode}
      onChangeViewMode={setViewMode}
      health={health}
      p1Count={p1Count}
      loading={loading}
      onRefresh={() => void refreshAll()}
      userEmail={authUser.email}
      userRole={authUser.role}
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
              userRole={authUser.role}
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
              currentUserName={authUser.full_name}
              currentUserEmail={authUser.email}
              userRole={authUser.role}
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
              userRole={authUser.role}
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
