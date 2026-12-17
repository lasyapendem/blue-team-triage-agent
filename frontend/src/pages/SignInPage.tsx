import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  BellRing,
  Cpu,
  Database,
  Eye,
  EyeOff,
  FileLock2,
  Loader2,
  Lock,
  Mail,
  ShieldCheck,
  Sparkles,
  User,
} from "lucide-react";
import { api } from "../services/api";
import type { AuthSession } from "../types/api";

interface SignInPageProps {
  onSignIn: (session: AuthSession) => void;
}

export function SignInPage({ onSignIn }: SignInPageProps) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [hasUsers, setHasUsers] = useState<boolean | null>(null);

  const [fullName, setFullName] = useState("");
  const [role, setRole] = useState<"Incident Manager" | "Viewer">("Incident Manager");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api
      .getAuthStatus()
      .then((res) => {
        if (cancelled) return;
        setHasUsers(res.has_users);
        if (!res.has_users) {
          setMode("register");
        }
      })
      .catch(() => {
        if (!cancelled) setHasUsers(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const switchMode = (next: "login" | "register") => {
    setError(null);
    setMode(next);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes("@")) {
      setError("Please enter a valid work email address.");
      return;
    }

    if (mode === "register") {
      if (password.trim().length < 6) {
        setError("Password must be at least 6 characters.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passwords do not match.");
        return;
      }
    } else if (!password) {
      setError("Please enter your password.");
      return;
    }

    setSubmitting(true);
    try {
      const resp =
        mode === "register"
          ? await api.registerAccount({
              email: trimmedEmail,
              full_name: fullName.trim() || trimmedEmail.split("@")[0],
              password,
              role: hasUsers === false ? "Incident Manager" : role,
            })
          : await api.loginAccount({ email: trimmedEmail, password });
      onSignIn({ access_token: resp.access_token, user: resp.user });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="grid min-h-screen bg-[#F7F8FA] text-slate-900 lg:grid-cols-12">
      {/* Left Side — Visual Architecture Design Panel */}
      <aside className="relative hidden flex-col justify-between overflow-hidden border-r border-slate-300 bg-gradient-to-br from-slate-100 via-zinc-100 to-emerald-50/70 p-10 lg:col-span-6 lg:flex xl:col-span-7">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-50"
          style={{
            backgroundImage: "radial-gradient(#cbd5e1 1.25px, transparent 1.25px)",
            backgroundSize: "22px 22px",
          }}
        />

        <div className="relative z-10 flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-slate-300 bg-white text-slate-800 shadow-sm">
            <Activity className="h-5 w-5" />
          </div>
          <div>
            <p className="text-base font-bold tracking-tight text-slate-950">Blue Team Triage</p>
            <p className="text-xs font-medium text-slate-600">Signals → Clarity · Security Operations Console</p>
          </div>
        </div>

        <div className="relative z-10 my-8 max-w-xl space-y-6">
          <div className="space-y-3">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-white/90 px-3 py-1 text-xs font-semibold text-slate-700 shadow-sm">
              <Sparkles className="h-3.5 w-3.5 text-emerald-600" />
              Context-Aware Autonomous Triage
            </span>
            <h1 className="text-3xl font-bold leading-tight tracking-tight text-slate-950 xl:text-4xl">
              Stop waking engineers for expected cloud deployments.
            </h1>
            <p className="text-sm leading-relaxed text-slate-600">
              Correlate AWS GuardDuty, CloudTrail, WAF, and Inspector signals against live Bitbucket deploys and trusted
              office IPs—with local AI summaries and tamper-evident WORM compliance records.
            </p>
          </div>

          <div className="rounded-2xl border border-slate-300 bg-white/90 p-5 shadow-elevated backdrop-blur-sm">
            <div className="mb-3 flex items-center justify-between text-xs font-semibold text-slate-500">
              <span>LIVE DECISION PIPELINE</span>
              <span className="rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-[11px] text-emerald-700">
                PCI DSS Ready
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <BellRing className="h-4 w-4 text-slate-700" />
                <p className="mt-2 text-xs font-semibold text-slate-900">1. Signals In</p>
                <p className="mt-0.5 text-[11px] text-slate-500">ASFF & EventBridge</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <Database className="h-4 w-4 text-slate-700" />
                <p className="mt-2 text-xs font-semibold text-slate-900">2. Context</p>
                <p className="mt-0.5 text-[11px] text-slate-500">IPs & Bitbucket</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <Cpu className="h-4 w-4 text-emerald-700" />
                <p className="mt-2 text-xs font-semibold text-slate-900">3. Triage + AI</p>
                <p className="mt-0.5 text-[11px] text-slate-500">P1/P2/P3 · qwen2.5</p>
              </div>
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-3">
                <FileLock2 className="h-4 w-4 text-slate-700" />
                <p className="mt-2 text-xs font-semibold text-slate-900">4. WORM Audit</p>
                <p className="mt-0.5 text-[11px] text-slate-500">SHA-256 Sealed</p>
              </div>
            </div>
          </div>
        </div>

        <div className="relative z-10 flex flex-wrap items-center gap-3 text-xs font-medium text-slate-600">
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white/85 px-3 py-1.5 shadow-sm">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
            PBKDF2-SHA256 Auth
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white/85 px-3 py-1.5 shadow-sm">
            <FileLock2 className="h-3.5 w-3.5 text-slate-700" />
            SHA-256 Hash-Chained Ledger
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white/85 px-3 py-1.5 shadow-sm">
            <Cpu className="h-3.5 w-3.5 text-slate-700" />
            100% Local AI & Dry-Run Safe
          </span>
        </div>
      </aside>

      {/* Right Side — Database-Backed Sign-In & Registration Form */}
      <main className="flex flex-col items-center justify-center p-6 sm:p-10 lg:col-span-6 xl:col-span-5">
        <div className="animate-page-in w-full max-w-md space-y-6">
          <div className="flex items-center gap-2.5 lg:hidden">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-slate-300 bg-white text-slate-800 shadow-sm">
              <Activity className="h-4 w-4" />
            </div>
            <div>
              <p className="text-base font-bold text-slate-950">Blue Team Triage</p>
              <p className="text-xs text-slate-600">Signals → Clarity</p>
            </div>
          </div>

          <div className="rounded-2xl border border-slate-300 bg-white p-7 shadow-elevated sm:p-8">
            {/* Mode Switcher */}
            <div role="tablist" aria-label="Authentication mode" className="grid grid-cols-2 gap-1 rounded-xl border border-slate-200 bg-slate-100 p-1">
              <button
                type="button"
                role="tab"
                aria-selected={mode === "login"}
                onClick={() => switchMode("login")}
                className={`rounded-lg py-1.5 text-xs font-semibold transition ${
                  mode === "login"
                    ? "border border-slate-300 bg-white text-slate-950 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "register"}
                onClick={() => switchMode("register")}
                className={`rounded-lg py-1.5 text-xs font-semibold transition ${
                  mode === "register"
                    ? "border border-slate-300 bg-white text-slate-950 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                Create Account
              </button>
            </div>

            <div className="mt-5 space-y-1">
              <h2 className="text-xl font-bold tracking-tight text-slate-950">
                {mode === "register" ? "Create Incident Manager Account" : "Sign in to Blue Team Console"}
              </h2>
              <p className="text-xs text-slate-600">
                {hasUsers === false && mode === "register"
                  ? "No accounts saved yet — register your login to store salted hashed credentials in SQLite."
                  : mode === "register"
                    ? "Credentials are salted and hashed with PBKDF2-SHA256 before saving to SQLite."
                    : "Credentials are verified against hashed passwords saved in SQLite."}
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="animate-dropdown-in mt-4 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-800"
              >
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="mt-5 space-y-4">
              {mode === "register" && (
                <div className="animate-dropdown-in">
                  <label htmlFor="signin-fullname" className="mb-1.5 block text-xs font-semibold text-slate-800">
                    Full Name
                  </label>
                  <div className="relative">
                    <User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                    <input
                      id="signin-fullname"
                      type="text"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Lasya"
                      className="w-full rounded-lg border border-slate-300 bg-slate-50/70 py-2.5 pl-9 pr-3.5 text-sm text-slate-900 placeholder-slate-400 transition focus:border-slate-500 focus:bg-white focus:outline-none"
                    />
                  </div>
                </div>
              )}

              <div>
                <label htmlFor="signin-email" className="mb-1.5 block text-xs font-semibold text-slate-800">
                  Work Email
                </label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    id="signin-email"
                    type="email"
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="lasya@company.com"
                    className="w-full rounded-lg border border-slate-300 bg-slate-50/70 py-2.5 pl-9 pr-3.5 text-sm text-slate-900 placeholder-slate-400 transition focus:border-slate-500 focus:bg-white focus:outline-none"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="signin-password" className="mb-1.5 block text-xs font-semibold text-slate-800">
                  Password
                </label>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                  <input
                    id="signin-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete={mode === "register" ? "new-password" : "current-password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === "register" ? "Minimum 6 characters" : "Enter your password"}
                    className="w-full rounded-lg border border-slate-300 bg-slate-50/70 py-2.5 pl-9 pr-10 text-sm text-slate-900 placeholder-slate-400 transition focus:border-slate-500 focus:bg-white focus:outline-none"
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((prev) => !prev)}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md p-1 text-slate-500 hover:bg-slate-200/70 hover:text-slate-800"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {mode === "register" && (
                <div className="animate-dropdown-in space-y-3">
                  <div>
                    <label htmlFor="signin-confirm" className="mb-1.5 block text-xs font-semibold text-slate-800">
                      Confirm Password
                    </label>
                    <div className="relative">
                      <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                      <input
                        id="signin-confirm"
                        type={showPassword ? "text" : "password"}
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="Re-enter password"
                        className="w-full rounded-lg border border-slate-300 bg-slate-50/70 py-2.5 pl-9 pr-3.5 text-sm text-slate-900 placeholder-slate-400 transition focus:border-slate-500 focus:bg-white focus:outline-none"
                      />
                    </div>
                  </div>

                  {hasUsers && (
                    <div>
                      <span className="mb-1.5 block text-xs font-semibold text-slate-800">Operator Role</span>
                      <div className="grid grid-cols-2 gap-2">
                        {(["Incident Manager", "Viewer"] as const).map((option) => (
                          <button
                            key={option}
                            type="button"
                            onClick={() => setRole(option)}
                            className={`rounded-lg border px-3 py-2 text-left text-xs transition ${
                              role === option
                                ? "border-slate-500 bg-slate-200/75 font-semibold text-slate-950"
                                : "border-slate-300 bg-slate-50/70 text-slate-700 hover:bg-slate-100"
                            }`}
                          >
                            <div>{option}</div>
                            <div className="mt-0.5 text-[10px] font-normal text-slate-500">
                              {option === "Incident Manager" ? "Full triage & Break-Glass" : "Read-only observer"}
                            </div>
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              <button type="submit" disabled={submitting} className="btn-tactile-primary w-full py-2.5 text-sm">
                {submitting ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {mode === "register" ? "Hashing & Saving..." : "Verifying Credentials..."}
                  </>
                ) : (
                  <>
                    {mode === "register" ? "Create Account & Sign In" : "Sign In"}
                    <ArrowRight className="h-4 w-4" />
                  </>
                )}
              </button>
            </form>
          </div>

          <p className="text-center text-xs text-slate-500">
            PBKDF2-SHA256 salted password storage · Zero plaintext passwords stored in SQLite.
          </p>
        </div>
      </main>
    </div>
  );
}
