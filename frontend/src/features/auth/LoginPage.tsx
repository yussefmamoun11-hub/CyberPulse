import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../app/providers/AuthProvider";
import { ApiError } from "../../lib/api";

export function LoginPage() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to="/chat" replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSubmitting(true);

    try {
      await login(email.trim(), password);
      const from = (location.state as { from?: string } | null)?.from;
      navigate(from || "/chat", { replace: true });
    } catch (caught) {
      setError(
        caught instanceof ApiError
          ? caught.message
          : "Unable to sign in. Check the API connection and try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="grid min-h-screen bg-cyber-canvas text-slate-100 lg:grid-cols-[1.1fr_0.9fr]">
      <section className="relative hidden overflow-hidden border-r border-cyber-border p-12 lg:flex lg:flex-col lg:justify-between">
        <div className="absolute -left-24 top-1/4 size-96 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="relative flex items-center gap-3">
          <div className="grid size-11 place-items-center rounded-xl bg-cyan-400/10 text-2xl font-bold text-cyber-cyan">C</div>
          <span className="text-xl font-semibold">CyberPulse</span>
        </div>
        <div className="relative max-w-xl">
          <p className="mb-5 text-xs font-semibold uppercase tracking-[0.28em] text-cyber-cyan">
            Security intelligence platform
          </p>
          <h1 className="text-5xl font-semibold leading-tight">
            Understand exposure.
            <span className="block text-cyan-200">Act with evidence.</span>
          </h1>
          <p className="mt-6 max-w-lg leading-7 text-slate-400">
            Bring your assets, vulnerability intelligence and investigation
            workflows together in one workspace.
          </p>
        </div>
        <p className="relative text-xs text-slate-600">CyberPulse · Secure workspace</p>
      </section>

      <section className="flex items-center justify-center px-6 py-12">
        <form
          onSubmit={handleSubmit}
          className="w-full max-w-md rounded-3xl border border-cyber-border bg-cyber-panel p-8 shadow-2xl shadow-black/20"
        >
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-cyber-cyan">
            Welcome back
          </p>
          <h2 className="mt-3 text-3xl font-semibold">Sign in</h2>
          <p className="mt-2 text-sm text-cyber-muted">
            Use your CyberPulse account to continue.
          </p>

          {error && (
            <div className="mt-6 rounded-xl border border-rose-400/20 bg-rose-400/5 p-3 text-sm text-rose-200" role="alert">
              {error}
            </div>
          )}

          <label className="mt-7 block text-sm font-medium text-slate-300">
            Email
            <input
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              className="mt-2 w-full rounded-xl border border-cyber-border bg-cyber-canvas px-4 py-3 text-sm outline-none transition placeholder:text-slate-600 focus:border-cyber-cyan"
              placeholder="analyst@company.com"
            />
          </label>

          <label className="mt-5 block text-sm font-medium text-slate-300">
            Password
            <input
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="mt-2 w-full rounded-xl border border-cyber-border bg-cyber-canvas px-4 py-3 text-sm outline-none transition placeholder:text-slate-600 focus:border-cyber-cyan"
              placeholder="Enter your password"
            />
          </label>

          <button
            type="submit"
            disabled={submitting || !email.trim() || !password}
            className="mt-7 flex w-full items-center justify-center rounded-xl bg-cyber-cyan px-4 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-200 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {submitting ? "Signing in..." : "Sign in securely"}
          </button>
        </form>
      </section>
    </main>
  );
}
