import { useEffect, useId, useRef, useState } from "react";
import type { CSSProperties, FormEvent, ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../../app/providers/AuthProvider";
import { apiRequest } from "../../lib/api";
import "./LoginPage.css";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const WORKFLOW = [
  "Assets",
  "Software",
  "Vulnerabilities",
  "Applicability",
  "Evidence",
  "Remediation",
  "Verification",
];

type AuthMode = "login" | "register";
type FieldErrors = { fullName?: string; email?: string; password?: string };

/** Turns whatever the AuthProvider / ApiError throws into a clear, honest message. */
function describeError(err: unknown): string {
  const e = (err ?? {}) as { status?: number; message?: string; detail?: string };
  const status = typeof e.status === "number" ? e.status : undefined;
  const msg = (e.detail || e.message || "").toString().trim();

  if (status === 400 || status === 401) {
    return "Incorrect email or password. Check your credentials and try again.";
  }
  if (status === 502 || status === 503 || status === 504) {
    return `The server is unavailable (HTTP ${status}). Please try again in a moment.`;
  }
  if (
    (status === undefined || status === 0) &&
    (err instanceof TypeError || /failed to fetch|network|load failed|unable to connect|cannot connect/i.test(msg))
  ) {
    return "Cannot reach the server. Check your internet connection and try again.";
  }
  const code = status ? ` (HTTP ${status})` : "";
  return msg ? `Sign-in failed${code}: ${msg}` : `Sign-in failed${code}. Please try again.`;
}

function validate(
  email: string,
  password: string,
  mode: AuthMode,
  fullName: string,
): FieldErrors {
  const errors: FieldErrors = {};
  if (mode === "register" && fullName.trim().length < 2) {
    errors.fullName = "Enter your full name (at least 2 characters).";
  }
  if (!email.trim()) errors.email = "Enter your email address.";
  else if (!EMAIL_RE.test(email.trim())) errors.email = "Enter a valid email address.";
  if (!password) errors.password = "Enter your password.";
  else if (mode === "register" && password.length < 8) {
    errors.password = "Password must be at least 8 characters.";
  }
  return errors;
}

function Logo({ className = "" }: { className?: string }) {
  return (
    <div className={`cp-login__lr ${className}`}>
      <div className="cp-login__logo" aria-hidden="true">CP</div>
      <b>CyberPulse</b>
    </div>
  );
}

function FeatureIcon({ children }: { children: ReactNode }) {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [mode, setMode] = useState<AuthMode>("login");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);

  const submitting = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const uid = useId();
  const fullNameId = `${uid}-full-name`;
  const fullNameErrId = `${uid}-full-name-err`;
  const emailId = `${uid}-email`;
  const passwordId = `${uid}-password`;
  const emailErrId = `${uid}-email-err`;
  const passwordErrId = `${uid}-password-err`;

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (submitting.current) return;

    setFormError(null);
    const errors = validate(email, password, mode, fullName);
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) return;

    submitting.current = true;
    setLoading(true);
    try {
      if (mode === "register") {
        await apiRequest("/api/v1/auth/register", {
          method: "POST",
          body: JSON.stringify({
            email: email.trim(),
            full_name: fullName.trim(),
            password,
          }),
        });
      }

      // Registration returns the created user, then the normal login flow
      // obtains the session token and current user from the existing provider.
      await login(email.trim(), password);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      if (mounted.current) {
        const error = (err ?? {}) as { status?: number; message?: string; detail?: string };
        if (mode === "register" && error.status === 409) {
          setFormError("This email is already registered. Please sign in instead.");
        } else if (mode === "register" && error.status === 422) {
          setFormError(error.detail || error.message || "Please check your name, email and password.");
        } else {
          setFormError(describeError(err));
        }
      }
    } finally {
      submitting.current = false;
      if (mounted.current) setLoading(false);
    }
  }

  return (
    <div className="cp-login">
      <section className="cp-login__brand" aria-label="About CyberPulse">
        <Logo />
        <h1 className="cp-login__headline">
          Know what&rsquo;s exposed. <span>Fix what matters.</span>
        </h1>
        <p className="cp-login__lead">
          AI-powered cybersecurity intelligence and vulnerability management, from your assets all
          the way to verified fixes.
        </p>

        <ol className="cp-login__flow" aria-label="CyberPulse workflow">
          {WORKFLOW.map((step, i) => (
            <li key={step}>
              <span className="cp-login__pill">{step}</span>
              {i < WORKFLOW.length - 1 && (
                <i className="cp-login__sep" aria-hidden="true">
                  →
                </i>
              )}
            </li>
          ))}
        </ol>

        <div className="cp-login__features">
          <div className="cp-login__feature" style={{ "--a": "#28C7E8" } as CSSProperties}>
            <span className="cp-login__ic">
              <FeatureIcon>
                <path d="M12 3l1.8 4.7L18.5 9.5l-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8z" />
                <path d="M19 15l.7 1.8 1.8.7-1.8.7L19 20l-.7-1.8-1.8-.7 1.8-.7z" />
              </FeatureIcon>
            </span>
            <p>
              <b>AI Security Assistant</b>
              <small>Ask whether a CVE or software version affects your assets.</small>
            </p>
          </div>
          <div className="cp-login__feature" style={{ "--a": "#AD83FF" } as CSSProperties}>
            <span className="cp-login__ic">
              <FeatureIcon>
                <circle cx="11" cy="11" r="7" />
                <path d="M20 20l-4-4" />
              </FeatureIcon>
            </span>
            <p>
              <b>Evidence-backed findings</b>
              <small>Every applicability decision links to the evidence behind it.</small>
            </p>
          </div>
          <div className="cp-login__feature" style={{ "--a": "#5578FF" } as CSSProperties}>
            <span className="cp-login__ic">
              <FeatureIcon>
                <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />
                <path d="M9 12l2 2 4-4" />
              </FeatureIcon>
            </span>
            <p>
              <b>Trusted threat intelligence</b>
              <small>NVD, CISA KEV, OSV and GitHub Security Advisories.</small>
            </p>
          </div>
        </div>
      </section>

      <section className="cp-login__side">
        <div className="cp-login__box">
          <Logo className="cp-login__lr--mobile" />

          <div className="cp-login__tabs" role="tablist" aria-label="Authentication">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "login"}
              className={`cp-login__tab ${mode === "login" ? "is-on" : ""}`}
              onClick={() => { setMode("login"); setFormError(null); setFieldErrors({}); }}
            >
              Sign in
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "register"}
              className={`cp-login__tab ${mode === "register" ? "is-on" : ""}`}
              onClick={() => { setMode("register"); setFormError(null); setFieldErrors({}); }}
            >
              Create account
            </button>
          </div>
          <p className="cp-login__note">
            {mode === "login" ? "Sign in to your secure workspace." : "Create your CyberPulse analyst account."}
          </p>

          <h2 className="cp-login__title">
            {mode === "login" ? "Welcome back" : "Create your account"}
          </h2>
          <p className="cp-login__sub">
            {mode === "login" ? "Sign in to your security workspace." : "Set up your secure security workspace."}
          </p>

          <form onSubmit={handleSubmit} noValidate aria-busy={loading}>
            {mode === "register" && (
              <>
                <label htmlFor={fullNameId} className="cp-login__label">Full name</label>
                <input
                  id={fullNameId}
                  type="text"
                  name="full_name"
                  className="cp-login__input"
                  autoComplete="name"
                  placeholder="Your full name"
                  value={fullName}
                  disabled={loading}
                  aria-invalid={fieldErrors.fullName ? true : undefined}
                  aria-describedby={fieldErrors.fullName ? fullNameErrId : undefined}
                  onChange={(e) => {
                    setFullName(e.target.value);
                    if (fieldErrors.fullName) setFieldErrors((f) => ({ ...f, fullName: undefined }));
                  }}
                />
                <div className="cp-login__err" id={fullNameErrId}>{fieldErrors.fullName}</div>
              </>
            )}
            <label htmlFor={emailId} className="cp-login__label">
              Email
            </label>
            <input
              id={emailId}
              type="email"
              name="email"
              className="cp-login__input"
              autoComplete="email"
              inputMode="email"
              placeholder="you@company.com"
              value={email}
              disabled={loading}
              aria-invalid={fieldErrors.email ? true : undefined}
              aria-describedby={fieldErrors.email ? emailErrId : undefined}
              onChange={(e) => {
                setEmail(e.target.value);
                if (fieldErrors.email) setFieldErrors((f) => ({ ...f, email: undefined }));
              }}
            />
            <div className="cp-login__err" id={emailErrId}>
              {fieldErrors.email}
            </div>

            <label htmlFor={passwordId} className="cp-login__label cp-login__label--tight">
              Password
            </label>
            <div className="cp-login__field">
              <input
                id={passwordId}
                type={showPassword ? "text" : "password"}
                name="password"
                className="cp-login__input cp-login__input--pw"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                placeholder="Enter your password"
                value={password}
                disabled={loading}
                aria-invalid={fieldErrors.password ? true : undefined}
                aria-describedby={fieldErrors.password ? passwordErrId : undefined}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (fieldErrors.password) setFieldErrors((f) => ({ ...f, password: undefined }));
                }}
              />
              <button
                type="button"
                className="cp-login__eye"
                onClick={() => setShowPassword((s) => !s)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                aria-pressed={showPassword}
              >
                <svg
                  width="18"
                  height="18"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="1.8"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  {showPassword ? (
                    <>
                      <path d="M3 3l18 18" />
                      <path d="M10.6 6.1A10.6 10.6 0 0112 6c6 0 9.5 6 9.5 6a17 17 0 01-3.3 3.9" />
                      <path d="M6.6 6.7C3.9 8.5 2.5 12 2.5 12S6 18 12 18c1.4 0 2.6-.3 3.7-.8" />
                      <path d="M9.9 9.9a3 3 0 004.2 4.2" />
                    </>
                  ) : (
                    <>
                      <path d="M2.5 12S6 6 12 6s9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z" />
                      <circle cx="12" cy="12" r="3" />
                    </>
                  )}
                </svg>
              </button>
            </div>
            <div className="cp-login__err" id={passwordErrId}>
              {fieldErrors.password}
            </div>

            {mode === "login" && (
              <div className="cp-login__row">
                <span className="cp-login__pending" title="Password reset is not available yet">
                  Password reset: Pending Backend Integration
                </span>
              </div>
            )}

            <button type="submit" className="cp-login__submit" disabled={loading}>
              {loading && <span className="cp-login__spinner" aria-hidden="true" />}
              {loading ? (mode === "login" ? "Signing in…" : "Creating account…") : (mode === "login" ? "Sign in" : "Create account")}
            </button>
          </form>

          <div className="cp-login__msg" role="alert" aria-live="assertive" hidden={!formError}>
            {formError}
          </div>

          <p className="cp-login__foot">
            Protected workspace · CyberPulse vulnerability intelligence platform
          </p>
        </div>
      </section>
    </div>
  );
}