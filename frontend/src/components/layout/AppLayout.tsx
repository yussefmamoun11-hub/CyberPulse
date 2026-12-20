import { useMemo, useState, type FormEvent } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../app/providers/AuthProvider";
import "./AppLayout.css";

type NavItem = { label: string; path: string; icon: string };
type NavGroup = { title: string; items: NavItem[] };

const NAV_GROUPS: NavGroup[] = [
  {
    title: "Main",
    items: [
      { label: "Overview", path: "/dashboard", icon: "◩" },
      { label: "AI Security Assistant", path: "/chat", icon: "✧" },
    ],
  },
  {
    title: "Asset Management",
    items: [
      { label: "Asset Management", path: "/assets", icon: "▣" },
      { label: "Software Inventory", path: "/software", icon: "⬡" },
    ],
  },
  {
    title: "Vulnerability Intelligence",
    items: [
      { label: "Vulnerability Management", path: "/vulnerabilities", icon: "✦" },
      { label: "Security Findings", path: "/findings", icon: "◎" },
      { label: "Evidence Center", path: "/evidence", icon: "▤" },
    ],
  },
  {
    title: "Threat Operations",
    items: [
      { label: "Threat Intelligence", path: "/threat-intelligence", icon: "◇" },
      { label: "Security Alerts", path: "/alerts", icon: "♦" },
      { label: "Monitoring & Background Jobs", path: "/jobs", icon: "↻" },
    ],
  },
  {
    title: "Remediation",
    items: [
      { label: "Remediation Center", path: "/remediations", icon: "✚" },
      { label: "Verification Center", path: "/verification", icon: "✓" },
    ],
  },
  {
    title: "Workspace",
    items: [
      { label: "Reports", path: "/reports", icon: "▧" },
      { label: "Settings", path: "/settings", icon: "⚙" },
    ],
  },
];

const PAGE_TITLES: Record<string, string> = Object.fromEntries(
  NAV_GROUPS.flatMap((group) => group.items.map((item) => [item.path, item.label])),
);

export function AppLayout() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [search, setSearch] = useState("");

  const pageTitle = useMemo(() => {
    if (location.pathname.startsWith("/search")) return "Search CyberPulse";
    return PAGE_TITLES[location.pathname] ?? "CyberPulse";
  }, [location.pathname]);

  function handleSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = search.trim();
    if (value) {
      navigate(`/search?q=${encodeURIComponent(value)}`);
      setMobileOpen(false);
    }
  }

  return (
    <div className="cp-shell">
      {mobileOpen && (
        <button
          type="button"
          className="cp-shell__backdrop"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside className={`cp-shell__sidebar ${mobileOpen ? "is-open" : ""}`}>
        <button
          type="button"
          className="cp-shell__brand"
          onClick={() => navigate("/dashboard")}
          aria-label="CyberPulse overview"
        >
          <span className="cp-shell__logo">CP</span>
          <span className="cp-shell__brand-copy">
            <strong>CyberPulse</strong>
            <small>Security Intelligence</small>
          </span>
        </button>

        <nav className="cp-shell__nav" aria-label="Main navigation">
          {NAV_GROUPS.map((group) => (
            <div className="cp-shell__nav-group" key={group.title}>
              <p className="cp-shell__group-title">{group.title}</p>
              {group.items.map((item) => (
                <NavLink
                  key={item.path}
                  to={item.path}
                  end={item.path === "/dashboard"}
                  onClick={() => setMobileOpen(false)}
                  className={({ isActive }) =>
                    `cp-shell__nav-link ${isActive ? "is-active" : ""}`
                  }
                >
                  <span className="cp-shell__nav-icon" aria-hidden="true">{item.icon}</span>
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
          <NavLink to="/threat-intelligence/catalog" className={({ isActive }) => `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>Advisory Catalog</NavLink>
          <NavLink to="/evidence/assessment-activity" className={({ isActive }) => `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>Assessment Evidence</NavLink>
          <NavLink to="/alerts/review-queue" className={({ isActive }) => `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>Assessment Review Queue</NavLink>
          <NavLink to="/verification-center" className={({ isActive }) => `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`}>Verification Center</NavLink>
        </nav>

        <div className="cp-shell__account">
          <span className="cp-shell__account-avatar">
            {(user?.full_name || user?.email || "C").slice(0, 1).toUpperCase()}
          </span>
          <span className="cp-shell__account-copy">
            <strong>{user?.full_name || "CyberPulse Analyst"}</strong>
            <small>{user?.email || "Signed-in account"}</small>
          </span>
          <button type="button" onClick={logout} title="Sign out" aria-label="Sign out">
            ↗
          </button>
        </div>
      </aside>

      <div className="cp-shell__main">
        <header className="cp-shell__topbar">
          <button
            type="button"
            className="cp-shell__mobile-toggle"
            onClick={() => setMobileOpen((value) => !value)}
            aria-label="Toggle navigation"
          >
            ☰
          </button>
          <h1>{pageTitle}</h1>
          <form className="cp-shell__search" onSubmit={handleSearch} role="search">
            <span aria-hidden="true">⌕</span>
            <input
              aria-label="Search CyberPulse"
              placeholder="Search assets, CVEs, findings..."
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
            <button type="submit">Search</button>
          </form>
          <button
            type="button"
            className="cp-shell__icon-button"
            onClick={() => navigate("/alerts")}
            aria-label="Open security alerts"
            title="Security alerts"
          >
            ♧
          </button>
          <button
            type="button"
            className="cp-shell__avatar-button"
            onClick={() => navigate("/settings")}
            aria-label="Open account settings"
            title="Account settings"
          >
            {(user?.full_name || user?.email || "C").slice(0, 1).toUpperCase()}
          </button>
        </header>

        <main className="cp-shell__content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
