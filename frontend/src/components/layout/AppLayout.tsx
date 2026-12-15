import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../../app/providers/AuthProvider";

export function AppLayout() {
  const { user, logout } = useAuth();

  return (
    <div className="min-h-screen bg-cyber-canvas text-slate-100 md:flex">
      <aside className="flex w-full flex-col border-b border-cyber-border bg-cyber-panel md:min-h-screen md:w-64 md:border-b-0 md:border-r">
        <div className="flex items-center gap-3 px-6 py-6">
          <div className="grid size-10 place-items-center rounded-xl bg-cyan-400/10 text-xl font-bold text-cyber-cyan">
            C
          </div>
          <div>
            <p className="text-lg font-semibold tracking-wide">CyberPulse</p>
            <p className="text-[10px] uppercase tracking-[0.24em] text-cyber-muted">
              Security intelligence
            </p>
          </div>
        </div>

        <nav className="flex gap-2 px-4 pb-4 md:flex-1 md:flex-col md:pt-5">
          <NavLink
            to="/dashboard"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">▦</span>
            Dashboard
          </NavLink>
          <NavLink
            to="/assets"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">◈</span>
            Assets
          </NavLink>
          <NavLink
            to="/vulnerabilities"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">⌕</span>
            Vulnerabilities
          </NavLink>
          <NavLink
            to="/evidence"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">▤</span>
            Evidence
          </NavLink>
          <NavLink
            to="/alerts"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">◉</span>
            Alerts
          </NavLink>
          <NavLink
            to="/remediations"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">↻</span>
            Remediations
          </NavLink>
          <NavLink
            to="/chat"
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-xl px-4 py-3 text-sm transition ${isActive ? "bg-cyan-400/10 text-cyan-200" : "text-slate-400 hover:bg-white/5 hover:text-white"}`
            }
          >
            <span aria-hidden="true">✦</span>
            AI Assistant
          </NavLink>
        </nav>

        <div className="flex items-center justify-between border-t border-cyber-border px-5 py-4">
          <div className="min-w-0">
            <p className="truncate text-sm font-medium">{user?.full_name}</p>
            <p className="truncate text-xs text-cyber-muted">{user?.email}</p>
          </div>
          <button
            type="button"
            onClick={logout}
            className="rounded-lg px-3 py-2 text-xs text-slate-400 transition hover:bg-white/5 hover:text-white"
            title="Sign out"
          >
            Sign out
          </button>
        </div>
      </aside>

      <main className="min-w-0 flex-1">
        <Outlet />
      </main>
    </div>
  );
}
