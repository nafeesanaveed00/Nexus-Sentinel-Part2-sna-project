import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Bell,
  Building2,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  DatabaseBackup,
  FileBarChart2,
  FileCode2,
  Fingerprint,
  FlaskConical,
  Gauge,
  History,
  KeyRound,
  Laptop,
  LayoutDashboard,
  ListChecks,
  Lock,
  LogOut,
  Menu,
  Monitor,
  Network,
  Radar,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  Siren,
  Sliders,
  UserCheck,
  Users,
  Waypoints,
  Workflow,
  X,
  Zap,
} from "lucide-react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "@/context/AuthContext";
import { cn, formatRelativeTime } from "@/lib/utils";
import { DataOriginBadge, SeverityBadge, ToastHost, useApi } from "@/components/ui/sentinel";
import type { SecurityEventT, SocSummary } from "@/types/sentinel";

type Section = "Command Center" | "Threat Operations" | "Infrastructure" | "Zero Trust" | "Directory (Part 1)" | "Governance";

interface NavItem {
  to: string;
  label: string;
  icon: React.FC<{ className?: string }>;
  section: Section;
  badge?: "incidents" | "actions";
}

export const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "SOC Dashboard", icon: Radar, section: "Command Center" },
  { to: "/events", label: "Security Events", icon: Activity, section: "Command Center" },
  { to: "/incidents", label: "Incidents", icon: Siren, section: "Command Center", badge: "incidents" },
  { to: "/threats", label: "Threat Detection", icon: Crosshair, section: "Threat Operations" },
  { to: "/response", label: "Response Center", icon: Zap, section: "Threat Operations", badge: "actions" },
  { to: "/simulation", label: "Attack Simulation Lab", icon: FlaskConical, section: "Threat Operations" },
  { to: "/topology", label: "Network Topology", icon: Waypoints, section: "Infrastructure" },
  { to: "/network-monitor", label: "Device Monitoring", icon: Server, section: "Infrastructure" },
  { to: "/endpoints", label: "Endpoint Security", icon: Laptop, section: "Infrastructure" },
  { to: "/ad-health", label: "AD Health", icon: Gauge, section: "Infrastructure" },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldHalf, section: "Infrastructure" },
  { to: "/network-lab", label: "Cisco Lab (VLAN/ACL)", icon: Network, section: "Infrastructure" },
  { to: "/zero-trust", label: "Zero Trust Overview", icon: Lock, section: "Zero Trust" },
  { to: "/access-control", label: "Roles & Operators", icon: ShieldCheck, section: "Zero Trust" },
  { to: "/zero-trust/identity", label: "Identity Verification", icon: UserCheck, section: "Zero Trust" },
  { to: "/zero-trust/mfa", label: "MFA Management", icon: Fingerprint, section: "Zero Trust" },
  { to: "/zero-trust/devices", label: "Trusted Devices", icon: Monitor, section: "Zero Trust" },
  { to: "/zero-trust/policies", label: "Access Policies", icon: Sliders, section: "Zero Trust" },
  { to: "/zero-trust/network", label: "Micro-segmentation", icon: Workflow, section: "Zero Trust" },
  { to: "/zero-trust/alerts", label: "ZT Alerts", icon: ShieldAlert, section: "Zero Trust" },
  { to: "/zero-trust/history", label: "Access History", icon: History, section: "Zero Trust" },
  { to: "/directory", label: "Directory Dashboard", icon: LayoutDashboard, section: "Directory (Part 1)" },
  { to: "/users", label: "Users", icon: Users, section: "Directory (Part 1)" },
  { to: "/departments", label: "Departments & OUs", icon: Building2, section: "Directory (Part 1)" },
  { to: "/groups", label: "Groups", icon: Shield, section: "Directory (Part 1)" },
  { to: "/computers", label: "Computers", icon: Monitor, section: "Directory (Part 1)" },
  { to: "/passwords", label: "Password & Accounts", icon: KeyRound, section: "Directory (Part 1)" },
  { to: "/policies", label: "Group Policies", icon: FileCode2, section: "Directory (Part 1)" },
  { to: "/compliance", label: "Compliance", icon: ListChecks, section: "Governance" },
  { to: "/reports", label: "Reports", icon: FileBarChart2, section: "Governance" },
  { to: "/backups", label: "Backup & Recovery", icon: DatabaseBackup, section: "Governance" },
  { to: "/logs", label: "Audit Logs", icon: History, section: "Governance" },
  { to: "/settings", label: "System Settings", icon: Settings, section: "Governance" },
];

const SECTIONS: Section[] = ["Command Center", "Threat Operations", "Infrastructure", "Zero Trust", "Directory (Part 1)", "Governance"];

const THREAT_STYLE: Record<string, string> = {
  critical: "border-rose-400/60 bg-rose-500/15 text-rose-200 shadow-glow-coral",
  elevated: "border-orange-400/50 bg-orange-500/10 text-orange-200",
  guarded: "border-amber-400/40 bg-amber-400/10 text-amber-200",
  low: "border-lime-400/40 bg-lime-400/10 text-lime-200",
};

const Brand: React.FC<{ collapsed: boolean }> = ({ collapsed }) => (
  <Link to="/" className="flex items-center gap-3 overflow-hidden">
    <div className="relative flex h-10 w-10 shrink-0 items-center justify-center">
      <div className="absolute inset-0 animate-spin-slow rounded-xl bg-[conic-gradient(from_0deg,#22D3EE,#8B5CF6,#FB7185,#22D3EE)] opacity-80 blur-[6px]" />
      <div className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-300/30 bg-ink">
        <ShieldCheck className="h-5 w-5 text-cyan-300" />
      </div>
    </div>
    {!collapsed && (
      <div className="min-w-0">
        <div className="font-display text-[15px] font-bold tracking-[0.18em] text-slate-900">NEXUS</div>
        <div className="text-gradient -mt-0.5 font-display text-[11px] font-bold tracking-[0.42em]">SENTINEL</div>
      </div>
    )}
  </Link>
);

export const AppShell: React.FC = () => {
  const { admin, expiresAt, directoryMode, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [showNotifs, setShowNotifs] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [now, setNow] = useState(new Date());
  const location = useLocation();
  const navigate = useNavigate();

  const { data: soc } = useApi<SocSummary>("/api/sentinel/soc/summary", [], 30000);
  const { data: feed } = useApi<{ items: SecurityEventT[] }>(showNotifs ? "/api/sentinel/events?limit=12&severity=all" : null, [showNotifs]);

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);
  useEffect(() => setMobileOpen(false), [location.pathname]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
      if (e.key === "Escape") {
        setPaletteOpen(false);
        setShowNotifs(false);
        setShowProfile(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const current = useMemo(
    () =>
      [...NAV_ITEMS].sort((a, b) => b.to.length - a.to.length).find((i) => (i.to === "/" ? location.pathname === "/" : location.pathname.startsWith(i.to))) ||
      NAV_ITEMS[0],
    [location.pathname]
  );
  const remainingMins = expiresAt ? Math.max(0, Math.round((new Date(expiresAt).getTime() - now.getTime()) / 60000)) : null;
  const badgeCount = (b?: NavItem["badge"]) => (b === "incidents" ? soc?.incidents.open : b === "actions" ? soc?.response.pending_actions : 0) || 0;

  const sidebar = (isMobile: boolean) => {
    const c = collapsed && !isMobile;
    return (
      <aside
        className={cn(
          "flex h-full flex-col border-r border-slate-200/60 bg-ink/80 backdrop-blur-xl transition-[width] duration-300",
          c ? "w-[76px]" : "w-[268px]"
        )}
      >
        <div className="flex h-16 items-center justify-between px-4">
          <Brand collapsed={c} />
          {isMobile ? (
            <button onClick={() => setMobileOpen(false)} className="rounded-lg p-1.5 text-slate-400 hover:text-slate-900" aria-label="Close menu">
              <X className="h-5 w-5" />
            </button>
          ) : (
            !c && (
              <button onClick={() => setCollapsed(true)} className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-900" title="Collapse">
                <ChevronLeft className="h-4 w-4" />
              </button>
            )
          )}
        </div>
        <div className="neon-line mx-4 opacity-60" />
        {c && (
          <button onClick={() => setCollapsed(false)} className="mx-auto mt-3 rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-900" title="Expand">
            <ChevronRight className="h-4 w-4" />
          </button>
        )}
        <nav className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
          {SECTIONS.map((section) => (
            <div key={section}>
              {!c && <div className="mb-1.5 px-3 text-[10px] font-bold uppercase tracking-[0.18em] text-slate-400">{section}</div>}
              <div className="space-y-0.5">
                {NAV_ITEMS.filter((i) => i.section === section).map((item) => {
                  const Icon = item.icon;
                  const count = badgeCount(item.badge);
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === "/" || item.to === "/zero-trust"}
                      title={c ? item.label : undefined}
                      className={({ isActive }) =>
                        cn(
                          "group relative flex items-center gap-3 rounded-xl px-3 py-2 text-[13px] font-medium transition-all",
                          isActive
                            ? "bg-gradient-to-r from-cyan-400/15 via-violet-500/10 to-transparent text-cyan-200"
                            : "text-slate-500 hover:bg-slate-100/60 hover:text-slate-900",
                          c && "justify-center px-0"
                        )
                      }
                    >
                      {({ isActive }) => (
                        <>
                          {isActive && <span className="absolute left-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r-full bg-cyan-300 shadow-glow" />}
                          <Icon className={cn("h-[17px] w-[17px] shrink-0 transition", isActive ? "text-cyan-300" : "text-slate-400 group-hover:text-slate-700")} />
                          {!c && <span className="truncate">{item.label}</span>}
                          {count > 0 && (
                            <span
                              className={cn(
                                "ml-auto rounded-full bg-rose-500/20 px-1.5 text-[10px] font-bold text-rose-200 ring-1 ring-rose-400/40",
                                c && "absolute right-1 top-0.5 ml-0"
                              )}
                            >
                              {count}
                            </span>
                          )}
                        </>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>
        <div className="p-3">
          <Link
            to="/settings"
            className={cn(
              "flex items-center gap-2.5 rounded-xl border px-3 py-2 text-xs transition",
              directoryMode === "live" ? "border-lime-400/30 bg-lime-400/5 text-lime-200" : "border-amber-400/30 bg-amber-400/5 text-amber-200",
              c && "justify-center px-0"
            )}
          >
            <span className={cn("h-2 w-2 shrink-0 rounded-full", directoryMode === "live" ? "bg-lime-400 shadow-[0_0_8px_#A3E635]" : "bg-amber-400")} />
            {!c && (
              <div className="min-w-0">
                <div className="truncate font-semibold">{directoryMode === "live" ? "Live Samba AD" : "Offline Sandbox"}</div>
                <div className="truncate text-[10px] opacity-70">Directory source</div>
              </div>
            )}
          </Link>
        </div>
      </aside>
    );
  };

  return (
    <div className="aurora flex min-h-screen text-slate-900">
      <div className="pointer-events-none fixed inset-0 grid-overlay" />
      <div className="sticky top-0 z-40 hidden h-screen shrink-0 lg:block">{sidebar(false)}</div>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" onClick={() => setMobileOpen(false)}>
          <div className="h-full animate-fade-up" onClick={(e) => e.stopPropagation()}>
            {sidebar(true)}
          </div>
          <div className="flex-1 bg-ink/60 backdrop-blur-sm" />
        </div>
      )}

      <div className="relative flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-slate-200/60 bg-ink/70 px-4 backdrop-blur-xl md:px-6">
          <button onClick={() => setMobileOpen(true)} className="rounded-lg p-2 text-slate-500 hover:text-slate-900 lg:hidden" aria-label="Open menu">
            <Menu className="h-5 w-5" />
          </button>
          <div className="hidden min-w-0 items-center gap-2 text-sm sm:flex">
            <span className="text-slate-400">{current.section}</span>
            <span className="text-slate-300">/</span>
            <span className="truncate font-semibold text-slate-900">{current.label}</span>
          </div>

          <button
            onClick={() => setPaletteOpen(true)}
            className="ml-auto hidden h-9 w-72 items-center gap-2 rounded-xl border border-slate-200 bg-ink/50 px-3 text-left text-sm text-slate-400 transition hover:border-cyan-400/40 md:flex"
          >
            <Search className="h-4 w-4" />
            <span className="flex-1">Jump to…</span>
            <span className="kbd">Ctrl K</span>
          </button>

          {soc && (
            <Link
              to="/"
              className={cn("hidden items-center gap-2 rounded-xl border px-3 py-1.5 text-xs font-bold uppercase tracking-wider sm:flex", THREAT_STYLE[soc.threat_level])}
              title="Threat level derived from open incidents and alerts"
            >
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-pulse-ring rounded-full bg-current" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-current" />
              </span>
              Threat: {soc.threat_level}
            </Link>
          )}

          <div className="hidden text-right font-mono text-[11px] leading-tight text-slate-500 xl:block">
            <div className="text-slate-800">{now.toISOString().slice(11, 19)} UTC</div>
            <div>{now.toISOString().slice(0, 10)}</div>
          </div>

          <div className="relative">
            <button
              onClick={() => {
                setShowNotifs((v) => !v);
                setShowProfile(false);
              }}
              className="relative rounded-xl border border-slate-200 bg-ink/50 p-2 text-slate-500 transition hover:border-cyan-400/40 hover:text-cyan-200"
              aria-label="Security event feed"
            >
              <Bell className="h-4 w-4" />
              {!!soc?.alerts.open && <span className="absolute -right-1 -top-1 h-2.5 w-2.5 rounded-full bg-rose-400 shadow-glow-coral" />}
            </button>
            {showNotifs && (
              <div className="glass absolute right-0 mt-2 w-[360px] animate-fade-up rounded-2xl p-3 shadow-elevated">
                <div className="mb-2 flex items-center justify-between px-1">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Live security feed</span>
                  <Link to="/events" onClick={() => setShowNotifs(false)} className="text-xs font-semibold text-cyan-300 hover:underline">
                    Open stream
                  </Link>
                </div>
                <div className="max-h-80 space-y-1.5 overflow-y-auto">
                  {(feed?.items || []).map((e) => (
                    <div key={e.id} className="rounded-xl border border-slate-200/50 bg-ink/40 p-2.5 text-xs">
                      <div className="flex items-center gap-1.5">
                        <SeverityBadge severity={e.severity} />
                        <DataOriginBadge simulated={e.is_simulated} compact />
                        <span className="ml-auto text-[10px] text-slate-400">{formatRelativeTime(e.created_at)}</span>
                      </div>
                      <div className="mt-1 text-slate-700">{e.message}</div>
                    </div>
                  ))}
                  {feed && feed.items.length === 0 && <div className="py-6 text-center text-xs text-slate-500">No events yet.</div>}
                </div>
              </div>
            )}
          </div>

          <div className="relative">
            <button
              onClick={() => {
                setShowProfile((v) => !v);
                setShowNotifs(false);
              }}
              className="flex items-center gap-2.5 rounded-xl border border-slate-200 bg-ink/50 px-2 py-1.5 transition hover:border-violet-400/40"
            >
              <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-violet-500 to-cyan-400 text-[11px] font-bold text-ink">
                {admin?.full_name?.slice(0, 2).toUpperCase() || "NS"}
              </div>
              <div className="hidden text-left md:block">
                <div className="text-xs font-semibold text-slate-900">{admin?.full_name}</div>
                <div className="text-[10px] text-violet-300">{admin?.role}</div>
              </div>
            </button>
            {showProfile && (
              <div className="glass absolute right-0 mt-2 w-64 animate-fade-up rounded-2xl p-2 shadow-elevated">
                <div className="border-b border-slate-200/60 px-3 py-2">
                  <div className="text-xs font-semibold text-slate-900">{admin?.full_name}</div>
                  <div className="text-xs text-slate-500">{admin?.email}</div>
                  <div className="mt-1 text-[11px] text-violet-300">{admin?.role}</div>
                  {remainingMins !== null && <div className="mt-1 text-[11px] text-slate-400">Session expires in {remainingMins} min</div>}
                </div>
                <Link to="/access-control" onClick={() => setShowProfile(false)} className="mt-1 flex items-center gap-2 rounded-lg px-3 py-2 text-xs text-slate-700 hover:bg-slate-100">
                  <ShieldCheck className="h-4 w-4 text-slate-500" /> Roles & permissions
                </Link>
                <button onClick={logout} className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-xs font-medium text-rose-300 hover:bg-rose-500/10">
                  <LogOut className="h-4 w-4" /> Sign out
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="relative mx-auto w-full max-w-[1500px] flex-1 p-4 md:p-6" key={location.pathname}>
          <Outlet />
        </main>
      </div>

      {paletteOpen && <CommandPalette onClose={() => setPaletteOpen(false)} onGo={(to) => navigate(to)} />}
      <ToastHost />
    </div>
  );
};

const CommandPalette: React.FC<{ onClose: () => void; onGo: (to: string) => void }> = ({ onClose, onGo }) => {
  const [q, setQ] = useState("");
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  useEffect(() => inputRef.current?.focus(), []);
  const results = NAV_ITEMS.filter((i) => `${i.label} ${i.section}`.toLowerCase().includes(q.toLowerCase())).slice(0, 10);
  const go = (to: string) => {
    onGo(to);
    onClose();
  };
  return (
    <div className="fixed inset-0 z-[70] flex items-start justify-center bg-ink/70 p-4 pt-[12vh] backdrop-blur-sm" onMouseDown={onClose}>
      <div className="glass w-full max-w-lg animate-fade-up rounded-2xl shadow-elevated" onMouseDown={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2 border-b border-slate-200/60 px-4">
          <Search className="h-4 w-4 text-cyan-300" />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setIdx(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") setIdx((i) => Math.min(i + 1, results.length - 1));
              if (e.key === "ArrowUp") setIdx((i) => Math.max(i - 1, 0));
              if (e.key === "Enter" && results[idx]) go(results[idx].to);
            }}
            placeholder="Search modules…"
            className="h-12 flex-1 bg-transparent text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none"
          />
          <span className="kbd">Esc</span>
        </div>
        <div className="max-h-80 overflow-y-auto p-2">
          {results.map((r, i) => {
            const Icon = r.icon;
            return (
              <button
                key={r.to}
                onMouseEnter={() => setIdx(i)}
                onClick={() => go(r.to)}
                className={cn("flex w-full items-center gap-3 rounded-xl px-3 py-2 text-left text-sm", i === idx ? "bg-cyan-400/10 text-cyan-100" : "text-slate-700")}
              >
                <Icon className="h-4 w-4 text-cyan-300" />
                <span className="flex-1">{r.label}</span>
                <span className="text-[11px] text-slate-400">{r.section}</span>
              </button>
            );
          })}
          {results.length === 0 && <div className="py-6 text-center text-xs text-slate-500">No module matches “{q}”.</div>}
        </div>
      </div>
    </div>
  );
};
