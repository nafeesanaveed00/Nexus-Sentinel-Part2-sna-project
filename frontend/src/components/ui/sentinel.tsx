import React, { useCallback, useEffect, useRef, useState } from "react";
import { AlertOctagon, AlertTriangle, CheckCircle2, FlaskConical, Info, Loader2, Radio, ShieldAlert } from "lucide-react";
import { apiFetch, getStoredToken } from "@/lib/api";
import { cn } from "@/lib/utils";

/* ------------------------------------------------------------------ data hooks */

export function useApi<T>(path: string | null, deps: unknown[] = [], intervalMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(!!path);
  const pathRef = useRef(path);
  pathRef.current = path;

  const reload = useCallback(async (silent = false) => {
    if (!pathRef.current) return;
    if (!silent) setLoading(true);
    try {
      const res = await apiFetch<T>(pathRef.current);
      setData(res);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    reload();
    if (!intervalMs) return;
    const id = window.setInterval(() => reload(true), intervalMs);
    return () => window.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, intervalMs, ...deps]);

  return { data, error, loading, reload, setData };
}

export async function postJson<T>(path: string, body?: unknown, method = "POST"): Promise<T> {
  return apiFetch<T>(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
}

export async function downloadFile(path: string, filename: string): Promise<void> {
  const token = getStoredToken();
  const res = await fetch(path, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!res.ok) {
    let msg = `Download failed (${res.status})`;
    try {
      msg = (await res.json()).detail || msg;
    } catch {
      /* binary */
    }
    throw new Error(msg);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/* ------------------------------------------------------------------ layout */

export const PageHeader: React.FC<{
  eyebrow?: string;
  title: string;
  description?: React.ReactNode;
  icon?: React.FC<{ className?: string }>;
  actions?: React.ReactNode;
}> = ({ eyebrow, title, description, icon: Icon, actions }) => (
  <div className="mb-6 flex flex-col gap-4 animate-fade-up md:flex-row md:items-end md:justify-between">
    <div className="flex items-start gap-4">
      {Icon && (
        <div className="relative mt-1 hidden h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-cyan-400/25 bg-gradient-to-br from-cyan-400/15 to-violet-500/15 shadow-glow sm:flex">
          <Icon className="h-6 w-6 text-cyan-300" />
        </div>
      )}
      <div>
        {eyebrow && <div className="mb-1 text-[11px] font-semibold uppercase tracking-[0.2em] text-cyan-300/80">{eyebrow}</div>}
        <h1 className="text-2xl font-bold text-slate-900 md:text-[28px]">{title}</h1>
        {description && <p className="mt-1.5 max-w-3xl text-sm text-slate-500">{description}</p>}
      </div>
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
  </div>
);

export const Panel: React.FC<{
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  children: React.ReactNode;
  delay?: number;
}> = ({ title, subtitle, actions, className, bodyClassName, children, delay = 0 }) => (
  <section className={cn("glass glass-hover animate-fade-up rounded-2xl", className)} style={{ animationDelay: `${delay}ms` }}>
    {(title || actions) && (
      <header className="flex items-start justify-between gap-3 px-5 pt-4">
        <div className="min-w-0">
          {title && <h2 className="text-sm font-semibold text-slate-900">{title}</h2>}
          {subtitle && <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </header>
    )}
    <div className={cn("p-5", bodyClassName)}>{children}</div>
  </section>
);

/* ------------------------------------------------------------------ numbers */

export const AnimatedNumber: React.FC<{ value: number; decimals?: number; suffix?: string; className?: string }> = ({
  value,
  decimals = 0,
  suffix = "",
  className,
}) => {
  const [display, setDisplay] = useState(0);
  const from = useRef(0);
  useEffect(() => {
    const start = performance.now();
    const a = from.current;
    const dur = 900;
    let raf = 0;
    const tick = (t: number) => {
      const p = Math.min(1, (t - start) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplay(a + (value - a) * eased);
      if (p < 1) raf = requestAnimationFrame(tick);
      else from.current = value;
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return (
    <span className={cn("tabular-nums", className)}>
      {display.toFixed(decimals)}
      {suffix}
    </span>
  );
};

type Accent = "cyan" | "violet" | "coral" | "lime" | "amber";
const ACCENT: Record<Accent, { text: string; bg: string; ring: string; hex: string }> = {
  cyan: { text: "text-cyan-300", bg: "from-cyan-400/20", ring: "border-cyan-400/25", hex: "#22D3EE" },
  violet: { text: "text-violet-300", bg: "from-violet-500/20", ring: "border-violet-400/25", hex: "#8B5CF6" },
  coral: { text: "text-rose-300", bg: "from-rose-400/20", ring: "border-rose-400/30", hex: "#FB7185" },
  lime: { text: "text-lime-300", bg: "from-lime-400/20", ring: "border-lime-400/25", hex: "#A3E635" },
  amber: { text: "text-amber-300", bg: "from-amber-400/20", ring: "border-amber-400/25", hex: "#F59E0B" },
};

export const StatTile: React.FC<{
  label: string;
  value: number;
  suffix?: string;
  hint?: React.ReactNode;
  icon: React.FC<{ className?: string }>;
  accent?: Accent;
  delay?: number;
  onClick?: () => void;
}> = ({ label, value, suffix, hint, icon: Icon, accent = "cyan", delay = 0, onClick }) => {
  const a = ACCENT[accent];
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!onClick}
      className={cn(
        "glass glass-hover group relative animate-fade-up overflow-hidden rounded-2xl p-4 text-left disabled:cursor-default",
        onClick && "hover:-translate-y-0.5"
      )}
      style={{ animationDelay: `${delay}ms` }}
    >
      <div className={cn("pointer-events-none absolute -right-8 -top-8 h-28 w-28 rounded-full bg-gradient-to-br to-transparent blur-2xl", a.bg)} />
      <div className="relative flex items-start justify-between">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</div>
          <div className="mt-2 font-display text-3xl font-bold text-slate-900">
            <AnimatedNumber value={value} suffix={suffix} />
          </div>
        </div>
        <div className={cn("flex h-10 w-10 items-center justify-center rounded-xl border bg-ink/40", a.ring)}>
          <Icon className={cn("h-5 w-5", a.text)} />
        </div>
      </div>
      {hint && <div className="relative mt-2 text-xs text-slate-500">{hint}</div>}
    </button>
  );
};

export const RadialGauge: React.FC<{ value: number; size?: number; label?: string; accent?: Accent; sublabel?: string }> = ({
  value,
  size = 150,
  label,
  accent,
  sublabel,
}) => {
  const v = Math.max(0, Math.min(100, value));
  const color = accent ? ACCENT[accent].hex : v >= 80 ? "#A3E635" : v >= 60 ? "#22D3EE" : v >= 40 ? "#F59E0B" : "#FB7185";
  const r = size / 2 - 12;
  const c = 2 * Math.PI * r;
  const arc = c * 0.75;
  const id = useRef(`g${Math.random().toString(36).slice(2, 8)}`).current;
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="rotate-[135deg]" role="img" aria-label={`${label ?? "score"} ${v}`}>
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#8B5CF6" />
            <stop offset="100%" stopColor={color} />
          </linearGradient>
        </defs>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(148,163,192,0.12)" strokeWidth={10} strokeDasharray={`${arc} ${c}`} strokeLinecap="round" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={`url(#${id})`}
          strokeWidth={10}
          strokeLinecap="round"
          strokeDasharray={`${(arc * v) / 100} ${c}`}
          style={{ transition: "stroke-dasharray 1.1s cubic-bezier(.2,.8,.2,1)", filter: `drop-shadow(0 0 6px ${color}88)` }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="font-display text-3xl font-bold text-slate-900">
          <AnimatedNumber value={v} />
        </div>
        {label && <div className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">{label}</div>}
        {sublabel && <div className="mt-0.5 text-[11px] text-slate-400">{sublabel}</div>}
      </div>
    </div>
  );
};

/* ------------------------------------------------------------------ badges */

export const SEVERITY_META: Record<string, { cls: string; icon: React.FC<{ className?: string }>; hex: string }> = {
  critical: { cls: "bg-rose-500/15 text-rose-300 ring-rose-400/50", icon: AlertOctagon, hex: "#FB7185" },
  high: { cls: "bg-orange-500/15 text-orange-300 ring-orange-400/40", icon: ShieldAlert, hex: "#FB923C" },
  medium: { cls: "bg-amber-400/10 text-amber-300 ring-amber-400/35", icon: AlertTriangle, hex: "#F59E0B" },
  low: { cls: "bg-cyan-400/10 text-cyan-300 ring-cyan-400/30", icon: Info, hex: "#22D3EE" },
  info: { cls: "bg-slate-400/10 text-slate-600 ring-slate-400/25", icon: Info, hex: "#7C8AA8" },
};

export const SeverityBadge: React.FC<{ severity: string; className?: string }> = ({ severity, className }) => {
  const m = SEVERITY_META[severity] || SEVERITY_META.info;
  const Icon = m.icon;
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ring-1 ring-inset", m.cls, className)}>
      <Icon className="h-3 w-3" />
      {severity}
    </span>
  );
};

export const DataOriginBadge: React.FC<{ simulated: boolean; className?: string; compact?: boolean }> = ({ simulated, className, compact }) =>
  simulated ? (
    <span
      title="Generated by the Attack Simulation Lab or a modelled Packet Tracer device - not a real event"
      className={cn("inline-flex items-center gap-1 rounded-md border border-dashed border-violet-400/60 bg-violet-500/10 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-violet-300", className)}
    >
      <FlaskConical className="h-3 w-3" />
      {!compact && "Simulated"}
    </span>
  ) : (
    <span
      title="Real event observed by NEXUS SENTINEL"
      className={cn("inline-flex items-center gap-1 rounded-md border border-lime-400/30 bg-lime-400/10 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-lime-300", className)}
    >
      <Radio className="h-3 w-3" />
      {!compact && "Live"}
    </span>
  );

export const StatusDot: React.FC<{ status: string; className?: string }> = ({ status, className }) => {
  const color =
    status === "up" || status === "pass" || status === "healthy"
      ? "bg-lime-400"
      : status === "degraded" || status === "warn"
        ? "bg-amber-400"
        : status === "down" || status === "fail"
          ? "bg-rose-400"
          : "bg-slate-400";
  return (
    <span className={cn("relative inline-flex h-2.5 w-2.5", className)}>
      {(status === "down" || status === "fail") && <span className={cn("absolute inline-flex h-full w-full animate-pulse-ring rounded-full", color)} />}
      <span className={cn("relative inline-flex h-2.5 w-2.5 rounded-full", color)} />
    </span>
  );
};

export const StatusPill: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, string> = {
    open: "bg-rose-400/10 text-rose-300 ring-rose-400/30",
    investigating: "bg-amber-400/10 text-amber-300 ring-amber-400/30",
    contained: "bg-violet-400/10 text-violet-300 ring-violet-400/30",
    resolved: "bg-lime-400/10 text-lime-300 ring-lime-400/30",
    closed: "bg-slate-400/10 text-slate-500 ring-slate-400/25",
    acknowledged: "bg-cyan-400/10 text-cyan-300 ring-cyan-400/30",
    proposed: "bg-amber-400/10 text-amber-300 ring-amber-400/30",
    approved: "bg-cyan-400/10 text-cyan-300 ring-cyan-400/30",
    executed: "bg-lime-400/10 text-lime-300 ring-lime-400/30",
    rejected: "bg-slate-400/10 text-slate-500 ring-slate-400/25",
    failed: "bg-rose-400/10 text-rose-300 ring-rose-400/30",
    rolled_back: "bg-violet-400/10 text-violet-300 ring-violet-400/30",
    accepted: "bg-violet-400/10 text-violet-300 ring-violet-400/30",
    remediated: "bg-lime-400/10 text-lime-300 ring-lime-400/30",
  };
  return (
    <span className={cn("inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold capitalize ring-1 ring-inset", map[status] || map.closed)}>
      {status.replace("_", " ")}
    </span>
  );
};

/* ------------------------------------------------------------------ feedback */

export const Loading: React.FC<{ label?: string; className?: string }> = ({ label = "Loading telemetry…", className }) => (
  <div className={cn("flex items-center justify-center gap-2 py-10 text-sm text-slate-500", className)}>
    <Loader2 className="h-4 w-4 animate-spin text-cyan-300" />
    {label}
  </div>
);

export const Empty: React.FC<{ title: string; hint?: React.ReactNode; icon?: React.FC<{ className?: string }> }> = ({ title, hint, icon: Icon = CheckCircle2 }) => (
  <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
    <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-slate-200 bg-ink/40">
      <Icon className="h-6 w-6 text-slate-400" />
    </div>
    <div className="text-sm font-medium text-slate-700">{title}</div>
    {hint && <div className="max-w-sm text-xs text-slate-500">{hint}</div>}
  </div>
);

export const ErrorNote: React.FC<{ error: string | null }> = ({ error }) =>
  error ? <div className="mb-4 rounded-xl border border-rose-400/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">{error}</div> : null;

type ToastT = { id: number; text: string; tone: "ok" | "err" };
let pushToast: ((t: Omit<ToastT, "id">) => void) | null = null;
export const toast = {
  ok: (text: string) => pushToast?.({ text, tone: "ok" }),
  err: (text: string) => pushToast?.({ text, tone: "err" }),
};

export const ToastHost: React.FC = () => {
  const [items, setItems] = useState<ToastT[]>([]);
  useEffect(() => {
    pushToast = (t) => {
      const id = Date.now() + Math.random();
      setItems((xs) => [...xs, { ...t, id }]);
      window.setTimeout(() => setItems((xs) => xs.filter((x) => x.id !== id)), 4200);
    };
    return () => {
      pushToast = null;
    };
  }, []);
  return (
    <div className="pointer-events-none fixed bottom-5 right-5 z-[60] flex w-80 flex-col gap-2" aria-live="polite">
      {items.map((t) => (
        <div
          key={t.id}
          className={cn(
            "glass pointer-events-auto animate-fade-up rounded-xl px-4 py-3 text-sm",
            t.tone === "ok" ? "border-lime-400/30 text-lime-200" : "border-rose-400/40 text-rose-300"
          )}
        >
          {t.text}
        </div>
      ))}
    </div>
  );
};

export async function runAction<T>(fn: () => Promise<T>, okMsg?: string): Promise<T | undefined> {
  try {
    const r = await fn();
    if (okMsg) toast.ok(okMsg);
    return r;
  } catch (e) {
    toast.err(e instanceof Error ? e.message : String(e));
    return undefined;
  }
}

export const Tabs: React.FC<{ tabs: { id: string; label: React.ReactNode }[]; value: string; onChange: (id: string) => void }> = ({
  tabs,
  value,
  onChange,
}) => (
  <div className="inline-flex rounded-xl border border-slate-200 bg-ink/50 p-1">
    {tabs.map((t) => (
      <button
        key={t.id}
        onClick={() => onChange(t.id)}
        className={cn(
          "rounded-lg px-3 py-1.5 text-xs font-semibold transition",
          value === t.id ? "bg-gradient-to-r from-cyan-400/20 to-violet-500/20 text-cyan-200 shadow-glow" : "text-slate-500 hover:text-slate-800"
        )}
      >
        {t.label}
      </button>
    ))}
  </div>
);

export const DataFilter: React.FC<{ value: string; onChange: (v: string) => void }> = ({ value, onChange }) => (
  <Tabs
    value={value}
    onChange={onChange}
    tabs={[
      { id: "all", label: "All data" },
      { id: "real", label: "Live only" },
      { id: "simulated", label: "Simulated" },
    ]}
  />
);
