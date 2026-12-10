import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  Ban,
  Crosshair,
  FlaskConical,
  KeyRound,
  Laptop,
  ListChecks,
  Radar,
  RefreshCw,
  Server,
  ShieldHalf,
  Siren,
  Target,
} from "lucide-react";
import { Button } from "@/components/ui/Primitives";
import {
  DataOriginBadge,
  Empty,
  ErrorNote,
  Loading,
  PageHeader,
  Panel,
  RadialGauge,
  SEVERITY_META,
  SeverityBadge,
  StatTile,
  StatusPill,
  Tabs,
  useApi,
} from "@/components/ui/sentinel";
import { cn, formatRelativeTime } from "@/lib/utils";
import type { SecurityEventT, SocSummary } from "@/types/sentinel";

const THREAT_COPY: Record<string, { label: string; cls: string; text: string }> = {
  critical: { label: "CRITICAL", cls: "from-rose-500/30 border-rose-400/50", text: "Critical incidents are open. Contain now." },
  elevated: { label: "ELEVATED", cls: "from-orange-500/25 border-orange-400/40", text: "High-severity incidents need triage." },
  guarded: { label: "GUARDED", cls: "from-amber-400/20 border-amber-400/30", text: "Open alerts awaiting review." },
  low: { label: "LOW", cls: "from-lime-400/20 border-lime-400/30", text: "No open incidents or alerts." },
};

export const SocDashboard: React.FC = () => {
  const [scope, setScope] = useState("all");
  const navigate = useNavigate();
  const { data, error, loading, reload } = useApi<SocSummary>(`/api/sentinel/soc/summary?include_simulated=${scope === "all"}`, [scope], 15000);
  const { data: stream } = useApi<{ items: SecurityEventT[] }>(`/api/sentinel/events?limit=14&data=${scope === "all" ? "all" : "real"}`, [scope], 5000);

  if (loading && !data) return <Loading />;
  if (!data) return <ErrorNote error={error} />;
  const t = THREAT_COPY[data.threat_level];
  const sevOrder = ["critical", "high", "medium", "low"];
  const maxSev = Math.max(1, ...sevOrder.map((s) => data.incidents.by_severity[s] || 0));
  const maxSrc = Math.max(1, ...data.auth.top_failure_sources.map((s) => s.count));

  return (
    <div>
      <PageHeader
        eyebrow="Security Operations Center"
        title="Threat Command"
        icon={Radar}
        description={
          <>
            Live posture across identity, network, endpoints and directory. Items tagged <DataOriginBadge simulated /> come from the
            Attack Simulation Lab and are never real attacks.
          </>
        }
        actions={
          <>
            <Tabs
              value={scope}
              onChange={setScope}
              tabs={[
                { id: "all", label: "Live + simulated" },
                { id: "real", label: "Live only" },
              ]}
            />
            <Button variant="outline" size="sm" onClick={() => reload()}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </Button>
          </>
        }
      />
      <ErrorNote error={error} />

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,2fr)]">
        <div className={cn("glass relative animate-fade-up overflow-hidden rounded-2xl border bg-gradient-to-br to-transparent p-5", t.cls)}>
          <div className="pointer-events-none absolute inset-x-0 top-0 h-24 animate-scan bg-gradient-to-b from-transparent via-cyan-300/5 to-transparent" />
          <div className="flex items-center gap-5">
            <RadialGauge value={data.security_score} label="Security score" />
            <div className="min-w-0">
              <div className="text-[11px] font-bold uppercase tracking-[0.2em] text-slate-500">Threat level</div>
              <div className="mt-1 font-display text-4xl font-bold tracking-wide text-slate-900">{t.label}</div>
              <p className="mt-1 text-sm text-slate-600">{t.text}</p>
              <div className="mt-3 flex flex-wrap gap-2 text-[11px]">
                <span className="rounded-lg border border-slate-200 bg-ink/40 px-2 py-1 text-slate-600">
                  Directory: <b className="text-slate-900">{data.directory_mode}</b>
                </span>
                <span className="rounded-lg border border-dashed border-violet-400/40 bg-violet-500/10 px-2 py-1 text-violet-300">
                  <FlaskConical className="mr-1 inline h-3 w-3" />
                  {data.simulated_ratio}% of events simulated
                </span>
              </div>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
          <StatTile label="Open incidents" value={data.incidents.open} icon={Siren} accent="coral" delay={40} onClick={() => navigate("/incidents")}
            hint={`${data.incidents.by_severity.critical || 0} critical · ${data.incidents.by_severity.high || 0} high`} />
          <StatTile label="Open alerts" value={data.alerts.open} icon={Crosshair} accent="amber" delay={80} onClick={() => navigate("/threats")} hint="Awaiting triage" />
          <StatTile label="Failed sign-ins 24h" value={data.auth.failures_24h} icon={KeyRound} accent="violet" delay={120} onClick={() => navigate("/events")}
            hint={`${data.auth.success_24h} successful`} />
          <StatTile label="Open vulnerabilities" value={data.vulnerabilities.open} icon={ShieldHalf} accent="cyan" delay={160} onClick={() => navigate("/vulnerabilities")}
            hint={`${data.vulnerabilities.by_severity.critical || 0} critical · ${data.vulnerabilities.by_severity.high || 0} high`} />
          <StatTile label="Devices up" value={data.network.up} suffix={`/${data.network.total}`} icon={Server} accent="lime" delay={200} onClick={() => navigate("/network-monitor")}
            hint={`${data.network.live} live-probed · ${data.network.down} down`} />
          <StatTile label="Endpoints at risk" value={data.endpoints.high_risk} suffix={`/${data.endpoints.total}`} icon={Laptop} accent="coral" delay={240} onClick={() => navigate("/endpoints")}
            hint={`Average risk ${data.endpoints.avg_risk}/100`} />
          <StatTile label="Blocked IPs" value={data.response.blocked_ips} icon={Ban} accent="violet" delay={280} onClick={() => navigate("/response")}
            hint={`${data.response.pending_actions} action(s) awaiting approval`} />
          <StatTile label="Compliance" value={data.compliance?.score ?? 0} suffix="%" icon={ListChecks} accent="lime" delay={320} onClick={() => navigate("/compliance")}
            hint={data.compliance ? `${data.compliance.passed} passed · ${data.compliance.failed} failed` : "Not evaluated yet"} />
        </div>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Panel className="xl:col-span-2" title="Security activity · last 24 hours" subtitle="All events vs. high/critical threats per hour" delay={120}>
          <div className="mb-2 flex gap-4 text-xs text-slate-600">
            <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded bg-cyan-400" /> Events</span>
            <span className="flex items-center gap-1.5"><span className="h-0.5 w-4 rounded bg-rose-400" /> Threats (high + critical)</span>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data.timeline} margin={{ left: -18, right: 8, top: 8 }}>
                <defs>
                  <linearGradient id="evFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#22D3EE" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#22D3EE" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="thFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#FB7185" stopOpacity={0.45} />
                    <stop offset="100%" stopColor="#FB7185" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="hour" interval={3} tickLine={false} />
                <YAxis allowDecimals={false} tickLine={false} axisLine={false} />
                <Tooltip cursor={{ stroke: "rgba(34,211,238,0.4)", strokeWidth: 1 }} />
                <Area type="monotone" name="Events" dataKey="events" stroke="#22D3EE" strokeWidth={2} fill="url(#evFill)" animationDuration={1200} />
                <Area type="monotone" name="Threats" dataKey="threats" stroke="#FB7185" strokeWidth={2} fill="url(#thFill)" animationDuration={1400} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Open incidents by severity" delay={160}>
          <div className="space-y-3">
            {sevOrder.map((s) => {
              const n = data.incidents.by_severity[s] || 0;
              return (
                <div key={s}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <SeverityBadge severity={s} />
                    <span className="font-mono font-semibold text-slate-900">{n}</span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-100">
                    <div
                      className="h-full rounded-full transition-[width] duration-1000"
                      style={{ width: `${(n / maxSev) * 100}%`, background: SEVERITY_META[s].hex, boxShadow: `0 0 12px ${SEVERITY_META[s].hex}88` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
          <div className="mt-5 border-t border-slate-200/60 pt-4">
            <div className="mb-2 text-[11px] font-bold uppercase tracking-wider text-slate-500">ATT&CK tactics · 7 days</div>
            {data.tactics.length === 0 ? (
              <div className="text-xs text-slate-500">No detections mapped yet.</div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {data.tactics.map((x) => (
                  <span key={x.tactic} className="rounded-lg border border-violet-400/30 bg-violet-500/10 px-2 py-1 text-[11px] text-violet-300">
                    {x.tactic} <b className="ml-1 text-slate-900">{x.count}</b>
                  </span>
                ))}
              </div>
            )}
          </div>
        </Panel>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Panel title="Live event stream" subtitle="Refreshes every 5 seconds" className="xl:col-span-2" bodyClassName="p-0" delay={200}
          actions={<Link to="/events" className="text-xs font-semibold text-cyan-300 hover:underline">Open full stream</Link>}>
          <div className="max-h-[360px] divide-y divide-slate-200/40 overflow-y-auto">
            {(stream?.items || []).map((e, i) => (
              <div key={e.id} className="flex animate-fade-up items-start gap-3 px-5 py-2.5 text-sm" style={{ animationDelay: `${i * 25}ms` }}>
                <span className="mt-0.5 w-14 shrink-0 font-mono text-[11px] text-slate-400">{e.created_at.slice(11, 19)}</span>
                <SeverityBadge severity={e.severity} className="shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-slate-800">{e.message}</div>
                  <div className="text-[11px] text-slate-400">
                    {e.event_type} · {e.source}
                    {e.source_ip && ` · ${e.source_ip}`}
                  </div>
                </div>
                <DataOriginBadge simulated={e.is_simulated} compact />
              </div>
            ))}
            {stream && stream.items.length === 0 && <Empty title="No security events yet" hint="Sign-ins, scans and simulations will appear here." />}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel title="Top failed sign-in sources" subtitle="Last 24 hours" delay={240}>
            {data.auth.top_failure_sources.length === 0 ? (
              <div className="text-xs text-slate-500">No failed sign-ins.</div>
            ) : (
              <div className="space-y-2.5">
                {data.auth.top_failure_sources.map((s) => (
                  <div key={s.ip} className="text-xs">
                    <div className="mb-1 flex justify-between">
                      <span className="font-mono text-slate-800">
                        <Target className="mr-1 inline h-3 w-3 text-rose-300" />
                        {s.ip}
                      </span>
                      <span className="font-mono text-slate-900">{s.count}</span>
                    </div>
                    <div className="h-1.5 overflow-hidden rounded-full bg-slate-100">
                      <div className="h-full rounded-full bg-gradient-to-r from-violet-500 to-rose-400" style={{ width: `${(s.count / maxSrc) * 100}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Panel>
          <Panel title="Active incidents" delay={280} bodyClassName="p-3"
            actions={<Link to="/incidents" className="text-xs font-semibold text-cyan-300 hover:underline">All</Link>}>
            {data.incidents.recent.length === 0 ? (
              <Empty title="All clear" hint="No open incidents." />
            ) : (
              <div className="space-y-1.5">
                {data.incidents.recent.map((i) => (
                  <Link key={i.id} to={`/incidents?open=${i.id}`} className="block rounded-xl border border-slate-200/50 bg-ink/30 p-2.5 transition hover:border-cyan-400/40">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-cyan-300">{i.reference}</span>
                      <SeverityBadge severity={i.severity} />
                      {i.is_simulated && <DataOriginBadge simulated compact />}
                      <span className="ml-auto text-[10px] text-slate-400">{formatRelativeTime(i.created_at)}</span>
                    </div>
                    <div className="mt-1 truncate text-xs text-slate-800">{i.title}</div>
                    <div className="mt-1"><StatusPill status={i.status} /></div>
                  </Link>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
};
