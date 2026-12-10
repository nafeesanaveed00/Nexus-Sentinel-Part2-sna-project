import React from "react";
import { Link } from "react-router-dom";
import { CheckCircle2, Gauge, RefreshCw, XCircle, AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/Primitives";
import { DataOriginBadge, ErrorNote, Loading, PageHeader, Panel, RadialGauge, StatTile, useApi } from "@/components/ui/sentinel";
import { cn, formatDateTime } from "@/lib/utils";

interface Health {
  mode: string; dc_host: string; domain: string; overall: string; score: number; checked_at: string; is_simulated: boolean;
  stats: { users?: number; locked?: number; disabled?: number; computers?: number; gpos?: number };
  checks: { name: string; status: "pass" | "warn" | "fail"; detail: string; metric: number | null }[];
}

export const AdHealthPage: React.FC = () => {
  const { data, error, loading, reload } = useApi<Health>("/api/sentinel/ad-health", [], 60000);
  return (
    <div>
      <PageHeader eyebrow="Active Directory health monitoring" title="AD Health" icon={Gauge}
        description="Real checks against the configured Samba AD DC: DNS, LDAP/LDAPS/Kerberos/DNS/SMB ports, RootDSE bind, account states, GPOs and password policy."
        actions={<Button size="sm" onClick={() => reload()}><RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} /> Re-check</Button>} />
      <ErrorNote error={error} />
      {loading && !data ? <Loading label="Contacting domain controller…" /> : data && (
        <>
          {data.mode === "sandbox" && (
            <div className="mb-4 rounded-2xl border border-dashed border-amber-400/50 bg-amber-400/10 p-4 text-sm text-amber-100">
              Offline Sandbox mode: results describe the local SQLite sandbox, not a real domain controller. Switch to Live in <Link to="/settings" className="underline">System Settings</Link> to monitor the Samba AD DC.
            </div>
          )}
          <div className="grid gap-4 xl:grid-cols-[320px_minmax(0,1fr)]">
            <Panel>
              <div className="flex flex-col items-center text-center">
                <RadialGauge value={data.score} size={170} label="health" />
                <div className={cn("mt-2 font-display text-2xl font-bold uppercase tracking-wider",
                  data.overall === "healthy" ? "text-lime-300" : data.overall === "degraded" ? "text-amber-300" : "text-rose-300")}>{data.overall}</div>
                <div className="mt-1 font-mono text-xs text-slate-500">{data.dc_host}</div>
                <div className="text-xs text-slate-500">{data.domain}</div>
                <div className="mt-2"><DataOriginBadge simulated={data.is_simulated} /></div>
                <div className="mt-2 text-[11px] text-slate-400">Checked {formatDateTime(data.checked_at)}</div>
              </div>
            </Panel>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
                <StatTile label="Users" value={data.stats.users ?? 0} icon={Gauge} accent="cyan" />
                <StatTile label="Locked" value={data.stats.locked ?? 0} icon={Gauge} accent="coral" delay={40} />
                <StatTile label="Disabled" value={data.stats.disabled ?? 0} icon={Gauge} accent="amber" delay={80} />
                <StatTile label="Computers" value={data.stats.computers ?? 0} icon={Gauge} accent="violet" delay={120} />
                <StatTile label="GPOs" value={data.stats.gpos ?? 0} icon={Gauge} accent="lime" delay={160} />
              </div>
              <Panel title="Health checks" bodyClassName="p-0">
                <div className="divide-y divide-slate-200/40">
                  {data.checks.map((c, i) => {
                    const Icon = c.status === "pass" ? CheckCircle2 : c.status === "warn" ? AlertTriangle : XCircle;
                    return (
                      <div key={i} className="flex animate-fade-up items-center gap-3 px-5 py-3" style={{ animationDelay: `${i * 40}ms` }}>
                        <Icon className={cn("h-5 w-5 shrink-0", c.status === "pass" ? "text-lime-300" : c.status === "warn" ? "text-amber-300" : "text-rose-300")} />
                        <div className="min-w-0 flex-1">
                          <div className="text-sm font-medium text-slate-900">{c.name}</div>
                          <div className="truncate text-xs text-slate-500">{c.detail}</div>
                        </div>
                        <span className={cn("rounded-md px-2 py-0.5 text-[10px] font-bold uppercase",
                          c.status === "pass" ? "bg-lime-400/10 text-lime-200" : c.status === "warn" ? "bg-amber-400/10 text-amber-200" : "bg-rose-500/15 text-rose-200")}>{c.status}</span>
                      </div>
                    );
                  })}
                </div>
              </Panel>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
