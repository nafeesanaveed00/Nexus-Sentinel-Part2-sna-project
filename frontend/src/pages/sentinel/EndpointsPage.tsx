import React, { useState } from "react";
import { Copy, Eye, EyeOff, HardDrive, Laptop, Lock, RefreshCcw, ShieldCheck, ShieldOff, Trash2, Wifi } from "lucide-react";
import { Button } from "@/components/ui/Primitives";
import { DataOriginBadge, Empty, ErrorNote, Loading, PageHeader, Panel, RadialGauge, postJson, runAction, toast, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatRelativeTime } from "@/lib/utils";
import type { EndpointT } from "@/types/sentinel";

const Flag: React.FC<{ ok: boolean | null; label: string; icon: React.FC<{ className?: string }> }> = ({ ok, label, icon: Icon }) => (
  <div className={cn("flex items-center gap-1.5 rounded-lg px-2 py-1 text-[11px] ring-1 ring-inset",
    ok === null ? "text-slate-400 ring-slate-200" : ok ? "bg-lime-400/5 text-lime-200 ring-lime-400/25" : "bg-rose-500/10 text-rose-200 ring-rose-400/35")}>
    <Icon className="h-3 w-3" />{label}: {ok === null ? "unknown" : ok ? "yes" : "no"}
  </div>
);

export const EndpointsPage: React.FC = () => {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: EndpointT[] }>("/api/sentinel/endpoints", [], 20000);
  const [key, setKey] = useState<string | null>(null);
  const [show, setShow] = useState(false);
  const origin = window.location.origin;

  const loadKey = async () => {
    const r = await runAction(() => postJson<{ agent_key: string }>("/api/sentinel/endpoints/agent-key", undefined, "GET"));
    if (r) { setKey(r.agent_key); setShow(true); }
  };
  const cmd = `SENTINEL_URL=${origin} SENTINEL_AGENT_KEY=${show && key ? key : "<agent-key>"} ./scripts/endpoint-agent.sh`;

  return (
    <div>
      <PageHeader eyebrow="Endpoint security monitoring" title="Endpoint Security" icon={Laptop}
        description="Posture is reported by the lightweight Linux agent (firewall, anti-malware, disk encryption, patches, SSH hardening, listening ports). Risk scores update on every report." />
      <ErrorNote error={error} />

      <Panel className="mb-4" title="Enrol an endpoint" subtitle="Run on any Ubuntu/Debian host that can reach this console (add to cron for continuous reporting)">
        <div className="flex flex-col gap-2 md:flex-row md:items-center">
          <code className="flex-1 overflow-x-auto whitespace-nowrap rounded-xl bg-slate-950 px-3 py-2.5 font-mono text-xs text-lime-200">{cmd}</code>
          <div className="flex gap-2">
            {can("settings:write") && (
              <Button size="sm" variant="outline" onClick={() => (key ? setShow((s) => !s) : loadKey())}>{show ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />} Key</Button>
            )}
            <Button size="sm" variant="outline" onClick={() => { navigator.clipboard.writeText(cmd); toast.ok("Command copied."); }}><Copy className="h-3.5 w-3.5" /> Copy</Button>
            {can("settings:write") && (
              <Button size="sm" variant="ghost" title="Rotate agent key" onClick={async () => {
                if (!confirm("Rotate the agent key? Existing agents must be updated.")) return;
                const r = await runAction(() => postJson<{ agent_key: string }>("/api/sentinel/endpoints/agent-key/rotate"), "Agent key rotated.");
                if (r) { setKey(r.agent_key); setShow(true); }
              }}><RefreshCcw className="h-3.5 w-3.5" /></Button>
            )}
          </div>
        </div>
      </Panel>

      {loading && !data ? <Loading /> : (data?.items || []).length === 0 ? (
        <Panel><Empty title="No endpoints have reported yet" hint="Run the agent command above on this VM to see real posture data, or launch the 'Endpoint malware' simulation." icon={Laptop} /></Panel>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 2xl:grid-cols-3">
          {data!.items.map((e, i) => (
            <div key={e.id} className={cn("glass glass-hover animate-fade-up rounded-2xl p-5", e.threats_detected > 0 && !e.isolated && "border-rose-400/50 shadow-glow-coral")} style={{ animationDelay: `${i * 50}ms` }}>
              <div className="flex items-start gap-4">
                <RadialGauge value={100 - e.risk_score} size={96} label="health" />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <h3 className="truncate text-base font-semibold text-slate-900">{e.hostname}</h3>
                    <DataOriginBadge simulated={e.is_simulated} compact />
                  </div>
                  <div className="font-mono text-[11px] text-slate-400">{e.ip_address} · {e.os_name} {e.os_version}</div>
                  <div className="mt-1 text-xs text-slate-500">Risk <b className="text-slate-900">{e.risk_score}/100</b> ({e.risk_level}) · reported {formatRelativeTime(e.last_report_at)}</div>
                  {e.isolated && <span className="mt-1 inline-flex items-center gap-1 rounded-md bg-violet-500/20 px-2 py-0.5 text-[11px] font-bold text-violet-200"><Lock className="h-3 w-3" /> ISOLATED</span>}
                  {e.threats_detected > 0 && <div className="mt-1 text-xs font-bold text-rose-300">{e.threats_detected} active threat(s)</div>}
                </div>
              </div>
              <div className="mt-4 flex flex-wrap gap-1.5">
                <Flag ok={e.firewall_enabled} label="Firewall" icon={ShieldCheck} />
                <Flag ok={e.antivirus_enabled} label="Anti-malware" icon={ShieldOff} />
                <Flag ok={e.disk_encrypted} label="Encrypted" icon={HardDrive} />
                <Flag ok={e.auto_updates_enabled} label="Auto-update" icon={RefreshCcw} />
                <Flag ok={e.ssh_root_login === null ? null : !e.ssh_root_login} label="SSH root off" icon={Lock} />
              </div>
              {e.issues.length > 0 && (
                <ul className="mt-3 space-y-1 text-xs text-slate-600">
                  {e.issues.map((x) => <li key={x} className="flex gap-1.5"><span className="text-rose-300">▸</span>{x}</li>)}
                </ul>
              )}
              <div className="mt-3 flex items-center justify-between text-[11px] text-slate-400">
                <span className="flex items-center gap-1"><Wifi className="h-3 w-3" /> ports: {e.listening_ports.slice(0, 10).join(", ") || "—"}</span>
                {can("soc:write") && (
                  <button className="text-slate-400 hover:text-rose-300" title="Remove endpoint" onClick={async () => {
                    if (!confirm(`Remove ${e.hostname}?`)) return;
                    await runAction(() => postJson(`/api/sentinel/endpoints/${e.id}`, undefined, "DELETE"), "Endpoint removed.");
                    reload(true);
                  }}><Trash2 className="h-3.5 w-3.5" /></button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
