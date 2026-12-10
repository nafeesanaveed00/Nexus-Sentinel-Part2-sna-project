import React, { useState } from "react";
import { Bug, FlaskConical, KeyRound, Loader2, Play, ServerCrash, ShieldOff, Shuffle, Trash2, UserX } from "lucide-react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/Primitives";
import { PageHeader, Panel, SeverityBadge, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import type { AlertT } from "@/types/sentinel";

const ICONS: Record<string, React.FC<{ className?: string }>> = {
  brute_force: KeyRound, password_spray: Shuffle, suspicious_login: UserX, malware_endpoint: Bug, lateral_movement: ShieldOff, device_outage: ServerCrash,
};

interface RunLog { at: string; scenario: string; title: string; alerts: AlertT[] }

export const SimulationPage: React.FC = () => {
  const { can } = useAuth();
  const { data } = useApi<{ items: { id: string; title: string; description: string; mitre: string }[] }>("/api/sentinel/simulation/scenarios");
  const [busy, setBusy] = useState<string | null>(null);
  const [log, setLog] = useState<RunLog[]>([]);

  const run = async (id: string) => {
    setBusy(id);
    const r = await runAction(() => postJson<{ scenario: string; title: string; alerts: AlertT[] }>(`/api/sentinel/simulation/run/${id}`), "Simulation executed.");
    if (r) setLog((l) => [{ at: new Date().toLocaleTimeString(), ...r }, ...l].slice(0, 12));
    setBusy(null);
  };

  return (
    <div>
      <PageHeader eyebrow="Safe adversary emulation" title="Attack Simulation Lab" icon={FlaskConical}
        description="Inject clearly-labelled SIMULATED telemetry into the same detection, incident and response pipeline used for real events. Nothing is attacked; attacker IPs come from RFC 5737 documentation ranges."
        actions={can("simulation:run") && (
          <Button variant="danger" size="sm" onClick={async () => {
            if (!confirm("Delete every simulated event, alert, incident, action, block and endpoint?")) return;
            const r = await runAction(() => postJson<{ deleted: Record<string, number> }>("/api/sentinel/simulation/clear"));
            if (r) setLog([{ at: new Date().toLocaleTimeString(), scenario: "clear", title: `Cleared: ${Object.entries(r.deleted).map(([k, v]) => `${v} ${k}`).join(", ")}`, alerts: [] }, ...log]);
          }}><Trash2 className="h-3.5 w-3.5" /> Clear simulated data</Button>
        )} />

      <div className="mb-4 rounded-2xl border border-dashed border-violet-400/50 bg-violet-500/10 p-4 text-sm text-violet-100">
        <b>Transparency rule:</b> everything produced here is stored with <code className="rounded bg-ink/50 px-1">is_simulated = true</code>, shown with a
        violet <i>SIMULATED</i> tag, excluded from “Live only” views and compliance controls, and footnoted in reports. Simulated incidents can never lock or disable real accounts.
      </div>

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {(data?.items || []).map((s, i) => {
          const Icon = ICONS[s.id] || FlaskConical;
          return (
            <div key={s.id} className="glass glass-hover group relative animate-fade-up overflow-hidden rounded-2xl p-5" style={{ animationDelay: `${i * 60}ms` }}>
              <div className="pointer-events-none absolute -right-10 -top-10 h-32 w-32 rounded-full bg-gradient-to-br from-violet-500/25 to-rose-400/10 blur-2xl transition group-hover:scale-125" />
              <div className="relative flex items-start justify-between">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-violet-400/30 bg-ink/50">
                  <Icon className="h-5 w-5 text-violet-300" />
                </div>
                <span className="rounded-md bg-ink/60 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">MITRE {s.mitre}</span>
              </div>
              <h3 className="relative mt-3 text-base font-semibold text-slate-900">{s.title}</h3>
              <p className="relative mt-1 min-h-[40px] text-xs text-slate-500">{s.description}</p>
              <Button className="relative mt-4 w-full" variant="violet" disabled={!!busy || !can("simulation:run")} onClick={() => run(s.id)}>
                {busy === s.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />} Launch simulation
              </Button>
            </div>
          );
        })}
      </div>

      <Panel className="mt-4" title="Run log" subtitle="Detections raised by each run">
        {log.length === 0 ? <div className="text-xs text-slate-500">No simulations run in this session.</div> : (
          <div className="space-y-2">
            {log.map((l, i) => (
              <div key={i} className="rounded-xl border border-slate-200/60 bg-ink/30 p-3 text-sm">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-slate-400">{l.at}</span>
                  <span className="font-semibold text-slate-900">{l.title}</span>
                </div>
                {l.alerts.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-2">
                    {l.alerts.map((a) => (
                      <span key={a.id} className="flex items-center gap-1.5 rounded-lg bg-ink/50 px-2 py-1 text-xs text-slate-700">
                        <SeverityBadge severity={a.severity} /> {a.alert_type}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
            <div className="text-xs text-slate-500">
              Follow up in <Link to="/incidents" className="text-cyan-300 hover:underline">Incidents</Link>, <Link to="/response" className="text-cyan-300 hover:underline">Response Center</Link> and the{" "}
              <Link to="/" className="text-cyan-300 hover:underline">SOC Dashboard</Link>.
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
};
