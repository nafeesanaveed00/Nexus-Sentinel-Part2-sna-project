import React, { useEffect, useState } from "react";
import { ArrowUpRight, Check, CheckCheck, Crosshair, Lock, Save, Unlock } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { Button, FieldLabel, Input, Select } from "@/components/ui/Primitives";
import {
  DataFilter, DataOriginBadge, Empty, ErrorNote, Loading, PageHeader, Panel, SeverityBadge, StatusPill, postJson, runAction, useApi,
} from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { formatDateTime, formatRelativeTime } from "@/lib/utils";
import type { AlertT, IncidentT, SentinelSettingsT } from "@/types/sentinel";

const RULES = [
  { id: "BRUTE_FORCE_ACCOUNT", name: "Account brute force", mitre: "T1110.001", desc: "N failed sign-ins for one account inside the window → temporary console lockout + high alert." },
  { id: "BRUTE_FORCE_SOURCE", name: "Brute-force source", mitre: "T1110", desc: "N failed sign-ins from one IP → critical alert, incident, and an IP-block proposal." },
  { id: "PASSWORD_SPRAY", name: "Password spraying", mitre: "T1110.003", desc: "One source failing against many distinct accounts." },
  { id: "SUSPICIOUS_LOGIN", name: "Suspicious sign-in", mitre: "T1078", desc: "Success from a never-seen address, outside business hours, or right after repeated failures." },
  { id: "ENDPOINT_THREAT", name: "Endpoint threat", mitre: "T1204", desc: "Endpoint agent reports newly detected malware." },
  { id: "REPEATED_UNAUTHORIZED_ACCESS", name: "Zero Trust denials", mitre: "T1078.002", desc: "Part 1 Zero Trust engine: ≥3 denied access requests in 15 min." },
];

export const ThreatsPage: React.FC = () => {
  const [data, setData] = useState("all");
  const [status, setStatus] = useState("open");
  const { can } = useAuth();
  const navigate = useNavigate();
  const { data: alerts, error, loading, reload } = useApi<{ items: AlertT[] }>(`/api/sentinel/alerts?data=${data}&status=${status}`, [], 10000);
  const { data: settings, reload: reloadSettings } = useApi<SentinelSettingsT>("/api/sentinel/settings");
  const { data: locks, reload: reloadLocks } = useApi<{ items: { id: number; username: string; locked_until: string; reason: string; active: boolean; created_at: string }[] }>(
    "/api/sentinel/lockouts", [], 15000);
  const [form, setForm] = useState<SentinelSettingsT | null>(null);
  useEffect(() => setForm(settings), [settings]);

  const setAlert = async (id: number, st: string) => {
    await runAction(() => postJson(`/api/sentinel/alerts/${id}/status`, { status: st }), `Alert ${st}.`);
    reload(true);
  };
  const escalate = async (id: number) => {
    const inc = await runAction(() => postJson<IncidentT>(`/api/sentinel/alerts/${id}/escalate`), "Escalated to incident.");
    if (inc) navigate(`/incidents?open=${inc.id}`);
  };
  const num = (k: keyof SentinelSettingsT) => (e: React.ChangeEvent<HTMLInputElement>) => form && setForm({ ...form, [k]: Number(e.target.value) });

  return (
    <div>
      <PageHeader eyebrow="Detection engineering" title="Threat Detection" icon={Crosshair}
        description="Suspicious-login and brute-force detection runs on every real console sign-in. Thresholds below are enforced immediately." />
      <ErrorNote error={error} />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Panel title="Detection alerts" bodyClassName="p-0" actions={
          <>
            <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-36">
              <option value="open">Open</option><option value="acknowledged">Acknowledged</option><option value="resolved">Resolved</option><option value="all">All</option>
            </Select>
            <DataFilter value={data} onChange={setData} />
          </>
        }>
          {loading && !alerts ? <Loading /> : (alerts?.items || []).length === 0 ? (
            <Empty title="No alerts in this view" hint="Try the Attack Simulation Lab to exercise the detections." />
          ) : (
            <div className="divide-y divide-slate-200/40">
              {alerts!.items.map((a) => (
                <div key={a.id} className="flex flex-col gap-2 px-5 py-3 md:flex-row md:items-center">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={a.severity} />
                      <span className="font-mono text-[11px] text-violet-300">{a.alert_type}</span>
                      <DataOriginBadge simulated={a.is_simulated} compact />
                      <StatusPill status={a.status} />
                      <span className="text-[11px] text-slate-400">{formatRelativeTime(a.created_at)}</span>
                    </div>
                    <div className="mt-1 text-sm font-medium text-slate-900">{a.title}</div>
                    <div className="text-xs text-slate-500">{a.description}</div>
                  </div>
                  {can("soc:write") && (
                    <div className="flex shrink-0 gap-1.5">
                      {a.status === "open" && <Button size="sm" variant="ghost" onClick={() => setAlert(a.id, "acknowledged")} title="Acknowledge"><Check className="h-3.5 w-3.5" /></Button>}
                      {a.status !== "resolved" && <Button size="sm" variant="ghost" onClick={() => setAlert(a.id, "resolved")} title="Resolve"><CheckCheck className="h-3.5 w-3.5" /></Button>}
                      <Button size="sm" variant="outline" onClick={() => escalate(a.id)}><ArrowUpRight className="h-3.5 w-3.5" /> Incident</Button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </Panel>

        <div className="space-y-4">
          <Panel title="Detection thresholds" subtitle="Applies to real console sign-ins and simulations">
            {!form ? <Loading /> : (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-3">
                  <div><FieldLabel>Account lockout after</FieldLabel><Input type="number" value={form.lockout_threshold} onChange={num("lockout_threshold")} /></div>
                  <div><FieldLabel>Window (min)</FieldLabel><Input type="number" value={form.lockout_window_mins} onChange={num("lockout_window_mins")} /></div>
                  <div><FieldLabel>Lockout (min)</FieldLabel><Input type="number" value={form.lockout_duration_mins} onChange={num("lockout_duration_mins")} /></div>
                  <div><FieldLabel>IP brute-force at</FieldLabel><Input type="number" value={form.bruteforce_ip_threshold} onChange={num("bruteforce_ip_threshold")} /></div>
                  <div><FieldLabel>Spray: distinct users</FieldLabel><Input type="number" value={form.spray_user_threshold} onChange={num("spray_user_threshold")} /></div>
                  <div><FieldLabel>Business hours (UTC)</FieldLabel>
                    <div className="flex items-center gap-1">
                      <Input type="number" value={form.business_hours_start} onChange={num("business_hours_start")} />
                      <span className="text-slate-400">–</span>
                      <Input type="number" value={form.business_hours_end} onChange={num("business_hours_end")} />
                    </div>
                  </div>
                </div>
                <Button size="sm" disabled={!can("settings:write")} onClick={async () => {
                  await runAction(() => postJson("/api/sentinel/settings", form, "PUT"), "Detection thresholds saved.");
                  reloadSettings(true);
                }}><Save className="h-3.5 w-3.5" /> Save thresholds</Button>
              </div>
            )}
          </Panel>

          <Panel title="Console lockouts" subtitle="Real enforcement on the SENTINEL login">
            {(locks?.items || []).length === 0 ? <div className="text-xs text-slate-500">No lockouts recorded.</div> : (
              <div className="space-y-2">
                {locks!.items.slice(0, 8).map((l) => (
                  <div key={l.id} className="flex items-center gap-2 rounded-xl border border-slate-200/60 bg-ink/30 px-3 py-2 text-xs">
                    {l.active ? <Lock className="h-3.5 w-3.5 text-rose-300" /> : <Unlock className="h-3.5 w-3.5 text-slate-400" />}
                    <div className="min-w-0 flex-1">
                      <div className="font-mono text-slate-900">{l.username}</div>
                      <div className="truncate text-slate-500">{l.active ? `until ${formatDateTime(l.locked_until)}` : "expired / cleared"} · {l.reason}</div>
                    </div>
                    {l.active && can("soc:write") && (
                      <Button size="sm" variant="ghost" onClick={async () => { await runAction(() => postJson(`/api/sentinel/lockouts/${l.id}/clear`), "Lockout cleared."); reloadLocks(true); }}>Clear</Button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>

      <Panel className="mt-4" title="Detection rules" subtitle="Mapped to MITRE ATT&CK techniques">
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {RULES.map((r) => (
            <div key={r.id} className="rounded-xl border border-slate-200/60 bg-ink/30 p-3">
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-slate-900">{r.name}</span>
                <span className="rounded-md bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-300">{r.mitre}</span>
              </div>
              <div className="mt-1 text-xs text-slate-500">{r.desc}</div>
              <div className="mt-2 font-mono text-[10px] text-cyan-300/80">{r.id}</div>
            </div>
          ))}
        </div>
      </Panel>
    </div>
  );
};
