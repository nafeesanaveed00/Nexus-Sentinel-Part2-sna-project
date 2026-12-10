import React, { useState } from "react";
import { Loader2, Radar, ScanLine, ShieldHalf } from "lucide-react";
import { Button, Input, Select } from "@/components/ui/Primitives";
import { DataOriginBadge, Empty, ErrorNote, Loading, PageHeader, Panel, SEVERITY_META, SeverityBadge, StatusPill, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatDateTime, formatRelativeTime } from "@/lib/utils";
import type { VulnT } from "@/types/sentinel";

interface Scan { id: number; scan_type: string; target: string; started_by: string; findings: number; summary: string; created_at: string }

export const VulnerabilitiesPage: React.FC = () => {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: VulnT[]; scans: Scan[] }>("/api/sentinel/vulnerabilities");
  const [target, setTarget] = useState("127.0.0.1");
  const [busy, setBusy] = useState<string | null>(null);
  const [status, setStatus] = useState("open");
  const [open, setOpen] = useState<number | null>(null);
  const [portResult, setPortResult] = useState<{ target: string; open_ports: number[]; scanned_ports: number[] } | null>(null);

  const items = (data?.items || []).filter((v) => status === "all" || v.status === status);
  const counts = ["critical", "high", "medium", "low"].map((s) => ({ s, n: (data?.items || []).filter((v) => v.status === "open" && v.severity === s).length }));
  const total = Math.max(1, counts.reduce((a, c) => a + c.n, 0));

  return (
    <div>
      <PageHeader eyebrow="Vulnerability assessment" title="Vulnerabilities" icon={ShieldHalf}
        description="Configuration assessment of SENTINEL, the directory and reporting endpoints, plus an authorised TCP scan restricted to private lab addresses." />
      <ErrorNote error={error} />
      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Run assessment" className="xl:col-span-1">
          <div className="space-y-4">
            <div>
              <div className="mb-1 text-sm font-semibold text-slate-900">Configuration scan</div>
              <p className="mb-2 text-xs text-slate-500">LDAP transport, TLS verification, key-file permissions, password & lockout policy, MFA in Zero Trust policies, risky services listening on all interfaces, endpoint posture.</p>
              <Button disabled={!!busy || !can("vuln:write")} onClick={async () => {
                setBusy("cfg");
                await runAction(() => postJson<{ findings: number }>("/api/sentinel/vulnerabilities/scan/config"), "Configuration assessment complete.");
                setBusy(null); reload(true);
              }}>{busy === "cfg" ? <Loader2 className="h-4 w-4 animate-spin" /> : <ScanLine className="h-4 w-4" />} Run configuration scan</Button>
            </div>
            <div className="border-t border-slate-200/60 pt-4">
              <div className="mb-1 text-sm font-semibold text-slate-900">Port scan</div>
              <p className="mb-2 text-xs text-slate-500">Private, loopback or link-local targets only (e.g. the Samba DC or the Windows host on the VMware network).</p>
              <div className="flex gap-2">
                <Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.x.x" />
                <Button variant="violet" disabled={!!busy || !target || !can("vuln:write")} onClick={async () => {
                  setBusy("port");
                  const r = await runAction(() => postJson<{ target: string; open_ports: number[]; scanned_ports: number[] }>("/api/sentinel/vulnerabilities/scan/ports", { target }), "Port scan complete.");
                  if (r) setPortResult(r);
                  setBusy(null); reload(true);
                }}>{busy === "port" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />} Scan</Button>
              </div>
              {portResult && (
                <div className="mt-3 rounded-xl border border-slate-200/60 bg-ink/40 p-3">
                  <div className="mb-2 text-xs text-slate-500">{portResult.target}: {portResult.open_ports.length} open of {portResult.scanned_ports.length} probed</div>
                  <div className="flex flex-wrap gap-1">
                    {portResult.scanned_ports.map((p) => (
                      <span key={p} className={cn("rounded px-1.5 py-0.5 font-mono text-[10px]", portResult.open_ports.includes(p) ? "bg-cyan-400/20 text-cyan-100 ring-1 ring-cyan-400/50" : "bg-slate-100/50 text-slate-400")}>{p}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </Panel>

        <Panel title="Open findings by severity" className="xl:col-span-2">
          <div className="flex h-4 overflow-hidden rounded-full bg-slate-100">
            {counts.map((c) => c.n > 0 && (
              <div key={c.s} title={`${c.s}: ${c.n}`} style={{ width: `${(c.n / total) * 100}%`, background: SEVERITY_META[c.s].hex }} className="border-r-2 border-panel last:border-r-0" />
            ))}
          </div>
          <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-4">
            {counts.map((c) => (
              <div key={c.s} className="rounded-xl border border-slate-200/60 bg-ink/30 p-3">
                <SeverityBadge severity={c.s} />
                <div className="mt-2 font-display text-2xl font-bold text-slate-900">{c.n}</div>
              </div>
            ))}
          </div>
          <div className="mt-4 text-xs font-semibold uppercase tracking-wider text-slate-500">Recent scans</div>
          <div className="mt-2 space-y-1.5">
            {(data?.scans || []).slice(0, 5).map((s) => (
              <div key={s.id} className="flex items-center gap-2 text-xs">
                <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-200">{s.scan_type}</span>
                <span className="font-mono text-slate-700">{s.target}</span>
                <span className="truncate text-slate-500">{s.summary}</span>
                <span className="ml-auto shrink-0 text-slate-400">{formatRelativeTime(s.created_at)}</span>
              </div>
            ))}
            {(data?.scans || []).length === 0 && <div className="text-xs text-slate-500">No scans yet.</div>}
          </div>
        </Panel>
      </div>

      <Panel className="mt-4" title="Findings" bodyClassName="p-0" actions={
        <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-36">
          <option value="open">Open</option><option value="accepted">Risk accepted</option><option value="remediated">Remediated</option><option value="all">All</option>
        </Select>
      }>
        {loading && !data ? <Loading /> : items.length === 0 ? <Empty title="No findings in this view" hint="Run a configuration scan to assess the platform." /> : (
          <div className="divide-y divide-slate-200/40">
            {items.map((v) => (
              <div key={v.id} className="px-5 py-3">
                <button className="flex w-full items-center gap-3 text-left" onClick={() => setOpen(open === v.id ? null : v.id)}>
                  <SeverityBadge severity={v.severity} />
                  <span className="w-10 font-mono text-xs text-slate-500">{v.cvss.toFixed(1)}</span>
                  <span className="min-w-0 flex-1 truncate text-sm font-medium text-slate-900">{v.title}</span>
                  <span className="hidden font-mono text-xs text-slate-500 md:inline">{v.asset}</span>
                  {v.is_simulated && <DataOriginBadge simulated compact />}
                  <StatusPill status={v.status} />
                </button>
                {open === v.id && (
                  <div className="mt-3 grid animate-fade-up gap-3 rounded-xl border border-slate-200/60 bg-ink/40 p-4 text-sm md:grid-cols-2">
                    <div><div className="text-[10px] uppercase tracking-wider text-slate-400">Description</div><div className="text-slate-700">{v.description}</div></div>
                    <div><div className="text-[10px] uppercase tracking-wider text-slate-400">Remediation</div><div className="text-lime-200">{v.remediation}</div></div>
                    <div className="text-xs text-slate-500">Category {v.category} · first seen {formatDateTime(v.first_seen)} · last seen {formatDateTime(v.last_seen)}</div>
                    {can("vuln:write") && (
                      <div className="flex justify-end gap-2">
                        {v.status !== "accepted" && <Button size="sm" variant="outline" onClick={async () => { await runAction(() => postJson(`/api/sentinel/vulnerabilities/${v.id}/status`, { status: "accepted" }), "Risk accepted."); reload(true); }}>Accept risk</Button>}
                        {v.status !== "remediated" && <Button size="sm" onClick={async () => { await runAction(() => postJson(`/api/sentinel/vulnerabilities/${v.id}/status`, { status: "remediated" }), "Marked remediated."); reload(true); }}>Mark remediated</Button>}
                        {v.status !== "open" && <Button size="sm" variant="ghost" onClick={async () => { await runAction(() => postJson(`/api/sentinel/vulnerabilities/${v.id}/status`, { status: "open" })); reload(true); }}>Re-open</Button>}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
};
