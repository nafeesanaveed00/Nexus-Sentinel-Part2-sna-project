import React, { useState } from "react";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { CheckCircle2, Download, ListChecks, MinusCircle, RefreshCw, XCircle } from "lucide-react";
import { Button } from "@/components/ui/Primitives";
import { ErrorNote, Loading, PageHeader, Panel, RadialGauge, Tabs, downloadFile, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatDateTime } from "@/lib/utils";
import type { ComplianceSnap } from "@/types/sentinel";

export const CompliancePage: React.FC = () => {
  const { can } = useAuth();
  const { data, error, loading, setData } = useApi<{ latest: ComplianceSnap; history: { id: number; score: number; created_at: string }[] }>("/api/sentinel/compliance");
  const [filter, setFilter] = useState("all");
  const [busy, setBusy] = useState(false);
  if (loading && !data) return <Loading label="Evaluating controls…" />;
  if (!data) return <ErrorNote error={error} />;
  const { latest } = data;
  const domains = Array.from(new Set(latest.results.map((r) => r.domain)));
  const results = latest.results.filter((r) => filter === "all" || r.status === filter);

  return (
    <div>
      <PageHeader eyebrow="Security compliance monitoring" title="Compliance" icon={ListChecks}
        description="17 controls evaluated automatically from live system state, mapped to CIS Controls v8 and NIST CSF 2.0. Simulated data never counts toward compliance."
        actions={<>
          <Button variant="outline" size="sm" onClick={() => runAction(() => downloadFile("/api/sentinel/reports/compliance.pdf", "nexus-sentinel-compliance.pdf"))}><Download className="h-3.5 w-3.5" /> PDF</Button>
          <Button size="sm" disabled={busy || !can("compliance:write")} onClick={async () => {
            setBusy(true);
            const r = await runAction(() => postJson<typeof data>("/api/sentinel/compliance/evaluate"), "Controls re-evaluated.");
            if (r) setData(r);
            setBusy(false);
          }}><RefreshCw className={cn("h-3.5 w-3.5", busy && "animate-spin")} /> Evaluate now</Button>
        </>} />
      <div className="grid gap-4 xl:grid-cols-[320px_minmax(0,1fr)]">
        <Panel>
          <div className="flex flex-col items-center">
            <RadialGauge value={latest.score} size={180} label="compliance" />
            <div className="mt-3 flex gap-4 text-sm">
              <span className="text-lime-300"><b>{latest.passed}</b> pass</span>
              <span className="text-rose-300"><b>{latest.failed}</b> fail</span>
              <span className="text-slate-400"><b>{latest.results.length - latest.passed - latest.failed}</b> n/a</span>
            </div>
            <div className="mt-1 text-[11px] text-slate-400">Evaluated {formatDateTime(latest.created_at)}</div>
          </div>
          <div className="mt-5 space-y-2">
            {domains.map((d) => {
              const rs = latest.results.filter((r) => r.domain === d && r.status !== "na");
              const p = rs.filter((r) => r.status === "pass").length;
              const pct = rs.length ? (p / rs.length) * 100 : 0;
              return (
                <div key={d} className="text-xs">
                  <div className="mb-1 flex justify-between"><span className="text-slate-600">{d}</span><span className="font-mono text-slate-900">{p}/{rs.length}</span></div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-slate-100">
                    <div className="h-full rounded-full bg-gradient-to-r from-violet-500 to-cyan-400 transition-[width] duration-1000" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </Panel>
        <div className="space-y-4">
          <Panel title="Score trend" subtitle="One point per evaluation">
            <div className="h-40">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.history.map((h) => ({ ...h, t: h.created_at.slice(5, 16).replace("T", " ") }))} margin={{ left: -20, right: 8, top: 8 }}>
                  <defs><linearGradient id="cmp" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#A3E635" stopOpacity={0.35} /><stop offset="1" stopColor="#A3E635" stopOpacity={0} /></linearGradient></defs>
                  <XAxis dataKey="t" tickLine={false} minTickGap={30} />
                  <YAxis domain={[0, 100]} tickLine={false} axisLine={false} />
                  <Tooltip />
                  <Area dataKey="score" name="Score %" stroke="#A3E635" strokeWidth={2} fill="url(#cmp)" type="monotone" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Panel>
          <Panel title="Controls" bodyClassName="p-0" actions={<Tabs value={filter} onChange={setFilter} tabs={[{ id: "all", label: "All" }, { id: "fail", label: "Failing" }, { id: "pass", label: "Passing" }, { id: "na", label: "N/A" }]} />}>
            <div className="divide-y divide-slate-200/40">
              {results.map((r, i) => {
                const Icon = r.status === "pass" ? CheckCircle2 : r.status === "fail" ? XCircle : MinusCircle;
                return (
                  <div key={r.id} className="flex animate-fade-up items-start gap-3 px-5 py-3" style={{ animationDelay: `${i * 30}ms` }}>
                    <Icon className={cn("mt-0.5 h-5 w-5 shrink-0", r.status === "pass" ? "text-lime-300" : r.status === "fail" ? "text-rose-300" : "text-slate-400")} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] text-cyan-300">{r.id}</span>
                        <span className="text-sm font-medium text-slate-900">{r.title}</span>
                      </div>
                      <div className="text-xs text-slate-500">{r.evidence}</div>
                    </div>
                    <div className="hidden shrink-0 text-right font-mono text-[10px] text-slate-400 md:block">{r.cis}<br />{r.nist}</div>
                  </div>
                );
              })}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
};
