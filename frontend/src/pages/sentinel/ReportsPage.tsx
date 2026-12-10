import React, { useState } from "react";
import { FileBarChart2, FileSpreadsheet, FileText, Loader2 } from "lucide-react";
import { Button, Select } from "@/components/ui/Primitives";
import { PageHeader, downloadFile, runAction, useApi } from "@/components/ui/sentinel";

const DESCRIPTIONS: Record<string, string> = {
  executive: "One-page posture summary for management: KPIs, incidents, vulnerabilities and compliance.",
  incidents: "Every incident with severity, status, assignee and data origin.",
  alerts: "Detection alerts raised by the engine.",
  events: "The normalised security event log (up to 2,000 rows).",
  vulnerabilities: "Findings with CVSS, asset and remediation guidance.",
  compliance: "CIS v8 / NIST CSF control results with evidence.",
  audit: "Administrative audit trail (who did what, from where).",
  endpoints: "Endpoint posture and risk scores.",
  network: "Device health and monitoring mode (live vs simulated).",
};

export const ReportsPage: React.FC = () => {
  const { data } = useApi<{ items: { id: string; title: string; formats: string[] }[] }>("/api/sentinel/reports");
  const [days, setDays] = useState("30");
  const [busy, setBusy] = useState<string | null>(null);
  const get = async (id: string, fmt: string) => {
    setBusy(`${id}.${fmt}`);
    await runAction(() => downloadFile(`/api/sentinel/reports/${id}.${fmt}?days=${days}`, `nexus-sentinel-${id}-${days}d.${fmt}`), "Report downloaded.");
    setBusy(null);
  };
  return (
    <div>
      <PageHeader eyebrow="PDF and CSV reports" title="Reports" icon={FileBarChart2}
        description="Generated on demand from the live database. Every row states whether it is REAL or SIMULATED; CSV exports are protected against spreadsheet formula injection."
        actions={<Select value={days} onChange={(e) => setDays(e.target.value)} className="w-40">
          <option value="1">Last 24 hours</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="365">Last year</option>
        </Select>} />
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {(data?.items || []).map((r, i) => (
          <div key={r.id} className={`glass glass-hover animate-fade-up rounded-2xl p-5 ${r.id === "executive" ? "md:col-span-2 xl:col-span-1 border-cyan-400/30" : ""}`} style={{ animationDelay: `${i * 50}ms` }}>
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/25 bg-gradient-to-br from-cyan-400/15 to-violet-500/15">
                <FileText className="h-5 w-5 text-cyan-300" />
              </div>
              <h3 className="text-base font-semibold text-slate-900">{r.title}</h3>
            </div>
            <p className="mt-2 min-h-[36px] text-xs text-slate-500">{DESCRIPTIONS[r.id]}</p>
            <div className="mt-4 flex gap-2">
              {r.formats.includes("pdf") && (
                <Button size="sm" onClick={() => get(r.id, "pdf")} disabled={!!busy}>
                  {busy === `${r.id}.pdf` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileText className="h-3.5 w-3.5" />} PDF
                </Button>
              )}
              {r.formats.includes("csv") && (
                <Button size="sm" variant="outline" onClick={() => get(r.id, "csv")} disabled={!!busy}>
                  {busy === `${r.id}.csv` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileSpreadsheet className="h-3.5 w-3.5" />} CSV
                </Button>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
