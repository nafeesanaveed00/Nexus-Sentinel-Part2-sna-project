import React, { useEffect, useState } from "react";
import { Activity, Download, Pause, Play } from "lucide-react";
import { Button, Input, Select } from "@/components/ui/Primitives";
import { DataFilter, DataOriginBadge, Empty, ErrorNote, Loading, PageHeader, Panel, SeverityBadge, downloadFile, runAction, useApi } from "@/components/ui/sentinel";
import { cn, formatDateTime } from "@/lib/utils";
import type { SecurityEventT } from "@/types/sentinel";

export const EventsPage: React.FC = () => {
  const [q, setQ] = useState("");
  const [debounced, setDebounced] = useState("");
  const [severity, setSeverity] = useState("all");
  const [category, setCategory] = useState("all");
  const [data, setData] = useState("all");
  const [hours, setHours] = useState("168");
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<SecurityEventT | null>(null);

  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(q), 300);
    return () => window.clearTimeout(id);
  }, [q]);

  const path = `/api/sentinel/events?q=${encodeURIComponent(debounced)}&severity=${severity}&category=${category}&data=${data}&hours=${hours}&limit=500`;
  const { data: res, error, loading } = useApi<{ items: SecurityEventT[] }>(path, [], live ? 5000 : 0);
  const items = res?.items || [];

  return (
    <div>
      <PageHeader
        eyebrow="Security event monitoring"
        title="Security Event Stream"
        icon={Activity}
        description="Normalised SIEM-style stream: console authentication, detections, network health, endpoint reports, scans, backups and response actions."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setLive((v) => !v)}>
              {live ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {live ? "Pause live" : "Resume live"}
            </Button>
            <Button size="sm" onClick={() => runAction(() => downloadFile(`/api/sentinel/reports/events.csv?days=${Math.ceil(+hours / 24)}`, "sentinel-events.csv"))}>
              <Download className="h-3.5 w-3.5" /> Export CSV
            </Button>
          </>
        }
      />
      <ErrorNote error={error} />
      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-200/60 p-4">
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search message, user or IP…" className="max-w-xs" />
          <Select value={severity} onChange={(e) => setSeverity(e.target.value)} className="w-36">
            {["all", "critical", "high", "medium", "low", "info"].map((s) => <option key={s} value={s}>{s === "all" ? "All severities" : s}</option>)}
          </Select>
          <Select value={category} onChange={(e) => setCategory(e.target.value)} className="w-40">
            {["all", "authentication", "network", "endpoint", "policy", "system"].map((s) => <option key={s} value={s}>{s === "all" ? "All categories" : s}</option>)}
          </Select>
          <Select value={hours} onChange={(e) => setHours(e.target.value)} className="w-36">
            <option value="1">Last hour</option>
            <option value="24">Last 24 h</option>
            <option value="168">Last 7 days</option>
            <option value="720">Last 30 days</option>
          </Select>
          <DataFilter value={data} onChange={setData} />
          <span className="ml-auto flex items-center gap-2 text-xs text-slate-500">
            {live && <span className="h-2 w-2 animate-pulse rounded-full bg-lime-400" />}
            {items.length} events
          </span>
        </div>
        {loading && !res ? (
          <Loading />
        ) : items.length === 0 ? (
          <Empty title="No events match" hint="Adjust the filters or run a scenario in the Attack Simulation Lab." />
        ) : (
          <div className="max-h-[68vh] overflow-auto">
            <table className="w-full text-sm">
              <thead className="sticky top-0 z-10 bg-panel text-left text-[11px] uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Time (UTC)</th>
                  <th className="px-2 py-2.5">Severity</th>
                  <th className="px-2 py-2.5">Type</th>
                  <th className="px-2 py-2.5">Message</th>
                  <th className="px-2 py-2.5">User / IP</th>
                  <th className="px-4 py-2.5">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/40">
                {items.map((e) => (
                  <tr
                    key={e.id}
                    onClick={() => setSelected(e)}
                    className={cn("cursor-pointer transition hover:bg-cyan-400/5", selected?.id === e.id && "bg-cyan-400/10")}
                  >
                    <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] text-slate-500">{e.created_at.replace("T", " ").slice(0, 19)}</td>
                    <td className="px-2 py-2"><SeverityBadge severity={e.severity} /></td>
                    <td className="whitespace-nowrap px-2 py-2 font-mono text-[11px] text-violet-300">{e.event_type}</td>
                    <td className="max-w-[460px] truncate px-2 py-2 text-slate-800">{e.message}</td>
                    <td className="whitespace-nowrap px-2 py-2 text-xs text-slate-500">
                      {e.username || "—"}
                      {e.source_ip && <span className="ml-1 font-mono text-slate-400">@{e.source_ip}</span>}
                    </td>
                    <td className="px-4 py-2"><DataOriginBadge simulated={e.is_simulated} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {selected && (
        <Panel className="mt-4" title={`Event #${selected.id} · ${selected.event_type}`} subtitle={formatDateTime(selected.created_at)}
          actions={<Button variant="ghost" size="sm" onClick={() => setSelected(null)}>Close</Button>}>
          <pre className="overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-cyan-100">{JSON.stringify(selected, null, 2)}</pre>
        </Panel>
      )}
    </div>
  );
};
