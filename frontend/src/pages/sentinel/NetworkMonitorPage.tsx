import React, { useState } from "react";
import { Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Plus, RefreshCw, Server, Trash2 } from "lucide-react";
import { Button, FieldLabel, Input, Modal, Select } from "@/components/ui/Primitives";
import { DataOriginBadge, ErrorNote, Loading, PageHeader, Panel, StatTile, StatusDot, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatRelativeTime } from "@/lib/utils";
import type { NetDevice } from "@/types/sentinel";

export const NetworkMonitorPage: React.FC = () => {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: NetDevice[] }>("/api/sentinel/network/devices", [], 15000);
  const [sel, setSel] = useState<NetDevice | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const { data: hist } = useApi<{ items: { t: string; status: string; latency_ms: number | null }[] }>(sel ? `/api/sentinel/network/devices/${sel.id}/history` : null, [sel?.id], 15000);
  const items = data?.items || [];
  const poll = async () => {
    setBusy(true);
    await runAction(() => postJson("/api/sentinel/network/poll"), "Probe cycle complete.");
    await reload(true);
    setBusy(false);
  };

  return (
    <div>
      <PageHeader eyebrow="Network device monitoring" title="Device Monitoring" icon={Server}
        description="LIVE devices are probed from this Ubuntu VM (ICMP echo, or TCP connect when a port is set) every 60 s by the backend monitor. SIMULATED devices model the Packet Tracer lab."
        actions={<>
          {can("network:write") && <Button variant="outline" size="sm" onClick={() => setAddOpen(true)}><Plus className="h-3.5 w-3.5" /> Add live target</Button>}
          <Button size="sm" onClick={poll} disabled={busy}><RefreshCw className={cn("h-3.5 w-3.5", busy && "animate-spin")} /> Probe now</Button>
        </>} />
      <ErrorNote error={error} />
      <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
        <StatTile label="Up" value={items.filter((d) => d.status === "up").length} icon={Server} accent="lime" />
        <StatTile label="Degraded" value={items.filter((d) => d.status === "degraded").length} icon={Server} accent="amber" delay={50} />
        <StatTile label="Down" value={items.filter((d) => d.status === "down").length} icon={Server} accent="coral" delay={100} />
        <StatTile label="Live-probed" value={items.filter((d) => d.monitor_mode === "live").length} suffix={`/${items.length}`} icon={Server} accent="cyan" delay={150} />
      </div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <Panel bodyClassName="p-0" title="Inventory">
          {loading && !data ? <Loading /> : (
            <table className="w-full text-sm">
              <thead className="text-left text-[11px] uppercase tracking-wider text-slate-500">
                <tr><th className="px-5 py-2.5">Device</th><th>Address</th><th>Status</th><th>Latency</th><th>CPU / Mem</th><th>Checked</th><th className="px-5">Mode</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-200/40">
                {items.map((d) => (
                  <tr key={d.id} onClick={() => setSel(d)} className={cn("cursor-pointer hover:bg-cyan-400/5", sel?.id === d.id && "bg-cyan-400/10")}>
                    <td className="px-5 py-2.5"><div className="font-medium text-slate-900">{d.name}</div><div className="text-[11px] text-slate-400">{d.device_type.replace("_", " ")} · {d.model}</div></td>
                    <td className="font-mono text-xs text-slate-600">{d.ip_address}{d.check_port ? `:${d.check_port}` : ""}{d.vlan_id ? <span className="ml-1 text-slate-400">v{d.vlan_id}</span> : null}</td>
                    <td><span className="flex items-center gap-2 text-xs capitalize"><StatusDot status={d.status} />{d.status}</span></td>
                    <td className="font-mono text-xs text-slate-700">{d.latency_ms != null ? `${d.latency_ms} ms` : "—"}</td>
                    <td className="text-xs text-slate-500">{d.cpu_pct != null ? `${d.cpu_pct}% / ${d.mem_pct}%` : "n/a"}</td>
                    <td className="text-xs text-slate-500">{formatRelativeTime(d.last_checked)}</td>
                    <td className="px-5"><DataOriginBadge simulated={d.is_simulated} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
        <Panel title={sel ? `${sel.name} latency` : "Latency history"} subtitle={sel ? `Last ${hist?.items.length ?? 0} probes` : "Select a device"}
          actions={sel && sel.node_id.startsWith("LIVE-") && can("network:write") ? (
            <Button size="sm" variant="ghost" onClick={async () => { await runAction(() => postJson(`/api/sentinel/network/devices/${sel.id}`, undefined, "DELETE"), "Target removed."); setSel(null); reload(true); }}><Trash2 className="h-3.5 w-3.5" /></Button>
          ) : undefined}>
          {sel ? (
            <>
              {sel.last_error && <div className="mb-3 rounded-lg border border-rose-400/30 bg-rose-500/10 px-3 py-2 font-mono text-[11px] text-rose-300">{sel.last_error}</div>}
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={(hist?.items || []).map((h) => ({ ...h, t: h.t.slice(11, 16) }))} margin={{ left: -16, right: 8, top: 8 }}>
                    <XAxis dataKey="t" tickLine={false} minTickGap={24} />
                    <YAxis tickLine={false} axisLine={false} unit=" ms" width={60} />
                    <Tooltip />
                    <Line type="monotone" dataKey="latency_ms" name="Latency (ms)" stroke="#22D3EE" strokeWidth={2} dot={false} connectNulls={false} animationDuration={900} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-2 flex gap-1">
                {(hist?.items || []).slice(-40).map((h, i) => (
                  <span key={i} title={`${h.t} ${h.status}`} className={cn("h-5 flex-1 rounded-sm", h.status === "up" ? "bg-lime-400/70" : h.status === "down" ? "bg-rose-400" : "bg-amber-400/70")} />
                ))}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">Availability strip (oldest → newest). Gaps in the line are failed probes.</div>
            </>
          ) : <div className="text-xs text-slate-500">Click a device to chart its recent probe results.</div>}
        </Panel>
      </div>
      <AddDevice open={addOpen} onClose={() => setAddOpen(false)} onDone={() => { setAddOpen(false); poll(); }} />
    </div>
  );
};

const AddDevice: React.FC<{ open: boolean; onClose: () => void; onDone: () => void }> = ({ open, onClose, onDone }) => {
  const [f, setF] = useState({ name: "", ip_address: "", device_type: "server", check_port: "" });
  return (
    <Modal open={open} onClose={onClose} title="Add a live monitoring target" subtitle="Any host reachable from the SENTINEL VM, e.g. the Windows host or a lab server.">
      <div className="space-y-3">
        <div><FieldLabel required>Name</FieldLabel><Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
        <div className="grid grid-cols-2 gap-3">
          <div><FieldLabel required>IP / hostname</FieldLabel><Input value={f.ip_address} onChange={(e) => setF({ ...f, ip_address: e.target.value })} /></div>
          <div><FieldLabel>TCP port (blank = ping)</FieldLabel><Input type="number" value={f.check_port} onChange={(e) => setF({ ...f, check_port: e.target.value })} /></div>
        </div>
        <div><FieldLabel>Type</FieldLabel>
          <Select value={f.device_type} onChange={(e) => setF({ ...f, device_type: e.target.value })}>
            {["server", "router", "switch", "firewall", "workstation", "domain_controller", "host"].map((t) => <option key={t}>{t}</option>)}
          </Select></div>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button disabled={!f.name || !f.ip_address} onClick={async () => {
            const r = await runAction(() => postJson("/api/sentinel/network/devices", { ...f, check_port: f.check_port ? +f.check_port : null }), "Target added.");
            if (r) onDone();
          }}>Add target</Button>
        </div>
      </div>
    </Modal>
  );
};
