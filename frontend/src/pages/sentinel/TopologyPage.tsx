import React, { useMemo, useState } from "react";
import { Ban, CheckCircle2, Cpu, Database, Globe, Laptop, Network, Pause, Play, RefreshCw, Router, Server, ShieldAlert, Waypoints } from "lucide-react";
import { Button } from "@/components/ui/Primitives";
import { DataOriginBadge, ErrorNote, Loading, PageHeader, Panel, StatusDot, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { cn } from "@/lib/utils";
import type { TopoNode, Topology } from "@/types/sentinel";

const W = 1000;
const H = 620;
const LAB_X0 = 33; // lab block occupies the right ~2/3 of the canvas

function pos(n: TopoNode) {
  const xPct = n.segment === "lab" ? LAB_X0 + n.x * 0.65 : n.x;
  return { x: (xPct / 100) * W, y: (n.y / 100) * H };
}

const ICON: Record<string, React.FC<{ className?: string }>> = {
  router: Router, switch: Network, server: Server, workstation: Laptop, domain_controller: Database, host: Cpu, firewall: ShieldAlert,
};

const STATUS_COLOR: Record<string, string> = { up: "#A3E635", degraded: "#F59E0B", down: "#FB7185", unknown: "#7C8AA8" };

export const TopologyPage: React.FC = () => {
  const { data, error, loading, reload } = useApi<Topology>("/api/sentinel/network/topology", [], 20000);
  const [selected, setSelected] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [vlanFocus, setVlanFocus] = useState<number | null>(null);
  const [animate, setAnimate] = useState(true);
  const [attack, setAttack] = useState(0); // increments to replay the ACL-deny animation

  const byId = useMemo(() => Object.fromEntries((data?.nodes || []).map((n) => [n.node_id, n])), [data]);
  if (loading && !data) return <Loading />;
  if (!data) return <ErrorNote error={error} />;

  const sel = selected ? byId[selected] : null;
  const labNodes = data.nodes.filter((n) => n.segment === "lab");
  const vlanGroups = data.vlans
    .filter((v) => v.vlan_id !== 99)
    .map((v) => {
      const ns = labNodes.filter((n) => n.vlan === v.vlan_id).map(pos);
      if (!ns.length) return null;
      const xs = ns.map((p) => p.x), ys = ns.map((p) => p.y);
      return { v, x: Math.min(...xs) - 48, y: Math.min(...ys) - 40, w: Math.max(...xs) - Math.min(...xs) + 96, h: Math.max(...ys) - Math.min(...ys) + 84 };
    })
    .filter(Boolean) as { v: Topology["vlans"][number]; x: number; y: number; w: number; h: number }[];

  const hr = byId["PC-HR-1"], fin = byId["PC-FIN-2"], sw = byId["SW1"], r1 = byId["R1"];

  return (
    <div>
      <PageHeader eyebrow="Interactive network map" title="Network Topology" icon={Waypoints}
        description={<>Left: the real VMware/Ubuntu segment, live-probed by SENTINEL. Right: the Cisco Packet Tracer HQ lab from Part 1, a <b>simulated</b> model (Packet Tracer is not bridged to the VM).</>}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => setAnimate((a) => !a)}>{animate ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}{animate ? "Pause flow" : "Animate"}</Button>
            <Button variant="violet" size="sm" onClick={() => setAttack((a) => a + 1)}><ShieldAlert className="h-3.5 w-3.5" /> Replay HR → Finance ACL deny</Button>
            <Button size="sm" onClick={async () => { await runAction(() => postJson("/api/sentinel/network/poll"), "Devices re-probed."); reload(true); }}><RefreshCw className="h-3.5 w-3.5" /> Probe now</Button>
          </>
        } />

      <div className="grid gap-4 2xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="glass relative animate-fade-up overflow-hidden rounded-2xl">
          <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto w-full" role="img" aria-label="Network topology diagram">
            <defs>
              <filter id="glow" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="4" result="b" /><feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge></filter>
              <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="rgba(148,163,192,0.12)" /></pattern>
              <linearGradient id="segLab" x1="0" x2="1"><stop offset="0" stopColor="#8B5CF6" stopOpacity=".09" /><stop offset="1" stopColor="#22D3EE" stopOpacity=".05" /></linearGradient>
            </defs>
            <rect width={W} height={H} fill="url(#dots)" />

            {/* segments */}
            <rect x={14} y={14} width={W * 0.25} height={H - 28} rx={18} fill="rgba(163,230,53,0.04)" stroke="rgba(163,230,53,0.25)" strokeDasharray="2 6" />
            <text x={30} y={40} className="fill-lime-300" style={{ fontSize: 12, fontWeight: 700, letterSpacing: 2 }}>VMWARE · LIVE</text>
            <rect x={W * 0.29} y={14} width={W * 0.7} height={H - 28} rx={18} fill="url(#segLab)" stroke="rgba(139,92,246,0.35)" strokeDasharray="2 6" />
            <text x={W * 0.29 + 16} y={40} className="fill-violet-300" style={{ fontSize: 12, fontWeight: 700, letterSpacing: 2 }}>CISCO PACKET TRACER · SIMULATED</text>

            {/* VLAN zones */}
            {vlanGroups.map((g) => (
              <g key={g.v.vlan_id} opacity={vlanFocus && vlanFocus !== g.v.vlan_id ? 0.25 : 1} style={{ transition: "opacity .3s" }}>
                <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={16} fill={g.v.color} fillOpacity={0.06} stroke={g.v.color} strokeOpacity={0.45} />
                <text x={g.x + 12} y={g.y + g.h - 10} fill={g.v.color} style={{ fontSize: 11, fontWeight: 700 }}>VLAN {g.v.vlan_id} · {g.v.subnet}</text>
              </g>
            ))}

            {/* links */}
            {data.links.map((l, i) => {
              const a = byId[l.source], b = byId[l.target];
              if (!a || !b) return null;
              const p1 = pos(a), p2 = pos(b);
              const mx = (p1.x + p2.x) / 2, my = (p1.y + p2.y) / 2 - (l.segment === "lab" ? 18 : 0);
              const d = `M${p1.x},${p1.y} Q${mx},${my} ${p2.x},${p2.y}`;
              const down = a.status === "down" || b.status === "down";
              const vlan = b.vlan ?? a.vlan;
              const dim = vlanFocus && vlan !== vlanFocus && vlan !== 99;
              const color = down ? "#FB7185" : l.segment === "vmware" ? "#A3E635" : vlan ? (data.vlans.find((v) => v.vlan_id === vlan)?.color ?? "#22D3EE") : "#22D3EE";
              const hot = hover && (hover === l.source || hover === l.target);
              return (
                <g key={i} opacity={dim ? 0.15 : 1} style={{ transition: "opacity .3s" }}>
                  <path d={d} fill="none" stroke={color} strokeOpacity={hot ? 0.9 : 0.35} strokeWidth={hot ? 3 : 2} />
                  <path d={d} fill="none" stroke={color} strokeWidth={2} strokeOpacity={down ? 0.8 : 0.55} className={animate && !down ? (l.source === "R1" ? "flow-line-fast" : "flow-line") : ""} strokeDasharray={down ? "3 6" : undefined} />
                  {animate && !down && (
                    <circle r={3.5} fill={color} filter="url(#glow)">
                      <animateMotion dur={`${2.2 + (i % 4) * 0.5}s`} repeatCount="indefinite" path={d} keyPoints={i % 2 ? "0;1" : "1;0"} keyTimes="0;1" calcMode="linear" />
                    </circle>
                  )}
                </g>
              );
            })}

            {/* ACL deny replay: HR-PC01 -> SW1 -> R1 (blocked) */}
            {attack > 0 && hr && sw && r1 && fin && (() => {
              const a = pos(hr), b = pos(sw), c = pos(r1);
              const path = `M${a.x},${a.y} L${b.x},${b.y} L${c.x},${c.y}`;
              return (
                <g key={attack}>
                  <path d={path} fill="none" stroke="#FB7185" strokeWidth={2.5} strokeDasharray="5 6" className="flow-line-fast" opacity={0.8} />
                  <circle r={6} fill="#FB7185" filter="url(#glow)">
                    <animateMotion dur="1.6s" fill="freeze" path={path} />
                  </circle>
                  <g transform={`translate(${c.x},${c.y})`}>
                    <circle r={10} fill="none" stroke="#FB7185" strokeWidth={3} opacity={0}>
                      <animate attributeName="r" begin="1.6s" dur="1.2s" values="10;60" repeatCount="3" />
                      <animate attributeName="opacity" begin="1.6s" dur="1.2s" values="0.9;0" repeatCount="3" />
                    </circle>
                    <text y={-34} textAnchor="middle" fill="#FB7185" opacity={0} style={{ fontSize: 13, fontWeight: 800 }}>
                      DENIED · FINANCE_PROTECT_OUT
                      <animate attributeName="opacity" begin="1.6s" dur="0.3s" to="1" fill="freeze" />
                    </text>
                  </g>
                </g>
              );
            })()}

            {/* nodes */}
            {data.nodes.map((n) => {
              const p = pos(n);
              const Icon = ICON[n.device_type] || Globe;
              const sc = STATUS_COLOR[n.status] || STATUS_COLOR.unknown;
              const dim = vlanFocus && n.vlan !== vlanFocus && n.vlan !== 99 && n.segment === "lab";
              const isSel = selected === n.node_id;
              const big = ["router", "switch", "domain_controller", "host"].includes(n.device_type);
              const r = big ? 30 : 24;
              return (
                <g key={n.node_id} transform={`translate(${p.x},${p.y})`} className="cursor-pointer" opacity={dim ? 0.25 : 1}
                  onMouseEnter={() => setHover(n.node_id)} onMouseLeave={() => setHover(null)} onClick={() => setSelected(n.node_id)} style={{ transition: "opacity .3s" }}>
                  {n.status === "down" && (
                    <circle r={r} fill="none" stroke="#FB7185" strokeWidth={2}>
                      <animate attributeName="r" values={`${r};${r + 18}`} dur="1.4s" repeatCount="indefinite" />
                      <animate attributeName="opacity" values="0.8;0" dur="1.4s" repeatCount="indefinite" />
                    </circle>
                  )}
                  <circle r={r + 6} fill={n.color} opacity={isSel || hover === n.node_id ? 0.22 : 0.08} />
                  <circle r={r} fill="#0B1020" stroke={isSel ? "#22D3EE" : n.color} strokeWidth={isSel ? 3 : 1.5} />
                  <foreignObject x={-11} y={-11} width={22} height={22} pointerEvents="none">
                    <Icon className="h-[22px] w-[22px] text-slate-800" />
                  </foreignObject>
                  <circle cx={r * 0.72} cy={-r * 0.72} r={5.5} fill={sc} stroke="#0B1020" strokeWidth={2} />
                  <text y={r + 16} textAnchor="middle" className="fill-slate-800" style={{ fontSize: 11.5, fontWeight: 600 }}>{n.name.length > 22 ? n.name.slice(0, 21) + "…" : n.name}</text>
                  <text y={r + 30} textAnchor="middle" className="fill-slate-400" style={{ fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}>{n.ip}</text>
                </g>
              );
            })}
          </svg>
          <div className="flex flex-wrap items-center gap-4 border-t border-slate-200/60 px-4 py-2.5 text-[11px] text-slate-500">
            {Object.entries(STATUS_COLOR).map(([k, c]) => (
              <span key={k} className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: c }} />{k}</span>
            ))}
            <span className="ml-auto">Click a device for details · hover to trace links</span>
          </div>
        </div>

        <div className="space-y-4">
          <Panel title={sel ? sel.name : "Device details"} subtitle={sel ? sel.model : "Select a node on the map"}>
            {sel ? (
              <div className="space-y-2 text-sm">
                <div className="flex items-center gap-2"><StatusDot status={sel.status} /><span className="font-semibold capitalize text-slate-900">{sel.status}</span><DataOriginBadge simulated={sel.is_simulated} className="ml-auto" /></div>
                {[["Type", sel.device_type.replace("_", " ")], ["Address", sel.ip], ["VLAN", sel.vlan ?? "—"], ["Latency", sel.latency_ms != null ? `${sel.latency_ms} ms` : "—"],
                  ["Segment", sel.segment === "lab" ? "Packet Tracer lab model" : "VMware (live probe)"]].map(([k, v]) => (
                  <div key={k as string} className="flex justify-between border-b border-slate-200/40 py-1.5 text-xs"><span className="text-slate-500">{k}</span><span className="font-mono text-slate-900">{v}</span></div>
                ))}
              </div>
            ) : <div className="text-xs text-slate-500">Live nodes are probed with ICMP/TCP from this Ubuntu VM every minute. Lab nodes show modelled health.</div>}
          </Panel>

          <Panel title="VLANs" subtitle="Click to focus a segment">
            <div className="space-y-2">
              {data.vlans.map((v) => (
                <button key={v.vlan_id} onClick={() => setVlanFocus(vlanFocus === v.vlan_id ? null : v.vlan_id)}
                  className={cn("w-full rounded-xl border px-3 py-2 text-left transition", vlanFocus === v.vlan_id ? "border-cyan-400/60 bg-cyan-400/10" : "border-slate-200/60 bg-ink/30 hover:border-slate-300")}>
                  <div className="flex items-center gap-2 text-sm">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: v.color, boxShadow: `0 0 10px ${v.color}` }} />
                    <b className="text-slate-900">VLAN {v.vlan_id}</b><span className="text-slate-500">{v.name}</span>
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-slate-400">{v.subnet} · gw {v.gateway}</div>
                </button>
              ))}
            </div>
          </Panel>
        </div>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Panel title="Inter-VLAN ACL matrix" subtitle="Derived from HQ-Core-R1 extended ACLs (source → destination)">
          <div className="overflow-x-auto">
            <table className="w-full border-separate border-spacing-1.5 text-center text-xs">
              <thead>
                <tr>
                  <th className="text-left text-[10px] uppercase tracking-wider text-slate-400">src \ dst</th>
                  {data.acl_matrix.vlans.map((v) => <th key={v.id} className="text-slate-600">{v.name}<div className="font-mono text-[10px] text-slate-400">VLAN {v.id}</div></th>)}
                </tr>
              </thead>
              <tbody>
                {data.acl_matrix.vlans.map((src) => (
                  <tr key={src.id}>
                    <th className="text-left text-slate-600">{src.name}</th>
                    {data.acl_matrix.vlans.map((dst) => {
                      const c = data.acl_matrix.cells.find((x) => x.src === src.id && x.dst === dst.id)!;
                      return (
                        <td key={dst.id} title={c.acl}
                          className={cn("rounded-lg px-2 py-2.5 font-semibold ring-1 ring-inset",
                            c.effect === "deny" ? "bg-rose-500/15 text-rose-200 ring-rose-400/40" : c.effect === "local" ? "bg-slate-100/50 text-slate-400 ring-slate-200" : "bg-lime-400/10 text-lime-200 ring-lime-400/25")}>
                          {c.effect === "deny" ? <><Ban className="mr-1 inline h-3.5 w-3.5" />Deny</> : c.effect === "local" ? "Local" : <><CheckCircle2 className="mr-1 inline h-3.5 w-3.5" />Allow</>}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="ACL rules" subtitle="From the Part 1 Cisco lab configuration">
          <div className="space-y-2">
            {data.acl_rules.map((r, i) => (
              <div key={i} className="flex items-start gap-3 rounded-xl border border-slate-200/60 bg-ink/30 p-3">
                <span className={cn("mt-0.5 rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase", r.effect === "Deny" ? "bg-rose-500/20 text-rose-200" : "bg-lime-400/15 text-lime-200")}>{r.effect}</span>
                <div className="min-w-0">
                  <div className="font-mono text-xs text-cyan-300">{r.acl_name}</div>
                  <div className="text-sm text-slate-800">{r.rule}</div>
                  <div className="text-[11px] text-slate-400">{r.applied_on}</div>
                </div>
              </div>
            ))}
          </div>
          <p className="mt-3 text-[11px] text-slate-500">{data.notice}</p>
        </Panel>
      </div>
    </div>
  );
};
