import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Bot, CheckCircle2, ClipboardList, MessageSquare, Plus, Siren, Undo2, User, XCircle, Zap } from "lucide-react";
import { Button, FieldLabel, Input, Modal, Select, SlideOver, Textarea } from "@/components/ui/Primitives";
import {
  DataFilter, DataOriginBadge, Empty, ErrorNote, Loading, PageHeader, Panel, SeverityBadge, StatusPill, postJson, runAction, useApi,
} from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatDateTime, formatRelativeTime } from "@/lib/utils";
import type { ActionT, IncidentT } from "@/types/sentinel";

const COLUMNS = ["open", "investigating", "contained", "resolved"];

export const IncidentsPage: React.FC = () => {
  const [params, setParams] = useSearchParams();
  const [data, setData] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [view, setView] = useState<"board" | "list">("board");
  const [createOpen, setCreateOpen] = useState(false);
  const { data: res, error, loading, reload } = useApi<{ items: IncidentT[] }>(`/api/sentinel/incidents?data=${data}&severity=${severity}`, [], 10000);
  const openId = params.get("open");
  const items = res?.items || [];

  return (
    <div>
      <PageHeader
        eyebrow="Security incident management"
        title="Incidents"
        icon={Siren}
        description="High and critical detections open incidents automatically. Each incident carries a timeline, an analyst playbook and controlled response actions."
        actions={
          <>
            <DataFilter value={data} onChange={setData} />
            <Select value={severity} onChange={(e) => setSeverity(e.target.value)} className="w-36">
              {["all", "critical", "high", "medium", "low"].map((s) => <option key={s} value={s}>{s === "all" ? "All severities" : s}</option>)}
            </Select>
            <Select value={view} onChange={(e) => setView(e.target.value as "board" | "list")} className="w-28">
              <option value="board">Board</option>
              <option value="list">List</option>
            </Select>
            <Button size="sm" onClick={() => setCreateOpen(true)}><Plus className="h-3.5 w-3.5" /> New incident</Button>
          </>
        }
      />
      <ErrorNote error={error} />
      {loading && !res ? (
        <Loading />
      ) : view === "board" ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {COLUMNS.map((col, ci) => {
            const colItems = items.filter((i) => (col === "resolved" ? ["resolved", "closed"].includes(i.status) : i.status === col));
            return (
              <div key={col} className="glass animate-fade-up rounded-2xl p-3" style={{ animationDelay: `${ci * 60}ms` }}>
                <div className="mb-3 flex items-center justify-between px-1">
                  <StatusPill status={col} />
                  <span className="font-mono text-xs text-slate-500">{colItems.length}</span>
                </div>
                <div className="space-y-2">
                  {colItems.slice(0, 40).map((i) => (
                    <IncidentCard key={i.id} inc={i} onOpen={() => setParams({ open: String(i.id) })} />
                  ))}
                  {colItems.length === 0 && <div className="rounded-xl border border-dashed border-slate-200 py-6 text-center text-xs text-slate-400">Empty</div>}
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <Panel bodyClassName="p-0">
          {items.length === 0 ? <Empty title="No incidents" /> : (
            <table className="w-full text-sm">
              <thead className="text-left text-[11px] uppercase tracking-wider text-slate-500">
                <tr><th className="px-4 py-2.5">Ref</th><th>Title</th><th>Severity</th><th>Status</th><th>Assignee</th><th>Opened</th><th className="px-4">Origin</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-200/40">
                {items.map((i) => (
                  <tr key={i.id} className="cursor-pointer hover:bg-cyan-400/5" onClick={() => setParams({ open: String(i.id) })}>
                    <td className="px-4 py-2.5 font-mono text-xs text-cyan-300">{i.reference}</td>
                    <td className="max-w-md truncate text-slate-800">{i.title}</td>
                    <td><SeverityBadge severity={i.severity} /></td>
                    <td><StatusPill status={i.status} /></td>
                    <td className="text-xs text-slate-500">{i.assignee || "—"}</td>
                    <td className="text-xs text-slate-500">{formatRelativeTime(i.created_at)}</td>
                    <td className="px-4"><DataOriginBadge simulated={i.is_simulated} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      )}
      {openId && <IncidentDrawer id={+openId} onClose={() => { setParams({}); reload(true); }} />}
      <CreateIncident open={createOpen} onClose={() => setCreateOpen(false)} onCreated={(id) => { setCreateOpen(false); reload(true); setParams({ open: String(id) }); }} />
    </div>
  );
};

const IncidentCard: React.FC<{ inc: IncidentT; onOpen: () => void }> = ({ inc, onOpen }) => (
  <button onClick={onOpen} className={cn("w-full rounded-xl border bg-ink/40 p-3 text-left transition hover:-translate-y-0.5 hover:border-cyan-400/40",
    inc.severity === "critical" ? "border-rose-400/40 shadow-glow-coral" : "border-slate-200/60")}>
    <div className="flex items-center gap-1.5">
      <span className="font-mono text-[11px] text-cyan-300">{inc.reference}</span>
      <SeverityBadge severity={inc.severity} />
      {inc.is_simulated && <DataOriginBadge simulated compact />}
    </div>
    <div className="mt-1.5 line-clamp-2 text-[13px] font-medium text-slate-900">{inc.title}</div>
    <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
      <span>{inc.category.replace("_", " ")}</span>
      <span>{formatRelativeTime(inc.created_at)}</span>
    </div>
  </button>
);

export const ActionRow: React.FC<{ a: ActionT; onChange: () => void }> = ({ a, onChange }) => {
  const { can } = useAuth();
  const approver = can("response:approve");
  return (
    <div className="rounded-xl border border-slate-200/60 bg-ink/40 p-3">
      <div className="flex flex-wrap items-center gap-2">
        {a.automated ? <Bot className="h-4 w-4 text-violet-300" /> : <User className="h-4 w-4 text-cyan-300" />}
        <span className="text-sm font-semibold text-slate-900">{a.action_label}</span>
        <span className="font-mono text-xs text-slate-500">→ {a.target}</span>
        <StatusPill status={a.status} />
        {a.is_simulated && <DataOriginBadge simulated compact />}
        <span className="ml-auto text-[11px] text-slate-400">#{a.id} · {a.requested_by} · {formatRelativeTime(a.created_at)}</span>
      </div>
      {a.rationale && <div className="mt-1 text-xs text-slate-500">{a.rationale}</div>}
      {a.result && (
        a.action_type === "generate_acl" && a.status === "executed" ? (
          <pre className="mt-2 max-h-56 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-lime-200">{a.result}</pre>
        ) : (
          <div className="mt-1.5 rounded-lg bg-slate-100/50 px-2.5 py-1.5 text-xs text-slate-700">{a.result}</div>
        )
      )}
      <div className="mt-2 flex flex-wrap gap-2">
        {a.status === "proposed" && approver && (
          <>
            <Button size="sm" onClick={async () => { await runAction(() => postJson(`/api/sentinel/response/actions/${a.id}/approve`), "Action approved and executed."); onChange(); }}>
              <CheckCircle2 className="h-3.5 w-3.5" /> Approve & execute
            </Button>
            <Button size="sm" variant="outline" onClick={async () => { await runAction(() => postJson(`/api/sentinel/response/actions/${a.id}/reject`, { reason: "" }), "Action rejected."); onChange(); }}>
              <XCircle className="h-3.5 w-3.5" /> Reject
            </Button>
          </>
        )}
        {a.status === "proposed" && !approver && <span className="text-[11px] text-amber-300">Awaiting approval by a Security Manager or Administrator.</span>}
        {a.status === "executed" && a.reversible && approver && (
          <Button size="sm" variant="outline" onClick={async () => { await runAction(() => postJson(`/api/sentinel/response/actions/${a.id}/rollback`), "Action rolled back."); onChange(); }}>
            <Undo2 className="h-3.5 w-3.5" /> Roll back
          </Button>
        )}
      </div>
    </div>
  );
};

const IncidentDrawer: React.FC<{ id: number; onClose: () => void }> = ({ id, onClose }) => {
  const { data: inc, error, reload } = useApi<IncidentT>(`/api/sentinel/incidents/${id}`, [id]);
  const [note, setNote] = useState("");
  const [custom, setCustom] = useState({ action_type: "block_ip", target: "" });
  useEffect(() => setNote(""), [id]);
  if (!inc) return <SlideOver open onClose={onClose} title="Loading incident…">{error ? <ErrorNote error={error} /> : <Loading />}</SlideOver>;

  const patch = async (body: Record<string, string>) => {
    await runAction(() => postJson(`/api/sentinel/incidents/${id}`, body, "PATCH"), "Incident updated.");
    reload(true);
  };
  const propose = async (action_type: string, target: string) => {
    await runAction(() => postJson(`/api/sentinel/response/actions`, { action_type, target, incident_id: id, rationale: `Playbook step for ${inc.reference}` }), "Response action proposed.");
    reload(true);
  };
  const defaultTarget = (t: string) =>
    t === "block_ip" ? inc.affected_ip : t === "generate_acl" ? inc.affected_ip : t === "isolate_endpoint" ? inc.affected_asset : inc.affected_username;

  return (
    <SlideOver open onClose={onClose} title={`${inc.reference} · ${inc.title}`} subtitle={`Opened ${formatDateTime(inc.created_at)} by ${inc.created_by}`} width="max-w-2xl">
      <div className="space-y-5">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={inc.severity} />
          <StatusPill status={inc.status} />
          <DataOriginBadge simulated={inc.is_simulated} />
          <span className="rounded-lg bg-slate-100/60 px-2 py-0.5 text-xs text-slate-600">{inc.category.replace("_", " ")}</span>
        </div>
        {inc.is_simulated && (
          <div className="rounded-xl border border-dashed border-violet-400/40 bg-violet-500/10 p-3 text-xs text-violet-300">
            This incident was produced by the Attack Simulation Lab. Account-affecting response actions run as dry runs and never touch real accounts.
          </div>
        )}
        <p className="text-sm text-slate-700">{inc.description || "No description."}</p>
        <div className="grid grid-cols-3 gap-3 text-xs">
          {[["User", inc.affected_username], ["Source IP", inc.affected_ip], ["Asset", inc.affected_asset]].map(([k, v]) => (
            <div key={k} className="rounded-xl border border-slate-200/60 bg-ink/40 p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">{k}</div>
              <div className="mt-0.5 truncate font-mono text-slate-900">{v || "—"}</div>
            </div>
          ))}
        </div>
        <div className="grid grid-cols-3 gap-3">
          <div>
            <FieldLabel>Status</FieldLabel>
            <Select value={inc.status} onChange={(e) => patch({ status: e.target.value })}>
              {["open", "investigating", "contained", "resolved", "closed"].map((s) => <option key={s}>{s}</option>)}
            </Select>
          </div>
          <div>
            <FieldLabel>Severity</FieldLabel>
            <Select value={inc.severity} onChange={(e) => patch({ severity: e.target.value })}>
              {["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}
            </Select>
          </div>
          <div>
            <FieldLabel>Assignee</FieldLabel>
            <Input defaultValue={inc.assignee} onBlur={(e) => e.target.value !== inc.assignee && patch({ assignee: e.target.value })} placeholder="username" />
          </div>
        </div>

        <div>
          <h4 className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-900"><ClipboardList className="h-4 w-4 text-cyan-300" /> Response playbook</h4>
          {inc.playbook.length === 0 ? (
            <div className="text-xs text-slate-500">No predefined playbook for this category. Use a custom action below.</div>
          ) : (
            <div className="space-y-1.5">
              {inc.playbook.map((p, i) => (
                <div key={p.action_type} className="flex items-center gap-3 rounded-xl border border-slate-200/60 bg-ink/30 px-3 py-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full bg-cyan-400/15 font-mono text-[11px] text-cyan-200">{i + 1}</span>
                  <span className="flex-1 text-xs text-slate-800">{p.label}</span>
                  <Button size="sm" variant="outline" disabled={!defaultTarget(p.action_type)} onClick={() => propose(p.action_type, defaultTarget(p.action_type))}
                    title={defaultTarget(p.action_type) ? undefined : "No target recorded on this incident"}>
                    <Zap className="h-3.5 w-3.5" /> Propose
                  </Button>
                </div>
              ))}
            </div>
          )}
          <div className="mt-3 flex gap-2">
            <Select value={custom.action_type} onChange={(e) => setCustom({ ...custom, action_type: e.target.value })} className="w-52">
              {["block_ip", "revoke_sessions", "lock_console_account", "disable_ad_user", "isolate_endpoint", "generate_acl"].map((t) => <option key={t}>{t}</option>)}
            </Select>
            <Input value={custom.target} onChange={(e) => setCustom({ ...custom, target: e.target.value })} placeholder="target (IP, user, host, CIDR)" />
            <Button size="sm" variant="violet" disabled={!custom.target} onClick={() => { propose(custom.action_type, custom.target); setCustom({ ...custom, target: "" }); }}>Propose</Button>
          </div>
        </div>

        <div>
          <h4 className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-900"><Zap className="h-4 w-4 text-violet-300" /> Response actions</h4>
          <div className="space-y-2">
            {(inc.actions || []).length === 0 && <div className="text-xs text-slate-500">No actions yet.</div>}
            {(inc.actions || []).map((a) => <ActionRow key={a.id} a={a} onChange={() => reload(true)} />)}
          </div>
        </div>

        <div>
          <h4 className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-900"><MessageSquare className="h-4 w-4 text-lime-300" /> Timeline</h4>
          <ol className="relative ml-2 space-y-3 border-l border-slate-200 pl-5">
            {(inc.timeline || []).map((t) => (
              <li key={t.id} className="relative">
                <span className={cn("absolute -left-[27px] top-1 h-3 w-3 rounded-full ring-4 ring-panel",
                  t.kind === "action" ? "bg-violet-400" : t.kind === "status" ? "bg-cyan-400" : t.kind === "system" ? "bg-slate-400" : "bg-lime-400")} />
                <div className="text-[11px] text-slate-400">{formatDateTime(t.created_at)} · <b className="text-slate-600">{t.author}</b> · {t.kind}</div>
                <div className="text-sm text-slate-800">{t.body}</div>
              </li>
            ))}
          </ol>
          <div className="mt-3 flex gap-2">
            <Textarea value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an analyst note…" className="min-h-[60px]" />
            <Button size="sm" disabled={!note.trim()} onClick={async () => { await runAction(() => postJson(`/api/sentinel/incidents/${id}/notes`, { body: note })); setNote(""); reload(true); }}>
              Add
            </Button>
          </div>
        </div>
      </div>
    </SlideOver>
  );
};

const CreateIncident: React.FC<{ open: boolean; onClose: () => void; onCreated: (id: number) => void }> = ({ open, onClose, onCreated }) => {
  const [f, setF] = useState({ title: "", description: "", category: "general", severity: "medium", affected_username: "", affected_ip: "", affected_asset: "" });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <Modal open={open} onClose={onClose} title="Open a security incident" subtitle="Manually created incidents are always treated as real.">
      <div className="space-y-3">
        <div><FieldLabel required>Title</FieldLabel><Input value={f.title} onChange={set("title")} /></div>
        <div><FieldLabel>Description</FieldLabel><Textarea value={f.description} onChange={set("description")} /></div>
        <div className="grid grid-cols-2 gap-3">
          <div><FieldLabel>Category</FieldLabel>
            <Select value={f.category} onChange={set("category")}>
              {["general", "brute_force", "suspicious_login", "malware", "lateral_movement", "policy_violation", "vulnerability"].map((c) => <option key={c}>{c}</option>)}
            </Select></div>
          <div><FieldLabel>Severity</FieldLabel>
            <Select value={f.severity} onChange={set("severity")}>{["low", "medium", "high", "critical"].map((c) => <option key={c}>{c}</option>)}</Select></div>
        </div>
        <div className="grid grid-cols-3 gap-3">
          <div><FieldLabel>User</FieldLabel><Input value={f.affected_username} onChange={set("affected_username")} /></div>
          <div><FieldLabel>IP</FieldLabel><Input value={f.affected_ip} onChange={set("affected_ip")} /></div>
          <div><FieldLabel>Asset</FieldLabel><Input value={f.affected_asset} onChange={set("affected_asset")} /></div>
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button disabled={f.title.length < 3} onClick={async () => {
            const r = await runAction(() => postJson<IncidentT>("/api/sentinel/incidents", f), "Incident opened.");
            if (r) onCreated(r.id);
          }}>Open incident</Button>
        </div>
      </div>
    </Modal>
  );
};
