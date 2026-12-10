import React, { useState } from "react";
import { Ban, Bot, ShieldCheck, Users, Zap } from "lucide-react";
import { Button, FieldLabel, Input, Select } from "@/components/ui/Primitives";
import {
  DataOriginBadge, Empty, ErrorNote, Loading, PageHeader, Panel, Tabs, postJson, runAction, useApi,
} from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatDateTime } from "@/lib/utils";
import type { ActionT, SentinelSettingsT } from "@/types/sentinel";
import { ActionRow } from "./IncidentsPage";

interface BlockT { id: number; ip_address: string; reason: string; created_by: string; created_at: string; expires_at: string | null; active: boolean; is_simulated: boolean }

const Toggle: React.FC<{ on: boolean; onChange: (v: boolean) => void; disabled?: boolean }> = ({ on, onChange, disabled }) => (
  <button disabled={disabled} onClick={() => onChange(!on)} role="switch" aria-checked={on}
    className={cn("relative h-6 w-11 shrink-0 rounded-full transition disabled:opacity-50", on ? "bg-cyan-400 shadow-glow" : "bg-slate-300")}>
    <span className={cn("absolute top-0.5 h-5 w-5 rounded-full bg-ink transition-all", on ? "left-[22px]" : "left-0.5")} />
  </button>
);

export const ResponsePage: React.FC = () => {
  const { can } = useAuth();
  const [tab, setTab] = useState("proposed");
  const { data: actions, error, loading, reload } = useApi<{ items: ActionT[] }>(`/api/sentinel/response/actions?status=${tab}`, [], 8000);
  const { data: blocks, reload: reloadBlocks } = useApi<{ items: BlockT[] }>("/api/sentinel/blocked-ips", [], 15000);
  const { data: settings, reload: reloadSettings } = useApi<SentinelSettingsT>("/api/sentinel/settings");
  const [manual, setManual] = useState({ action_type: "block_ip", target: "", rationale: "" });

  const saveSetting = async (patch: Partial<SentinelSettingsT>) => {
    await runAction(() => postJson("/api/sentinel/settings", patch, "PUT"), "Response policy updated.");
    reloadSettings(true);
  };

  return (
    <div>
      <PageHeader eyebrow="Controlled automated incident response" title="Response Center" icon={Zap}
        description="Every action goes proposed → approved → executed, with rollback for reversible actions. Network containment is generated as Cisco IOS for an engineer to review; nothing is pushed to devices automatically." />
      <ErrorNote error={error} />

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="Automation guard rails" className="xl:col-span-1">
          {!settings ? <Loading /> : (
            <div className="space-y-4">
              <div className="flex items-start gap-3">
                <Bot className="mt-0.5 h-5 w-5 text-violet-300" />
                <div className="flex-1">
                  <div className="text-sm font-semibold text-slate-900">Auto-execute IP blocks</div>
                  <div className="text-xs text-slate-500">When on, the brute-force playbook blocks the attacking source for {settings.auto_block_minutes} min without waiting. Loopback is always exempt. Only IP blocks can run automatically.</div>
                </div>
                <Toggle on={settings.auto_response_enabled} disabled={!can("settings:write")} onChange={(v) => saveSetting({ auto_response_enabled: v })} />
              </div>
              <div className="flex items-start gap-3">
                <Users className="mt-0.5 h-5 w-5 text-cyan-300" />
                <div className="flex-1">
                  <div className="text-sm font-semibold text-slate-900">Two-person rule</div>
                  <div className="text-xs text-slate-500">The operator who proposed an action cannot approve it.</div>
                </div>
                <Toggle on={settings.require_two_person_approval} disabled={!can("settings:write")} onChange={(v) => saveSetting({ require_two_person_approval: v })} />
              </div>
              <div>
                <FieldLabel>Auto-block duration (minutes, 0 = permanent)</FieldLabel>
                <Input type="number" defaultValue={settings.auto_block_minutes} disabled={!can("settings:write")}
                  onBlur={(e) => +e.target.value !== settings.auto_block_minutes && saveSetting({ auto_block_minutes: +e.target.value })} />
              </div>
              <div className="rounded-xl border border-cyan-400/20 bg-cyan-400/5 p-3 text-[11px] text-cyan-100/90">
                <ShieldCheck className="mr-1 inline h-3.5 w-3.5" />
                Safeguards: loopback never blocked · cannot disable yourself or the last Enterprise Administrator · simulated incidents run as dry runs.
              </div>
            </div>
          )}
        </Panel>

        <Panel title="Response queue" className="xl:col-span-2" actions={
          <Tabs value={tab} onChange={setTab} tabs={[
            { id: "proposed", label: "Awaiting approval" }, { id: "executed", label: "Executed" }, { id: "all", label: "All" },
          ]} />
        }>
          {loading && !actions ? <Loading /> : (actions?.items || []).length === 0 ? (
            <Empty title={tab === "proposed" ? "Nothing awaiting approval" : "No actions"} />
          ) : (
            <div className="max-h-[520px] space-y-2 overflow-y-auto pr-1">
              {actions!.items.map((a) => <ActionRow key={a.id} a={a} onChange={() => { reload(true); reloadBlocks(true); }} />)}
            </div>
          )}
          {can("response:propose") && (
            <div className="mt-4 border-t border-slate-200/60 pt-4">
              <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500">Propose a standalone action</div>
              <div className="flex flex-col gap-2 md:flex-row">
                <Select value={manual.action_type} onChange={(e) => setManual({ ...manual, action_type: e.target.value })} className="md:w-52">
                  {["block_ip", "revoke_sessions", "lock_console_account", "disable_ad_user", "isolate_endpoint", "generate_acl"].map((t) => <option key={t}>{t}</option>)}
                </Select>
                <Input placeholder="target" value={manual.target} onChange={(e) => setManual({ ...manual, target: e.target.value })} />
                <Input placeholder="rationale" value={manual.rationale} onChange={(e) => setManual({ ...manual, rationale: e.target.value })} />
                <Button disabled={!manual.target} onClick={async () => {
                  const r = await runAction(() => postJson("/api/sentinel/response/actions", manual), "Action proposed.");
                  if (r) { setManual({ ...manual, target: "", rationale: "" }); setTab("proposed"); reload(true); }
                }}>Propose</Button>
              </div>
            </div>
          )}
        </Panel>
      </div>

      <Panel className="mt-4" title="Blocked IP addresses" subtitle="Enforced on every SENTINEL API request" bodyClassName="p-0">
        {(blocks?.items || []).length === 0 ? <Empty title="No blocks" icon={Ban} /> : (
          <table className="w-full text-sm">
            <thead className="text-left text-[11px] uppercase tracking-wider text-slate-500">
              <tr><th className="px-5 py-2.5">IP</th><th>Reason</th><th>By</th><th>Created</th><th>Expires</th><th>State</th><th className="px-5" /></tr>
            </thead>
            <tbody className="divide-y divide-slate-200/40">
              {blocks!.items.map((b) => (
                <tr key={b.id}>
                  <td className="px-5 py-2 font-mono text-rose-300">{b.ip_address} {b.is_simulated && <DataOriginBadge simulated compact className="ml-1" />}</td>
                  <td className="max-w-xs truncate text-xs text-slate-600">{b.reason}</td>
                  <td className="text-xs text-slate-500">{b.created_by}</td>
                  <td className="text-xs text-slate-500">{formatDateTime(b.created_at)}</td>
                  <td className="text-xs text-slate-500">{b.expires_at ? formatDateTime(b.expires_at) : "never"}</td>
                  <td>{b.active ? <span className="text-xs font-semibold text-rose-300">ACTIVE</span> : <span className="text-xs text-slate-400">released</span>}</td>
                  <td className="px-5 text-right">
                    {b.active && can("response:approve") && (
                      <Button size="sm" variant="ghost" onClick={async () => { await runAction(() => postJson(`/api/sentinel/blocked-ips/${b.id}/release`), "IP released."); reloadBlocks(true); }}>Release</Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
};
