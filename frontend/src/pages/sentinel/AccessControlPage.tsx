import React, { useState } from "react";
import { Check, KeyRound, Minus, Plus, ShieldCheck, UserCog } from "lucide-react";
import { Button, FieldLabel, Input, Modal, Select } from "@/components/ui/Primitives";
import { ErrorNote, Loading, PageHeader, Panel, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { cn, formatRelativeTime } from "@/lib/utils";

interface Role { role: string; description: string; permissions: string[] }
interface Operator { id: number; username: string; full_name: string; email: string; role: string; is_active: boolean; last_login: string | null; sessions: number }

const PERMS = ["directory:write", "zerotrust:write", "soc:write", "response:propose", "response:approve", "network:write", "vuln:write", "compliance:write", "backup:manage", "rbac:manage", "settings:write", "simulation:run"];

export const AccessControlPage: React.FC = () => {
  const { admin, can, permissions } = useAuth();
  const { data: roles } = useApi<{ items: Role[] }>("/api/sentinel/rbac/roles");
  const { data: ops, error, reload } = useApi<{ items: Operator[] }>(can("rbac:manage") ? "/api/sentinel/operators" : null);
  const [createOpen, setCreateOpen] = useState(false);
  const [resetFor, setResetFor] = useState<Operator | null>(null);

  return (
    <div>
      <PageHeader eyebrow="Role-based access control" title="Roles & Operators" icon={ShieldCheck}
        description="Least-privilege console roles. Every state-changing API call (including all Part 1 directory routes) is checked against the caller's role on the server."
        actions={can("rbac:manage") && <Button size="sm" onClick={() => setCreateOpen(true)}><Plus className="h-3.5 w-3.5" /> New operator</Button>} />
      <ErrorNote error={error} />

      <MfaPanel />
      <Panel className="mb-4" title="You" subtitle={`${admin?.full_name} · ${admin?.role}`}>
        <div className="flex flex-wrap gap-1.5">
          {permissions.length === 0 ? <span className="text-xs text-slate-500">Read-only access</span> :
            permissions.map((p) => <span key={p} className="rounded-md bg-cyan-400/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200 ring-1 ring-cyan-400/25">{p}</span>)}
        </div>
      </Panel>

      <Panel title="Permission matrix" bodyClassName="p-0 overflow-x-auto">
        {!roles ? <Loading /> : (
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="px-5 py-3">Role</th>
                {PERMS.map((p) => <th key={p} className="px-1 py-3 text-center font-mono text-[10px] font-medium"><span className="inline-block -rotate-45 whitespace-nowrap">{p}</span></th>)}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/40">
              {roles.items.map((r) => (
                <tr key={r.role} className={cn(r.role === admin?.role && "bg-cyan-400/5")}>
                  <td className="px-5 py-3"><div className="font-semibold text-slate-900">{r.role}</div><div className="max-w-xs text-[11px] text-slate-500">{r.description}</div></td>
                  {PERMS.map((p) => (
                    <td key={p} className="text-center">
                      {r.permissions.includes(p) ? <Check className="mx-auto h-4 w-4 text-lime-300" /> : <Minus className="mx-auto h-3.5 w-3.5 text-slate-300" />}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      {can("rbac:manage") && (
        <Panel className="mt-4" title="Console operators" bodyClassName="p-0">
          {!ops ? <Loading /> : (
            <table className="w-full text-sm">
              <thead className="text-left text-[11px] uppercase tracking-wider text-slate-500">
                <tr><th className="px-5 py-2.5">Operator</th><th>Role</th><th>Status</th><th>Sessions</th><th>Last sign-in</th><th className="px-5" /></tr>
              </thead>
              <tbody className="divide-y divide-slate-200/40">
                {ops.items.map((o) => (
                  <tr key={o.id}>
                    <td className="px-5 py-2.5"><div className="font-medium text-slate-900">{o.full_name}</div><div className="font-mono text-[11px] text-slate-400">@{o.username} · {o.email}</div></td>
                    <td>
                      <Select value={o.role} className="h-8 w-48 text-xs" disabled={o.id === admin?.id}
                        onChange={async (e) => { await runAction(() => postJson(`/api/sentinel/operators/${o.id}`, { role: e.target.value }, "PATCH"), "Role updated; operator must sign in again."); reload(true); }}>
                        {(roles?.items || []).map((r) => <option key={r.role}>{r.role}</option>)}
                      </Select>
                    </td>
                    <td>
                      <button disabled={o.id === admin?.id}
                        onClick={async () => { await runAction(() => postJson(`/api/sentinel/operators/${o.id}`, { is_active: !o.is_active }, "PATCH"), o.is_active ? "Operator disabled." : "Operator enabled."); reload(true); }}
                        className={cn("rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ring-inset disabled:cursor-not-allowed",
                          o.is_active ? "bg-lime-400/10 text-lime-200 ring-lime-400/30" : "bg-rose-500/10 text-rose-300 ring-rose-400/30")}>
                        {o.is_active ? "active" : "disabled"}
                      </button>
                    </td>
                    <td className="font-mono text-xs text-slate-600">{o.sessions}</td>
                    <td className="text-xs text-slate-500">{formatRelativeTime(o.last_login)}</td>
                    <td className="px-5 text-right"><Button size="sm" variant="ghost" onClick={() => setResetFor(o)}><KeyRound className="h-3.5 w-3.5" /></Button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>
      )}
      <CreateOperator open={createOpen} roles={roles?.items || []} onClose={() => setCreateOpen(false)} onDone={() => { setCreateOpen(false); reload(true); }} />
      <ResetPassword op={resetFor} onClose={() => setResetFor(null)} />
    </div>
  );
};

const CreateOperator: React.FC<{ open: boolean; roles: Role[]; onClose: () => void; onDone: () => void }> = ({ open, roles, onClose, onDone }) => {
  const [f, setF] = useState({ username: "", full_name: "", email: "", role: "Security Analyst", password: "" });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <Modal open={open} onClose={onClose} title="Create console operator" subtitle="Password: 10+ chars with upper, lower, number and symbol.">
      <div className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <div><FieldLabel required>Username</FieldLabel><Input value={f.username} onChange={set("username")} /></div>
          <div><FieldLabel required>Full name</FieldLabel><Input value={f.full_name} onChange={set("full_name")} /></div>
        </div>
        <div><FieldLabel required>Email</FieldLabel><Input value={f.email} onChange={set("email")} /></div>
        <div><FieldLabel>Role</FieldLabel><Select value={f.role} onChange={set("role")}>{roles.map((r) => <option key={r.role}>{r.role}</option>)}</Select></div>
        <div><FieldLabel required>Initial password</FieldLabel><Input type="password" value={f.password} onChange={set("password")} /></div>
        <div className="flex justify-end gap-2 pt-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button onClick={async () => { const r = await runAction(() => postJson("/api/sentinel/operators", f), "Operator created."); if (r) onDone(); }}><UserCog className="h-4 w-4" /> Create</Button>
        </div>
      </div>
    </Modal>
  );
};

const ResetPassword: React.FC<{ op: Operator | null; onClose: () => void }> = ({ op, onClose }) => {
  const [pw, setPw] = useState("");
  return (
    <Modal open={!!op} onClose={onClose} title={`Reset password · ${op?.username}`} subtitle="The operator's sessions are revoked.">
      <Input type="password" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="New password" />
      <div className="mt-4 flex justify-end gap-2">
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button disabled={pw.length < 10} onClick={async () => { const r = await runAction(() => postJson(`/api/sentinel/operators/${op!.id}`, { password: pw }, "PATCH"), "Password reset."); if (r) { setPw(""); onClose(); } }}>Reset</Button>
      </div>
    </Modal>
  );
};

const MfaPanel: React.FC = () => {
  const { data, reload } = useApi<{ enabled: boolean }>("/api/auth/mfa/status");
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState("");
  return (
    <Panel className="mb-4" title="Two-factor authentication (console)" subtitle="TOTP (RFC 6238) for your operator account. Works with Google Authenticator, Microsoft Authenticator, Aegis, 1Password.">
      {!data ? <Loading /> : data.enabled ? (
        <div className="flex flex-col gap-2 md:flex-row md:items-center">
          <span className="rounded-full bg-lime-400/10 px-2.5 py-1 text-xs font-semibold text-lime-300 ring-1 ring-lime-400/30">MFA enabled</span>
          <Input type="password" placeholder="Password to disable" value={pw} onChange={(e) => setPw(e.target.value)} className="md:max-w-xs" />
          <Button size="sm" variant="outline" disabled={!pw} onClick={async () => { const r = await runAction(() => postJson("/api/auth/mfa/disable", { password: pw }), "MFA disabled."); if (r) { setPw(""); reload(true); } }}>Disable</Button>
        </div>
      ) : setup ? (
        <div className="space-y-3">
          <div className="text-sm text-slate-700">Add this key to your authenticator app (manual entry, time-based), then enter the current code.</div>
          <code className="block break-all rounded-xl bg-slate-950 px-3 py-2 font-mono text-sm tracking-wider text-lime-300">{setup.secret.match(/.{1,4}/g)?.join(" ")}</code>
          <div className="break-all font-mono text-[10px] text-slate-400">{setup.otpauth_uri}</div>
          <div className="flex gap-2">
            <Input value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="123456" className="max-w-[160px] text-center font-mono tracking-[0.3em]" />
            <Button size="sm" disabled={code.length !== 6} onClick={async () => { const r = await runAction(() => postJson("/api/auth/mfa/enable", { code }), "MFA enabled - you will be asked for a code at sign-in."); if (r) { setSetup(null); setCode(""); reload(true); } }}>Verify & enable</Button>
          </div>
        </div>
      ) : (
        <Button size="sm" variant="violet" onClick={async () => { const r = await runAction(() => postJson<{ secret: string; otpauth_uri: string }>("/api/auth/mfa/setup")); if (r) setSetup(r); }}><KeyRound className="h-3.5 w-3.5" /> Set up MFA</Button>
      )}
    </Panel>
  );
};
