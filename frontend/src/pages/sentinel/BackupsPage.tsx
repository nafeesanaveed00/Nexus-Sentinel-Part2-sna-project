import React, { useState } from "react";
import { CheckCircle2, DatabaseBackup, Download, HardDrive, History, Loader2, Plus, ShieldCheck, Trash2, XCircle } from "lucide-react";
import { Button, Input } from "@/components/ui/Primitives";
import { Empty, ErrorNote, Loading, PageHeader, Panel, StatTile, downloadFile, postJson, runAction, useApi } from "@/components/ui/sentinel";
import { useAuth } from "@/context/AuthContext";
import { formatDateTime } from "@/lib/utils";
import type { BackupT } from "@/types/sentinel";

const mb = (b: number) => `${(b / 1024 / 1024).toFixed(2)} MB`;

export const BackupsPage: React.FC = () => {
  const { can, refreshAuth } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: BackupT[]; disk: { total_bytes: number; free_bytes: number; db_bytes: number } }>("/api/sentinel/backups");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const manage = can("backup:manage");
  const items = data?.items || [];

  const act = async (key: string, fn: () => Promise<unknown>, msg: string) => {
    setBusy(key);
    await runAction(fn, msg);
    setBusy(null);
    reload(true);
  };

  return (
    <div>
      <PageHeader eyebrow="Backup and recovery" title="Backup & Recovery" icon={DatabaseBackup}
        description="Consistent online SQLite snapshots with SHA-256 checksums and integrity verification. Every restore first takes an automatic safety backup." />
      <ErrorNote error={error} />
      <div className="mb-4 grid grid-cols-2 gap-4 md:grid-cols-4">
        <StatTile label="Backups" value={items.length} icon={DatabaseBackup} accent="cyan" />
        <StatTile label="Verified OK" value={items.filter((b) => b.last_verify_ok).length} icon={ShieldCheck} accent="lime" delay={50} />
        <StatTile label="Database size (KB)" value={Math.round((data?.disk.db_bytes || 0) / 1024)} icon={HardDrive} accent="violet" delay={100} />
        <StatTile label="Disk free (GB)" value={Math.round((data?.disk.free_bytes || 0) / 1024 ** 3)} icon={HardDrive} accent="amber" delay={150} />
      </div>
      {manage && (
        <Panel className="mb-4" title="Create backup">
          <div className="flex flex-col gap-2 md:flex-row">
            <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Optional note, e.g. before demo / before policy change" />
            <Button disabled={!!busy} onClick={() => act("new", async () => { await postJson("/api/sentinel/backups", { note }); setNote(""); }, "Backup created.")}>
              {busy === "new" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />} Back up now
            </Button>
          </div>
        </Panel>
      )}
      <Panel title="Backup catalogue" bodyClassName="p-0">
        {loading && !data ? <Loading /> : items.length === 0 ? <Empty title="No backups yet" hint="Create one to satisfy compliance controls DAT-02 and DAT-03." icon={History} /> : (
          <div className="divide-y divide-slate-200/40">
            {items.map((b) => (
              <div key={b.filename} className="flex flex-col gap-2 px-5 py-3 md:flex-row md:items-center">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm text-slate-900">{b.filename}</span>
                    <span className="rounded-md bg-slate-100/60 px-1.5 py-0.5 text-[10px] uppercase text-slate-500">{b.kind.replace("_", " ")}</span>
                    {b.last_verify_ok === true && <span className="flex items-center gap-1 text-[11px] text-lime-300"><CheckCircle2 className="h-3.5 w-3.5" /> verified</span>}
                    {b.last_verify_ok === false && <span className="flex items-center gap-1 text-[11px] text-rose-300"><XCircle className="h-3.5 w-3.5" /> failed verification</span>}
                  </div>
                  <div className="text-xs text-slate-500">{formatDateTime(b.created_at)} · {mb(b.size_bytes)} · by {b.created_by}{b.note ? ` · ${b.note}` : ""}</div>
                  <div className="truncate font-mono text-[10px] text-slate-400">sha256 {b.sha256}</div>
                </div>
                {manage && (
                  <div className="flex shrink-0 gap-1.5">
                    <Button size="sm" variant="outline" disabled={!!busy} onClick={() => act(`v${b.filename}`, async () => {
                      const r = await postJson<{ ok: boolean; integrity: string }>(`/api/sentinel/backups/${b.filename}/verify`);
                      if (!r.ok) throw new Error(`Verification failed: ${r.integrity}`);
                    }, "Checksum and integrity OK.")}>Verify</Button>
                    <Button size="sm" variant="outline" onClick={() => runAction(() => downloadFile(`/api/sentinel/backups/${b.filename}/download`, b.filename))}><Download className="h-3.5 w-3.5" /></Button>
                    <Button size="sm" variant="violet" disabled={!!busy} onClick={() => {
                      if (!confirm(`Restore ${b.filename}? Current data will be replaced (a safety backup is taken first). You may need to sign in again.`)) return;
                      act(`r${b.filename}`, async () => { await postJson(`/api/sentinel/backups/${b.filename}/restore`); await refreshAuth(); }, "Database restored.");
                    }}>Restore</Button>
                    <Button size="sm" variant="ghost" disabled={!!busy} onClick={() => {
                      if (!confirm(`Delete ${b.filename}?`)) return;
                      act(`d${b.filename}`, () => postJson(`/api/sentinel/backups/${b.filename}`, undefined, "DELETE"), "Backup deleted.");
                    }}><Trash2 className="h-3.5 w-3.5" /></Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>
      <p className="mt-3 text-xs text-slate-500">Shell alternative: <code className="rounded bg-ink/60 px-1.5 py-0.5 text-cyan-200">scripts/backup.sh</code> creates the same snapshot from cron.</p>
    </div>
  );
};
