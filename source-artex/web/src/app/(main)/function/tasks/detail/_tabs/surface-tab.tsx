"use client";

import * as React from "react";

import {
  BrainIcon,
  DatabaseIcon,
  FileCode2Icon,
  GlobeIcon,
  NetworkIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerCogIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { TaskHypothesis, TaskSurfaceSnapshot } from "@/lib/types";

const LAYER_ICONS: Record<string, React.ReactNode> = {
  dns: <GlobeIcon className="size-4 text-sky-500" />,
  firewall: <ShieldCheckIcon className="size-4 text-emerald-500" />,
  db: <DatabaseIcon className="size-4 text-amber-500" />,
  process: <ServerCogIcon className="size-4 text-violet-500" />,
  files: <FileCode2Icon className="size-4 text-rose-500" />,
};

function statusBadgeVariant(s: string): "default" | "secondary" | "destructive" | "outline" {
  if (s === "critical_gap") return "destructive";
  if (s === "needs_hardening" || s === "attention") return "outline";
  if (s === "unknown") return "secondary";
  return "default";
}

export function SurfaceTab({ taskId }: { taskId: string }) {
  const [surface, setSurface] = React.useState<TaskSurfaceSnapshot | null>(null);
  const [hypotheses, setHypotheses] = React.useState<TaskHypothesis[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [rebuilding, setRebuilding] = React.useState(false);

  const [newTitle, setNewTitle] = React.useState("");
  const [newLayer, setNewLayer] = React.useState<"dns" | "firewall" | "db" | "process" | "files">("process");
  const [newClass, setNewClass] = React.useState("");
  const [creatingHyp, setCreatingHyp] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!taskId) return;
    setLoading(true);
    try {
      const [s, h] = await Promise.all([api.taskSurface(taskId), api.taskHypotheses(taskId)]);
      setSurface(s);
      setHypotheses(h.hypotheses ?? []);
    } catch (e) {
      toast.error(`Failed to load surface map: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function rebuild() {
    setRebuilding(true);
    try {
      const res = await api.rebuildTaskSurface(taskId);
      setSurface(res);
      toast.success("Read-only surface exposure map rebuilt");
    } catch (e) {
      toast.error(`Rebuild failed: ${(e as Error).message}`);
    } finally {
      setRebuilding(false);
    }
  }

  async function addHypothesis(e: React.FormEvent) {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setCreatingHyp(true);
    try {
      await api.createTaskHypothesis(taskId, {
        title: newTitle.trim(),
        surface_layer: newLayer,
        weakspot_class: newClass.trim(),
        confidence: "inferred",
      });
      setNewTitle("");
      setNewClass("");
      await load();
      toast.success("Hypothesis added to brainstorming board");
    } catch (err) {
      toast.error(`Failed to add hypothesis: ${(err as Error).message}`);
    } finally {
      setCreatingHyp(false);
    }
  }

  async function setHypStatus(hid: number, status: string) {
    try {
      await api.updateTaskHypothesis(taskId, hid, { status });
      await load();
    } catch (err) {
      toast.error(`Update failed: ${(err as Error).message}`);
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <NetworkIcon className="size-4 text-sky-500" />
              5-Layer Read-Only Surface &amp; Exposure Map
            </CardTitle>
            <CardDescription>
              Authoritative topology across DNS, Firewall/WAF, Database Posture, Process/Services, and Files/Storage —
              strictly read-only segmentation modeling (zero lateral movement or exploitation).
            </CardDescription>
          </div>
          <div className="flex gap-2">
            <Button size="sm" variant="outline" onClick={() => void rebuild()} disabled={rebuilding}>
              {rebuilding ? "Rebuilding…" : "Rebuild Links"}
            </Button>
            <Button size="icon-sm" variant="ghost" onClick={() => void load()} disabled={loading} aria-label="Refresh surface map">
              <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-5">
            {(surface?.layers ?? []).map((layer) => (
              <div key={layer.key} className="flex flex-col justify-between rounded-lg border p-3 text-xs">
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-semibold">
                      {LAYER_ICONS[layer.key]}
                      <span>{layer.title}</span>
                    </div>
                    <Badge variant={statusBadgeVariant(layer.status)} className="shrink-0 text-[10px]">
                      {layer.status.replace("_", " ")}
                    </Badge>
                  </div>
                  <div className="rounded bg-muted/50 px-2 py-1 text-[11px] font-medium">{layer.target_box}</div>
                  <div className="flex gap-3 text-[11px] text-muted-foreground tabular-nums">
                    <span>Assets: {layer.asset_count}</span>
                    <span>Findings: {layer.finding_count}</span>
                  </div>
                  {layer.sample_assets && layer.sample_assets.length > 0 && (
                    <div className="space-y-0.5 font-mono text-[10px] text-muted-foreground">
                      {layer.sample_assets.slice(0, 3).map((a) => (
                        <div key={a} className="truncate" title={a}>
                          • {a}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
                <p className="mt-2 border-t pt-2 text-[10px] text-muted-foreground">{layer.recommendation}</p>
              </div>
            ))}
          </div>

          {surface?.db_posture && surface.db_posture.length > 0 && (
            <div className="rounded-lg border p-3">
              <div className="mb-2 flex items-center gap-2 text-xs font-semibold">
                <DatabaseIcon className="size-3.5 text-amber-500" />
                NETWORK DB → Access, Encryption &amp; Backup Posture
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
                {surface.db_posture.map((item) => (
                  <div key={item.control} className="rounded-md border p-2 text-[11px]">
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-medium">{item.control}</span>
                      <Badge variant={statusBadgeVariant(item.status)} className="text-[9px]">
                        {item.status.replace("_", " ")}
                      </Badge>
                    </div>
                    <p className="mt-1 text-muted-foreground">{item.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <BrainIcon className="size-4 text-violet-500" />
            Brainstorming Hypotheses &amp; Weakspot Board
          </CardTitle>
          <CardDescription>
            Deterministic 0–100 priority-ranked hypotheses linking Planner brainstorming, Brain KB references, and
            hardening gaps across the 5 layers.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={addHypothesis} className="flex flex-wrap gap-2">
            <Input
              className="min-w-56 flex-1"
              placeholder="Add weakspot hypothesis (e.g., verify DMARC p=reject on root domain)..."
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
            />
            <NativeSelect
              value={newLayer}
              onChange={(e) => setNewLayer(e.target.value as "dns" | "firewall" | "db" | "process" | "files")}
            >
              <NativeSelectOption value="dns">dns</NativeSelectOption>
              <NativeSelectOption value="firewall">firewall</NativeSelectOption>
              <NativeSelectOption value="db">db</NativeSelectOption>
              <NativeSelectOption value="process">process</NativeSelectOption>
              <NativeSelectOption value="files">files</NativeSelectOption>
            </NativeSelect>
            <Input
              className="w-40"
              placeholder="Class (optional)"
              value={newClass}
              onChange={(e) => setNewClass(e.target.value)}
            />
            <Button type="submit" size="sm" disabled={creatingHyp || !newTitle.trim()}>
              <PlusIcon className="size-3.5" /> Add
            </Button>
          </form>

          {hypotheses.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              No structured hypotheses recorded yet. The Planner logs ranked hypotheses via{" "}
              <code className="font-mono">record_hypotheses</code> during brainstorming rounds.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Score</TableHead>
                  <TableHead>Layer</TableHead>
                  <TableHead>Hypothesis</TableHead>
                  <TableHead>Confidence</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {hypotheses.map((h) => (
                  <TableRow key={h.id}>
                    <TableCell className="font-mono text-xs tabular-nums">{h.priority_score.toFixed(1)}</TableCell>
                    <TableCell>
                      <Badge variant="secondary" className="font-mono text-[10px]">
                        {h.surface_layer}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-md text-xs">
                      <div className="font-medium">{h.title}</div>
                      {h.rationale && <div className="text-[11px] text-muted-foreground">{h.rationale}</div>}
                      {h.kb_refs && h.kb_refs.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1">
                          {h.kb_refs.map((ref) => (
                            <Badge key={ref} variant="outline" className="font-mono text-[9px]">
                              {ref}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="text-xs">{h.confidence}</TableCell>
                    <TableCell>
                      <NativeSelect value={h.status} onChange={(e) => void setHypStatus(h.id, e.target.value)}>
                        <NativeSelectOption value="brainstormed">brainstormed</NativeSelectOption>
                        <NativeSelectOption value="dispatched">dispatched</NativeSelectOption>
                        <NativeSelectOption value="verified">verified</NativeSelectOption>
                        <NativeSelectOption value="refuted">refuted</NativeSelectOption>
                        <NativeSelectOption value="deferred">deferred</NativeSelectOption>
                      </NativeSelect>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Read-Only Segmentation &amp; Choke-Point Links</CardTitle>
          <CardDescription>
            Theoretical exposure boundaries inferred strictly from observed assets and confirmed findings.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {(surface?.exposure_links?.length ?? 0) === 0 ? (
            <p className="text-xs text-muted-foreground">
              No cross-layer exposure links yet. Run discovery or click <strong>Rebuild Links</strong>.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Boundary</TableHead>
                  <TableHead>Relation</TableHead>
                  <TableHead>Risk Note</TableHead>
                  <TableHead>Recommended Control</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(surface?.exposure_links ?? []).map((l, idx) => (
                  <TableRow key={l.id || idx}>
                    <TableCell className="font-mono text-xs whitespace-nowrap">
                      {l.src_layer} → {l.dst_layer}
                    </TableCell>
                    <TableCell>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {l.relation}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">{l.risk_note}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{l.control_gap}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
