"use client";

import * as React from "react";
import Link from "next/link";

import { BotIcon, MinusIcon, PauseIcon, PlayIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api, openAuthedEventSource } from "@/lib/api";
import type { TaskSwarmStatus } from "@/lib/types";

const WAVE_LABELS: Record<number, string> = {
  0: "W0 Preflight",
  1: "W1 ASM/Recon",
  2: "W2 Svc/Cloud",
  3: "W3 Web/API",
  4: "W4 Screen/SAST",
  5: "W5 Verify",
  6: "W6 Purple",
};

export function SwarmStatusCard({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskSwarmStatus | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [sseLive, setSseLive] = React.useState(false);
  const [busyRole, setBusyRole] = React.useState<string | null>(null);
  const refreshTimer = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = React.useCallback(async () => {
    if (!taskId) return;
    setLoading(true);
    try {
      const res = await api.taskSwarm(taskId);
      setData(res);
    } catch {
      // keep previous snapshot on transient errors
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  const scheduleRefresh = React.useCallback(() => {
    if (refreshTimer.current) return;
    refreshTimer.current = setTimeout(() => {
      refreshTimer.current = null;
      void load();
    }, 600);
  }, [load]);

  React.useEffect(() => {
    void load();
    const closeSSE = openAuthedEventSource(
      `/api/exploration/activity/stream?task=${encodeURIComponent(taskId)}&since=0`,
      (es) => {
        es.onopen = () => setSseLive(true);
        es.onmessage = () => scheduleRefresh();
        es.onerror = () => setSseLive(false);
      },
      () => setSseLive(false),
    );
    const timer = setInterval(() => {
      void load();
    }, 10000);
    return () => {
      clearInterval(timer);
      if (refreshTimer.current) {
        clearTimeout(refreshTimer.current);
        refreshTimer.current = null;
      }
      closeSSE();
    };
  }, [taskId, load, scheduleRefresh]);

  async function togglePause(roleKey: string, nextPaused: boolean) {
    setBusyRole(roleKey);
    try {
      await api.updateTaskSwarmRole(taskId, roleKey, { paused: nextPaused });
      await load();
      toast.success(nextPaused ? `Paused ${roleKey}` : `Resumed ${roleKey}`);
    } catch (e) {
      toast.error(`Failed to update ${roleKey}: ${(e as Error).message}`);
    } finally {
      setBusyRole(null);
    }
  }

  async function adjustCap(roleKey: string, currentCap: number, delta: number) {
    const nextCap = Math.max(1, Math.min(16, (currentCap > 0 ? currentCap : 1) + delta));
    setBusyRole(roleKey);
    try {
      await api.updateTaskSwarmRole(taskId, roleKey, { max_concurrent: nextCap });
      await load();
    } catch (e) {
      toast.error(`Failed to scale ${roleKey}: ${(e as Error).message}`);
    } finally {
      setBusyRole(null);
    }
  }

  const roles = data?.roles ?? [];
  const waves = (data?.waves ?? []).filter((w) => w.queued + w.active + w.done + w.failed > 0 || w.wave <= 6);

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <BotIcon className="size-4 text-violet-500" /> Swarm Specialists
            <Badge variant={sseLive ? "default" : "secondary"} className="text-[10px]">
              {sseLive ? "Live SSE" : "Polling"}
            </Badge>
          </CardTitle>
          <CardDescription>
            Per-role concurrency, pause/resume controls, wave gating progress, and queue depth (pool size:{" "}
            {data?.total_workers ?? "—"})
          </CardDescription>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link href="/system/agents">Manage Agents</Link>
          </Button>
          <Button variant="ghost" size="icon-sm" onClick={() => void load()} disabled={loading} aria-label="Refresh Swarm status">
            <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {waves.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {waves.map((w) => {
              const total = w.queued + w.active + w.done + w.failed;
              return (
                <div key={w.wave} className="rounded-md border px-2.5 py-1 text-[11px] tabular-nums">
                  <span className="font-medium">{WAVE_LABELS[w.wave] ?? `W${w.wave}`}</span>{" "}
                  <span className="text-muted-foreground">
                    {w.done}/{total}
                    {w.active > 0 ? ` · ${w.active} run` : ""}
                    {w.queued > 0 ? ` · ${w.queued} q` : ""}
                  </span>
                  {w.gate_ready === false && (
                    <span className="ml-1.5 text-[10px] text-amber-600 dark:text-amber-400" title={w.gate_reason}>
                      wait
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {roles.length === 0 ? (
          <p className="text-sm text-muted-foreground">Loading Swarm status…</p>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {roles.map((r) => {
              const capLabel = r.max_concurrent > 0 ? `${r.active}/${r.max_concurrent}` : `${r.active}/pool`;
              const isBusy = busyRole === r.key;
              return (
                <div
                  key={r.key}
                  className={r.paused ? "rounded-lg border border-dashed p-3 text-sm opacity-75" : "rounded-lg border p-3 text-sm"}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium" title={r.description || r.name}>
                      {r.name}
                    </span>
                    <Badge
                      variant={r.paused ? "outline" : r.active > 0 ? "default" : "secondary"}
                      className="shrink-0 tabular-nums"
                    >
                      {r.paused ? "Paused" : capLabel}
                    </Badge>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-muted-foreground">{r.key}</div>
                  {r.skills && r.skills.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {r.skills.slice(0, 4).map((sk) => (
                        <Badge key={sk} variant="secondary" className="px-1.5 py-0 text-[9px] font-mono">
                          {sk}
                        </Badge>
                      ))}
                      {r.skills.length > 4 && (
                        <span className="text-[9px] text-muted-foreground">+{r.skills.length - 4}</span>
                      )}
                    </div>
                  )}
                  <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground tabular-nums">
                    <span>Queued: {r.queued}</span>
                    <span>Done: {r.done}</span>
                    {r.failed > 0 && <span className="text-destructive">Failed: {r.failed}</span>}
                  </div>
                  <div className="mt-2 flex items-center justify-between gap-1 border-t pt-2">
                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        disabled={isBusy}
                        aria-label={r.paused ? `Resume ${r.key}` : `Pause ${r.key}`}
                        onClick={() => void togglePause(r.key, !r.paused)}
                      >
                        {r.paused ? <PlayIcon className="size-3.5" /> : <PauseIcon className="size-3.5" />}
                      </Button>
                    </div>
                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        disabled={isBusy || r.max_concurrent <= 1}
                        aria-label={`Decrease concurrency for ${r.key}`}
                        onClick={() => void adjustCap(r.key, r.max_concurrent, -1)}
                      >
                        <MinusIcon className="size-3" />
                      </Button>
                      <span className="w-6 text-center font-mono text-[11px] tabular-nums">
                        {r.max_concurrent > 0 ? r.max_concurrent : "∞"}
                      </span>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        disabled={isBusy || r.max_concurrent >= 16}
                        aria-label={`Increase concurrency for ${r.key}`}
                        onClick={() => void adjustCap(r.key, r.max_concurrent, 1)}
                      >
                        <PlusIcon className="size-3" />
                      </Button>
                    </div>
                  </div>
                  {r.workers.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {r.workers.map((w) => (
                        <Badge key={w} variant="outline" className="text-[10px] font-mono">
                          {w}
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
