"use client";

import * as React from "react";
import Link from "next/link";

import { BotIcon, RefreshCwIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { TaskSwarmStatus } from "@/lib/types";

export function SwarmStatusCard({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<TaskSwarmStatus | null>(null);
  const [loading, setLoading] = React.useState(false);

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

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => {
      void load();
    }, 5000);
    return () => clearInterval(timer);
  }, [load]);

  const roles = data?.roles ?? [];

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <BotIcon className="size-4 text-violet-500" /> Swarm Specialists
          </CardTitle>
          <CardDescription>
            Per-role concurrency, queue depth, and active workers (pool size: {data?.total_workers ?? "—"})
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
      <CardContent>
        {roles.length === 0 ? (
          <p className="text-sm text-muted-foreground">Loading Swarm status…</p>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {roles.map((r) => {
              const capLabel = r.max_concurrent > 0 ? `${r.active}/${r.max_concurrent}` : `${r.active}/pool`;
              return (
                <div key={r.key} className="rounded-lg border p-3 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium" title={r.description || r.name}>
                      {r.name}
                    </span>
                    <Badge variant={r.active > 0 ? "default" : "secondary"} className="shrink-0 tabular-nums">
                      {capLabel}
                    </Badge>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-muted-foreground">{r.key}</div>
                  <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground tabular-nums">
                    <span>Queued: {r.queued}</span>
                    <span>Done: {r.done}</span>
                    {r.failed > 0 && <span className="text-destructive">Failed: {r.failed}</span>}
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
