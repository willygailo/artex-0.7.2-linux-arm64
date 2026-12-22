"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { VulnPostureStats } from "@/lib/types";

export function VulnPosturePanel() {
  const [posture, setPosture] = React.useState<VulnPostureStats | null>(null);

  React.useEffect(() => {
    let alive = true;
    const load = () => {
      api
        .vulnPosture()
        .then((d) => {
          if (alive) setPosture(d);
        })
        .catch(() => {});
    };
    load();
    const t = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  if (!posture) return null;

  const tiers = ["P0", "P1", "P2", "P3", "P4"];
  const ecosystems = Object.entries(posture.by_ecosystem ?? {}).slice(0, 6);

  return (
    <Card className="p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-1.5 text-xs font-semibold">
          <ShieldAlertIcon className="size-3.5 text-rose-500" /> Autumn Vulnerability Posture &amp; CVE Intelligence
        </CardTitle>
        <div className="flex items-center gap-3 text-[10px]">
          <Link href="/function/cve-intel" className="inline-flex items-center gap-0.5 text-muted-foreground hover:text-foreground">
            CVE Intel <ArrowUpRightIcon className="size-3" />
          </Link>
          <Link href="/function/sbom" className="inline-flex items-center gap-0.5 text-muted-foreground hover:text-foreground">
            SBOM <ArrowUpRightIcon className="size-3" />
          </Link>
        </div>
      </div>

      <CardContent className="p-0 space-y-3">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {[
            { label: "CISA KEV", val: posture.kev_findings, cls: "text-rose-500" },
            { label: "EPSS ≥ 0.70", val: posture.epss_high_count, cls: "text-amber-500" },
            { label: "Zero-Day / Unpatched", val: posture.zero_day_count, cls: "text-red-400" },
            { label: "SLA Overdue", val: posture.sla_overdue_count, cls: "text-orange-400" },
            { label: "Patch Available", val: posture.patch_available_count, cls: "text-emerald-500" },
            { label: "Avg Autumn Score", val: posture.avg_autumn_score.toFixed(1), cls: "text-blue-400" },
          ].map((k) => (
            <div key={k.label} className="rounded-lg border bg-muted/20 px-3 py-2">
              <div className="text-[10px] text-muted-foreground">{k.label}</div>
              <div className={`text-lg font-bold tabular-nums ${k.cls}`}>{k.val}</div>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-muted-foreground">Autumn Tiers:</span>
            {tiers.map((t) => (
              <Badge key={t} variant={t === "P0" && (posture.autumn_tiers[t] ?? 0) > 0 ? "destructive" : "outline"} className="tabular-nums text-[10px]">
                {t}: {posture.autumn_tiers[t] ?? 0}
              </Badge>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-muted-foreground tabular-nums">
            <span>CVSS v4.0: {posture.cvss_v4_count}</span>
            <span>· CVSS v3.1: {posture.cvss_v31_count}</span>
            <span>· Cached CVEs: {posture.total_cves_cached}</span>
          </div>
        </div>

        {ecosystems.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
            <span className="text-muted-foreground">Ecosystems:</span>
            {ecosystems.map(([eco, cnt]) => (
              <Badge key={eco} variant="secondary" className="text-[10px] tabular-nums">
                {eco}: {cnt}
              </Badge>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
