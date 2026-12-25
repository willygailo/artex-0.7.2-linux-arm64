"use client";

import * as React from "react";

import { CameraIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { auth } from "@/lib/auth";

interface Control {
  id: string;
  title: string;
  severity: string;
  frameworks: string[];
  remediation: string;
}

interface PolicyPack {
  domain: string;
  slug: string;
  version: string;
  controls: Control[];
}

interface DomainStatus {
  domain: string;
  status: string;
  findings_count: number;
}

interface Scorecard {
  score: number;
  domains: DomainStatus[];
}

interface DriftResponse {
  has_drift: boolean;
  drift?: {
    from_score: number;
    to_score: number;
    score_delta: number;
    regressed_domains?: DomainStatus[];
    improved_domains?: DomainStatus[];
  };
}

function authHeaders(): HeadersInit {
  const token = auth.getToken();
  return token ? { Authorization: `Bearer ${token}`, "Content-Type": "application/json" } : { "Content-Type": "application/json" };
}

export default function HardeningPage() {
  const [scorecard, setScorecard] = React.useState<Scorecard | null>(null);
  const [policies, setPolicies] = React.useState<PolicyPack[]>([]);
  const [drift, setDrift] = React.useState<DriftResponse | null>(null);
  const [busy, setBusy] = React.useState(false);

  const loadData = React.useCallback(async () => {
    try {
      const [scRes, polRes, driftRes] = await Promise.all([
        fetch("/api/hardening/scorecard", { headers: authHeaders() }),
        fetch("/api/hardening/policies", { headers: authHeaders() }),
        fetch("/api/hardening/drift", { headers: authHeaders() }),
      ]);
      if (scRes.ok) setScorecard((await scRes.json()) as Scorecard);
      if (polRes.ok) {
        const data = (await polRes.json()) as { policies?: PolicyPack[] };
        setPolicies(data.policies ?? []);
      }
      if (driftRes.ok) setDrift((await driftRes.json()) as DriftResponse);
    } catch (e) {
      toast.error(`Failed to load Hardening data: ${(e as Error).message}`);
    }
  }, []);

  React.useEffect(() => {
    void loadData();
  }, [loadData]);

  async function captureSnapshot() {
    setBusy(true);
    try {
      const res = await fetch("/api/hardening/snapshots", { method: "POST", headers: authHeaders() });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      toast.success("Hardening snapshot recorded");
      await loadData();
    } catch (e) {
      toast.error(`Failed to capture snapshot: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <ShieldAlertIcon className="h-6 w-6" />
          <div>
            <h1 className="font-semibold text-2xl">Hardening Baseline &amp; Drift</h1>
            <p className="text-muted-foreground text-sm">
              {policies.length || 15}-domain declarative security policy packs mapped to OWASP ASVS, CIS, and NIST CSF.
            </p>
          </div>
        </div>
        <Button type="button" disabled={busy} onClick={() => void captureSnapshot()}>
          <CameraIcon className="mr-1.5 h-4 w-4" />
          Capture Snapshot
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Current Posture Score</CardTitle>
            <CardDescription>Computed deterministically from verified findings across {policies.length || 15} domains.</CardDescription>
          </CardHeader>
          <CardContent>
            <p className="font-bold text-4xl">{scorecard ? `${scorecard.score}/100` : "—"}</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Latest Drift</CardTitle>
            <CardDescription>Delta between the two most recent captured snapshots.</CardDescription>
          </CardHeader>
          <CardContent>
            {drift?.has_drift && drift.drift ? (
              <div className="flex flex-col gap-1 text-sm">
                <p className="font-semibold">
                  {drift.drift.from_score} → {drift.drift.to_score} ({drift.drift.score_delta >= 0 ? "+" : ""}
                  {drift.drift.score_delta})
                </p>
                <p className="text-muted-foreground text-xs">
                  Regressed: {drift.drift.regressed_domains?.length ?? 0} · Improved: {drift.drift.improved_domains?.length ?? 0}
                </p>
              </div>
            ) : (
              <p className="text-muted-foreground text-sm">Capture at least 2 snapshots to compute posture drift.</p>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Declarative Policy Packs ({policies.length})</CardTitle>
          <CardDescription>Loaded from policies/hardening/*.yaml.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {policies.map((p) => (
            <div key={p.slug} className="rounded-md border p-3">
              <div className="mb-2 flex items-center justify-between gap-2">
                <span className="font-medium text-sm">{p.domain}</span>
                <Badge variant="outline">v{p.version}</Badge>
              </div>
              <div className="flex flex-col gap-2">
                {p.controls.map((c) => (
                  <div key={c.id} className="rounded bg-muted/40 p-2 text-xs">
                    <div className="mb-1 flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold">{c.id}</span>
                      <span>{c.title}</span>
                      <Badge variant="secondary">{c.severity}</Badge>
                      {c.frameworks.map((fw) => (
                        <Badge key={fw} variant="outline">{fw}</Badge>
                      ))}
                    </div>
                    <p className="text-muted-foreground">{c.remediation}</p>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
