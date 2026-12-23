"use client";

import * as React from "react";

import { ClipboardListIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { auth } from "@/lib/auth";

interface EvalRun {
  id: number;
  model_profile: string;
  prompt_version: string;
  fp_precision: number;
  citation_rate: number;
  redaction_pass: number;
  total_cases: number;
  passed_cases: number;
  created_at: string;
}

interface FeedbackEntry {
  id: number;
  finding_id: number;
  verdict: string;
  reason: string;
  reviewer: string;
  created_at: string;
}

function authHeaders(): HeadersInit {
  const token = auth.getToken();
  return token ? { Authorization: `Bearer ${token}`, "Content-Type": "application/json" } : { "Content-Type": "application/json" };
}

export default function EvalPage() {
  const [runs, setRuns] = React.useState<EvalRun[]>([]);
  const [feedback, setFeedback] = React.useState<FeedbackEntry[]>([]);
  const [busy, setBusy] = React.useState(false);

  const loadData = React.useCallback(async () => {
    try {
      const [runsRes, fbRes] = await Promise.all([
        fetch("/api/eval/runs?limit=20", { headers: authHeaders() }),
        fetch("/api/eval/feedback?limit=30", { headers: authHeaders() }),
      ]);
      if (runsRes.ok) {
        const data = (await runsRes.json()) as { runs?: EvalRun[] };
        setRuns(data.runs ?? []);
      }
      if (fbRes.ok) {
        const data = (await fbRes.json()) as { feedback?: FeedbackEntry[] };
        setFeedback(data.feedback ?? []);
      }
    } catch (e) {
      toast.error(`Failed to load Eval data: ${(e as Error).message}`);
    }
  }, []);

  React.useEffect(() => {
    void loadData();
  }, [loadData]);

  async function proposeCalibration() {
    setBusy(true);
    try {
      const res = await fetch("/api/eval/calibrate", { method: "POST", headers: authHeaders() });
      const data = (await res.json()) as { proposed?: boolean; reason?: string };
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      toast.success(data.proposed ? "Draft calibration proposal staged in Brain KB" : (data.reason ?? "No proposal needed"));
    } catch (e) {
      toast.error(`Calibration check failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <ClipboardListIcon className="h-6 w-6" />
          <div>
            <h1 className="font-semibold text-2xl">Defensive Evaluation &amp; Quality Loop</h1>
            <p className="text-muted-foreground text-sm">
              Track false-positive precision, citation grounding, redaction pass rate, and analyst feedback.
            </p>
          </div>
        </div>
        <Button type="button" disabled={busy} onClick={() => void proposeCalibration()}>
          <SparklesIcon className="mr-1.5 h-4 w-4" />
          Propose Draft Calibration
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Benchmark Runs</CardTitle>
          <CardDescription>Regression scores against synthetic defensive golden cases.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {runs.length === 0 ? (
            <p className="text-muted-foreground text-sm">No benchmark runs recorded yet.</p>
          ) : (
            runs.map((r) => (
              <div key={r.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm">
                <div>
                  <span className="font-medium">{r.model_profile}</span>{" "}
                  <span className="font-mono text-muted-foreground text-xs">{r.prompt_version}</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Badge variant="outline">FP Precision: {Math.round(r.fp_precision * 100)}%</Badge>
                  <Badge variant="outline">Citations: {Math.round(r.citation_rate * 100)}%</Badge>
                  <Badge variant={r.redaction_pass === 1 ? "default" : "destructive"}>
                    Redaction: {Math.round(r.redaction_pass * 100)}%
                  </Badge>
                  <Badge variant="secondary">
                    {r.passed_cases}/{r.total_cases} passed
                  </Badge>
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent Analyst Feedback</CardTitle>
          <CardDescription>Feeds draft calibration proposals only; never auto-modifies live rules.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          {feedback.length === 0 ? (
            <p className="text-muted-foreground text-sm">No triage feedback recorded yet.</p>
          ) : (
            feedback.map((f) => (
              <div key={f.id} className="flex flex-col gap-1 rounded-md border p-3 text-sm">
                <div className="flex items-center gap-2">
                  <Badge variant="outline">{f.verdict}</Badge>
                  <span className="font-mono text-xs">Finding #{f.finding_id}</span>
                  <span className="text-muted-foreground text-xs">by {f.reviewer}</span>
                </div>
                {f.reason && <p className="text-muted-foreground text-xs">{f.reason}</p>}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
