"use client";

import * as React from "react";

import {
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  FilePlus2Icon,
  FileTextIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { TaskReportSummary } from "@/lib/types";
import { copyText } from "@/lib/utils";

function fmtDate(iso: string) {
  try {
    return new Date(iso).toLocaleString("en-US", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);

  const [snapshots, setSnapshots] = React.useState<TaskReportSummary[]>([]);
  const [generating, setGenerating] = React.useState(false);
  const [includeUnverified, setIncludeUnverified] = React.useState(true);
  const [customTitle, setCustomTitle] = React.useState("");
  const [previewHTML, setPreviewHTML] = React.useState<string | null>(null);
  const [previewTitle, setPreviewTitle] = React.useState("");

  const loadSnapshots = React.useCallback(async () => {
    try {
      const res = await api.taskReports(taskId);
      setSnapshots(res.reports ?? []);
    } catch {
      // keep existing snapshots
    }
  }, [taskId]);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    Promise.all([api.report(taskId).catch(() => ""), api.taskReports(taskId).catch(() => ({ reports: [] }))])
      .then(([text, snaps]) => {
        if (!active) return;
        setReport(text);
        setSnapshots(snaps.reports ?? []);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  async function handleGenerate(overrideKind?: string) {
    setGenerating(true);
    try {
      const snap = await api.generateTaskReport(taskId, {
        kind: overrideKind,
        title: customTitle.trim() || undefined,
        include_unverified: includeUnverified,
      });
      setCustomTitle("");
      await loadSnapshots();
      toast.success(`Report snapshot #${snap.id} (${snap.kind}) generated`);
    } catch (e) {
      toast.error(`Failed to generate report: ${(e as Error).message}`);
    } finally {
      setGenerating(false);
    }
  }

  async function handlePreview(snap: TaskReportSummary) {
    try {
      const resp = await fetch(api.taskReportDownloadUrl(taskId, snap.id, "html"), { credentials: "include" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      setPreviewTitle(`${snap.title} (#${snap.id} · ${snap.kind})`);
      setPreviewHTML(await resp.text());
    } catch (e) {
      toast.error(`Preview failed: ${(e as Error).message}`);
    }
  }

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success("Markdown copied");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("Failed to copy. Please select the text and copy manually.");
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4 text-emerald-600" /> PoC &amp; Hardening Report Snapshots
            </CardTitle>
            <CardDescription>
              Generate an immutable, proof-backed report anytime (while running, paused, stopped, or completed). Every
              confirmed finding includes Proof Grade, SHA-256 hash, reproduction steps, hardening snippet, and retest command.
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="outline" onClick={() => void handleGenerate("cve_final")} disabled={generating}>
              <ShieldCheckIcon className="size-3.5" /> Final CVE Report
            </Button>
            <Button size="sm" onClick={() => void handleGenerate()} disabled={generating}>
              <FilePlus2Icon className="size-3.5" /> {generating ? "Generating…" : "Generate Report Now"}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
            <Input
              placeholder="Optional snapshot title (e.g., Day 1 Interim Executive Report)"
              value={customTitle}
              onChange={(e) => setCustomTitle(e.target.value)}
              className="sm:max-w-md"
            />
            <div className="flex items-center gap-2">
              <Checkbox
                id="inc-unverified"
                checked={includeUnverified}
                onCheckedChange={(v) => setIncludeUnverified(Boolean(v))}
              />
              <Label htmlFor="inc-unverified" className="text-xs text-muted-foreground">
                Include Appendix: Unverified / Weak-Proof Leads
              </Label>
            </div>
          </div>

          {snapshots.length === 0 ? (
            <div className="rounded-md border border-dashed py-10 text-center text-sm text-muted-foreground">
              No saved snapshots yet. Click <strong>Generate Report Now</strong> or <strong>Stop &amp; Report</strong> above.
            </div>
          ) : (
            <div className="space-y-2">
              {snapshots.map((snap) => (
                <div
                  key={snap.id}
                  className="flex flex-col gap-2 rounded-lg border p-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant={snap.kind === "final" ? "default" : "secondary"} className="uppercase text-[10px]">
                        {snap.kind}
                      </Badge>
                      <span className="truncate font-medium text-sm">
                        #{snap.id} · {snap.title}
                      </span>
                      <span className="text-xs text-muted-foreground tabular-nums">{fmtDate(snap.created_at)}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground tabular-nums">
                      <span>C:{snap.counts.critical}</span>
                      <span>H:{snap.counts.high}</span>
                      <span>M:{snap.counts.medium}</span>
                      <span>L:{snap.counts.low}</span>
                      <span>· Proof Strong:{snap.counts.strong_proof} Mod:{snap.counts.moderate_proof}</span>
                      {snap.counts.unverified_leads > 0 ? <span>· Leads:{snap.counts.unverified_leads}</span> : null}
                      <span>· Hardening: {snap.hardening_score}/100</span>
                      {(snap.counts.kev_count ?? 0) > 0 ? <span className="text-rose-500 font-medium">· KEV:{snap.counts.kev_count}</span> : null}
                      {(snap.counts.p0_count ?? 0) > 0 ? <span>· P0:{snap.counts.p0_count}</span> : null}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button size="sm" variant="outline" onClick={() => void handlePreview(snap)}>
                      <EyeIcon className="size-3.5" /> Preview
                    </Button>
                    {(["html", "md", "md-zip", "sarif", "json", "csv"] as const).map((fmt) => (
                      <Button key={fmt} size="sm" variant="ghost" asChild className="h-8 px-2 text-xs">
                        <a href={api.taskReportDownloadUrl(taskId, snap.id, fmt)}>
                          <DownloadIcon className="size-3" /> {fmt === "md-zip" ? "ZIP" : fmt.toUpperCase()}
                        </a>
                      </Button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" /> Live Markdown Draft
          </CardTitle>
          <div className="flex gap-2">
            {report && (
              <Button size="sm" variant="outline" onClick={copy}>
                {copied ? <CheckIcon /> : <CopyIcon />} Copy
              </Button>
            )}
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-12 text-muted-foreground text-sm">
              <FileTextIcon className="size-8 opacity-40" /> Loading…
            </div>
          ) : report ? (
            <div className="max-h-[55vh] overflow-auto rounded-md border bg-muted/20 p-4">
              <Markdown text={report} />
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-12 text-muted-foreground text-sm">
              <FileTextIcon className="size-8 opacity-40" /> No live draft yet
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={previewHTML !== null} onOpenChange={(open) => !open && setPreviewHTML(null)}>
        <DialogContent className="max-w-5xl h-[85vh] flex flex-col">
          <DialogHeader>
            <DialogTitle>{previewTitle}</DialogTitle>
          </DialogHeader>
          <iframe
            title="Report Preview"
            sandbox=""
            srcDoc={previewHTML ?? ""}
            className="flex-1 w-full rounded border bg-white"
          />
        </DialogContent>
      </Dialog>
    </div>
  );
}
