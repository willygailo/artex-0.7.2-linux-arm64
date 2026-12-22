"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingCVERemediationPanel } from "@/components/finding-cve-remediation-panel";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("en-US");
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`Severity changed to "${statusMeta("severity", next).label}"`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("Update failed: " + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`Status changed to "${statusMeta("finding", next).label}"`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("Update failed: " + (e as Error).message);
      }
    },
    [finding, id],
  );

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `Finding ${id} not found` : "Loading…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> Back to Findings
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const title = finding.name || finding.vulnclass || "Uncategorized";

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings">
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">Source Task #{finding.source_task_id} · Read-only</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="lineage">Lineage</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">Summary</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || "(No summary)"}</p>
                </CardContent>
              </Card>
              <FindingRetestPanel key={id} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">Evidence / PoC</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">(No evidence)</p>
                  )}
                </CardContent>
              </Card>
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* 证据下方：详细报告(Markdown 渲染) */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">Detailed Report</CardTitle>
                  {finding.report && <CopyButton text={finding.report} successMessage="Detailed report copied" />}
                </CardHeader>
                <CardContent>
                  {finding.report_stale ? (
                    <Alert>
                      <AlertDescription>Traffic evidence has changed; detailed report needs updating.</AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={finding.report} />
                  ) : (
                    <p className="text-sm text-muted-foreground">No detailed report yet.</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* 右栏：状态区 */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">Details</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* 漏洞 ID */}
                <FieldRow label="Finding ID">
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* 严重等级 */}
                <FieldRow label="Severity">
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {statusMeta("severity", sv).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 处理状态 */}
                <FieldRow label="Status">
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                        <StatusBadge domain="finding" value={finding.status} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {FINDING_STATUSES.map((st) => (
                            <SelectItem key={st} value={st}>
                              {statusMeta("finding", st).label}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 漏洞类型 */}
                <FieldRow label="Type">
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                <FieldRow label="Verification">
                  <Badge variant={finding.verification_state === "confirmed" ? "default" : "secondary"}>
                    {finding.verification_state || "unverified"}
                  </Badge>
                  {(finding.seen_count ?? 1) > 1 ? (
                    <Badge variant="outline" className="ml-1.5 tabular-nums">
                      Seen {finding.seen_count}×
                    </Badge>
                  ) : null}
                </FieldRow>

                {(finding.cwe_id || finding.owasp_category || finding.attack_technique || (finding.cvss_score ?? 0) > 0) && (
                  <FieldRow label="Taxonomy">
                    <div className="flex flex-wrap justify-end gap-1">
                      {(finding.cvss_score ?? 0) > 0 ? (
                        <Badge variant="outline" className="font-mono text-xs tabular-nums">
                          CVSS {finding.cvss_score?.toFixed(1)}
                        </Badge>
                      ) : null}
                      {finding.cwe_id ? (
                        <Badge variant="outline" className="font-mono text-xs">
                          {finding.cwe_id}
                        </Badge>
                      ) : null}
                      {finding.owasp_category ? (
                        <Badge variant="outline" className="font-mono text-xs">
                          {finding.owasp_category}
                        </Badge>
                      ) : null}
                      {finding.attack_technique ? (
                        <Badge variant="outline" className="font-mono text-xs">
                          {finding.attack_technique}
                        </Badge>
                      ) : null}
                    </div>
                  </FieldRow>
                )}

                {finding.sla_due_at && (
                  <FieldRow label="SLA Due">
                    <span className="font-mono text-xs tabular-nums">
                      {finding.sla_due_at.slice(0, 10)}
                    </span>
                  </FieldRow>
                )}

                {finding.remediation && (
                  <FieldRow label="Remediation">
                    <span className="max-w-[26rem] text-right text-xs text-muted-foreground">{finding.remediation}</span>
                  </FieldRow>
                )}

                {finding.detection_rule && (
                  <FieldRow label="Detection">
                    <code className="max-w-[26rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]" title={finding.detection_rule}>
                      {finding.detection_rule}
                    </code>
                  </FieldRow>
                )}

                {/* 涉及资产 */}
                <FieldRow label="Assets">
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 所属任务 */}
                <FieldRow label="Task">
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">— (Task deleted)</span>
                  )}
                </FieldRow>

                {/* 发现时间 */}
                <FieldRow label="Discovered">
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>

            <FindingCVERemediationPanel finding={finding} onUpdated={setFinding} />

            {(finding.proof_grade || finding.poc_steps || finding.poc_command || finding.poc_observed || finding.hardening_snippet || finding.poc_retest_cmd) && (
              <Card className="lg:col-span-2">
                <CardHeader className="flex flex-row items-center justify-between gap-2">
                  <CardTitle className="text-sm">Proof-of-Concept &amp; Hardening Pack</CardTitle>
                  <Badge variant={finding.proof_grade === "strong" ? "default" : finding.proof_grade === "moderate" ? "secondary" : "outline"} className="uppercase text-[10px]">
                    proof: {finding.proof_grade || "weak"}
                  </Badge>
                </CardHeader>
                <CardContent className="space-y-3 text-xs">
                  {finding.proof_hash ? (
                    <div className="font-mono text-[11px] text-muted-foreground break-all">
                      <strong>SHA-256 Proof Hash:</strong> {finding.proof_hash}
                    </div>
                  ) : null}
                  {finding.poc_steps ? (
                    <div>
                      <div className="font-medium mb-1">Reproduction Steps</div>
                      <pre className="whitespace-pre-wrap rounded bg-muted p-2.5 font-mono text-[11px]">{finding.poc_steps}</pre>
                    </div>
                  ) : null}
                  {finding.poc_command ? (
                    <div>
                      <div className="font-medium mb-1">Reproduce Command (Sanitized)</div>
                      <pre className="whitespace-pre-wrap rounded bg-muted p-2.5 font-mono text-[11px]">{finding.poc_command}</pre>
                    </div>
                  ) : null}
                  {(finding.poc_baseline || finding.poc_observed) ? (
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                      <div>
                        <div className="font-medium mb-1">Baseline / Control</div>
                        <pre className="whitespace-pre-wrap rounded bg-muted p-2.5 font-mono text-[11px]">{finding.poc_baseline || "—"}</pre>
                      </div>
                      <div>
                        <div className="font-medium mb-1">Observed Proof Output</div>
                        <pre className="whitespace-pre-wrap rounded bg-muted p-2.5 font-mono text-[11px]">{finding.poc_observed || "—"}</pre>
                      </div>
                    </div>
                  ) : null}
                  {finding.hardening_snippet ? (
                    <div>
                      <div className="font-medium mb-1">Hardening Snippet</div>
                      <pre className="whitespace-pre-wrap rounded bg-muted p-2.5 font-mono text-[11px]">{finding.hardening_snippet}</pre>
                    </div>
                  ) : null}
                  {finding.poc_retest_cmd ? (
                    <div>
                      <div className="font-medium mb-1">Retest Verification Command</div>
                      <pre className="whitespace-pre-wrap rounded bg-muted p-2.5 font-mono text-[11px]">{finding.poc_retest_cmd}</pre>
                    </div>
                  ) : null}
                </CardContent>
              </Card>
            )}
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
