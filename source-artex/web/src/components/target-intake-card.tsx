"use client";

import * as React from "react";

import { AlertTriangleIcon, CheckCircle2Icon, ShieldAlertIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { InlineRoEInput, PreflightResponse, RoEProfile } from "@/lib/types";

export interface TargetIntakeState {
  targetInput: string;
  confirmedScope: boolean;
  playbookKey: string;
  preflight: PreflightResponse | null;
  roe?: InlineRoEInput;
}

export function TargetIntakeCard({
  onChange,
  onApplyPreflight,
}: {
  onChange: (state: TargetIntakeState) => void;
  onApplyPreflight: (res: PreflightResponse, rawTarget: string) => void;
}) {
  const [target, setTarget] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [preflight, setPreflight] = React.useState<PreflightResponse | null>(null);
  const [confirmedScope, setConfirmedScope] = React.useState(false);
  const [client, setClient] = React.useState("");
  const [authRef, setAuthRef] = React.useState("");
  const [approver, setApprover] = React.useState("");
  const [expiresAt, setExpiresAt] = React.useState("");
  const [profile, setProfile] = React.useState<RoEProfile>("standard");

  const emit = React.useCallback(
    (nextPf: PreflightResponse | null, nextConfirmed: boolean, nextTarget: string) => {
      const hasRoE = Boolean(client.trim() || authRef.trim() || approver.trim() || expiresAt.trim());
      onChange({
        targetInput: nextTarget.trim(),
        confirmedScope: nextConfirmed,
        playbookKey: nextPf?.recommended_playbook ?? "",
        preflight: nextPf,
        roe: hasRoE
          ? {
              client: client.trim(),
              auth_ref: authRef.trim(),
              approver: approver.trim(),
              profile,
              notes: "Entered via Smart Target Intake preflight gate.",
              expires_at: expiresAt.trim(),
            }
          : undefined,
      });
    },
    [approver, authRef, client, expiresAt, onChange, profile],
  );

  React.useEffect(() => {
    emit(preflight, confirmedScope, target);
  }, [preflight, confirmedScope, target, emit]);

  async function runPreflight() {
    const trimmed = target.trim();
    if (!trimmed) {
      toast.error("Drop a URL, IP, CIDR, or domain first");
      return;
    }
    setLoading(true);
    try {
      const res = await api.preflightTargets(trimmed);
      setPreflight(res);
      setProfile(res.recommended_roe_profile ?? "standard");
      setConfirmedScope(false);
      onApplyPreflight(res, trimmed);
      if (res.has_invalid_targets) {
        toast.warning("Some target entries are invalid — review before launching");
      } else if (res.has_blocked_targets) {
        toast.warning("Restricted target detected — active RoE and explicit confirmation required");
      } else {
        toast.success(`Preflight ready: ${res.targets.length} target(s) classified (${res.recommended_playbook})`);
      }
    } catch (e) {
      toast.error(`Preflight failed: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-3 rounded-lg border bg-muted/20 p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-medium">
          <SparklesIcon className="size-3.5 text-violet-500" />
          Smart Target Drop &amp; Scope Preflight
        </div>
        <Badge variant="outline" className="text-[10px]">
          Human-Gated
        </Badge>
      </div>
      <p className="text-[11px] text-muted-foreground">
        Drop any authorized <strong>URL</strong>, <strong>IP / CIDR</strong>, or <strong>domain</strong> (comma or
        newline separated). Preflight classifies surfaces and checks Scope/RoE rules before launch.
      </p>
      <div className="flex gap-2">
        <Input
          placeholder="https://app.example.com, example.org, or 192.0.2.10"
          value={target}
          onChange={(e) => {
            setTarget(e.target.value);
            setPreflight(null);
            setConfirmedScope(false);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              void runPreflight();
            }
          }}
        />
        <Button type="button" size="sm" variant="secondary" onClick={() => void runPreflight()} disabled={loading}>
          {loading ? "Checking…" : "Preflight"}
        </Button>
      </div>

      {preflight && (
        <div className="space-y-2.5 border-t pt-2.5 text-xs">
          <div className="flex flex-wrap gap-1.5">
            {preflight.targets.map((tr) => (
              <Badge
                key={tr.raw}
                variant={
                  tr.decision === "invalid"
                    ? "destructive"
                    : tr.decision === "requires_roe"
                      ? "outline"
                      : "secondary"
                }
                className="gap-1 font-mono text-[10px]"
                title={tr.reason}
              >
                {tr.decision === "allowed" ? (
                  <CheckCircle2Icon className="size-3 text-emerald-500" />
                ) : tr.decision === "requires_roe" ? (
                  <ShieldAlertIcon className="size-3 text-amber-500" />
                ) : (
                  <AlertTriangleIcon className="size-3" />
                )}
                {tr.kind}: {tr.normalized}
              </Badge>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
            <span>Playbook:</span>
            <Badge variant="outline" className="font-mono text-[10px]">
              {preflight.recommended_playbook}
            </Badge>
            <span>RoE Profile:</span>
            <Badge variant="outline" className="text-[10px]">
              {preflight.recommended_roe_profile}
            </Badge>
            <span>{preflight.recommended_roles.length} specialist(s)</span>
          </div>

          {preflight.warnings && preflight.warnings.length > 0 && (
            <div className="space-y-1 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-700 dark:text-amber-300">
              {preflight.warnings.map((w) => (
                <div key={w}>• {w}</div>
              ))}
            </div>
          )}

          {preflight.requires_roe_confirmation && (
            <div className="grid grid-cols-1 gap-2 rounded-md border border-amber-500/40 p-2.5 sm:grid-cols-2">
              <div className="sm:col-span-2 text-[11px] font-medium text-amber-600 dark:text-amber-400">
                Restricted target requires active RoE metadata before creation:
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">Client / Owner</Label>
                <Input className="h-8 text-xs" value={client} onChange={(e) => setClient(e.target.value)} placeholder="Acme Corp" />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">Auth Reference</Label>
                <Input className="h-8 text-xs" value={authRef} onChange={(e) => setAuthRef(e.target.value)} placeholder="ROE-2026-001" />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">Approver</Label>
                <Input className="h-8 text-xs" value={approver} onChange={(e) => setApprover(e.target.value)} placeholder="CISO Name" />
              </div>
              <div className="space-y-1">
                <Label className="text-[11px]">Expiry Date</Label>
                <Input className="h-8 text-xs" type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
              </div>
              <div className="space-y-1 sm:col-span-2">
                <Label className="text-[11px]">Profile</Label>
                <NativeSelect value={profile} onChange={(e) => setProfile(e.target.value as RoEProfile)}>
                  <NativeSelectOption value="conservative">conservative</NativeSelectOption>
                  <NativeSelectOption value="standard">standard</NativeSelectOption>
                  <NativeSelectOption value="thorough">thorough</NativeSelectOption>
                </NativeSelect>
              </div>
            </div>
          )}

          <label className="flex cursor-pointer items-start gap-2 pt-1 text-[11px]">
            <Checkbox
              checked={confirmedScope}
              onCheckedChange={(v) => setConfirmedScope(Boolean(v))}
              aria-label="Confirm authorized target scope"
            />
            <span>
              I confirm explicit written authorization and agree to stay strictly within the verified scope above
              (non-destructive assessment, no auto-bypass).
            </span>
          </label>
        </div>
      )}
    </div>
  );
}
