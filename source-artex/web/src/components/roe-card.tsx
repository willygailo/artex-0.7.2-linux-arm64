"use client";

import * as React from "react";

import { PlusIcon, SaveIcon, ShieldCheckIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { api } from "@/lib/api";
import type { AssetInterceptKind, AssetInterceptRule, RoEProfile } from "@/lib/types";

export function RoECard({ taskId }: { taskId: string }) {
  const [client, setClient] = React.useState("");
  const [authRef, setAuthRef] = React.useState("");
  const [approver, setApprover] = React.useState("");
  const [profile, setProfile] = React.useState<RoEProfile>("standard");
  const [expiresAt, setExpiresAt] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [active, setActive] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  const [allowRules, setAllowRules] = React.useState<AssetInterceptRule[]>([]);
  const [newKind, setNewKind] = React.useState<AssetInterceptKind>("exact_domain");
  const [newPattern, setNewPattern] = React.useState("");
  const [addingRule, setAddingRule] = React.useState(false);

  const loadAllowRules = React.useCallback(async () => {
    if (!taskId) return;
    try {
      const rules = await api.taskInterceptRules(taskId);
      setAllowRules(rules.filter((r) => r.action === "allow"));
    } catch {
      // ignore transient errors
    }
  }, [taskId]);

  React.useEffect(() => {
    if (!taskId) return;
    api
      .taskRoE(taskId)
      .then((r) => {
        setClient(r.client ?? "");
        setAuthRef(r.auth_ref ?? "");
        setApprover(r.approver ?? "");
        setProfile(r.profile ?? "standard");
        setNotes(r.notes ?? "");
        setExpiresAt(r.expires_at ? r.expires_at.slice(0, 10) : "");
        setActive(Boolean(r.active));
      })
      .catch(() => {
        // ignore if unavailable
      });
    void loadAllowRules();
  }, [taskId, loadAllowRules]);

  async function handleAddAllowRule() {
    const pattern = newPattern.trim();
    if (!pattern) return;
    setAddingRule(true);
    try {
      await api.createTaskInterceptRule(taskId, {
        enabled: true,
        action: "allow",
        kind: newKind,
        pattern,
        note: authRef ? `RoE ref: ${authRef}` : "Authorized allowlist",
      });
      setNewPattern("");
      await loadAllowRules();
      toast.success("Authorized allowlist entry added");
    } catch (e) {
      toast.error(`Failed to add entry: ${(e as Error).message}`);
    } finally {
      setAddingRule(false);
    }
  }

  async function handleDeleteAllowRule(ruleId: number) {
    try {
      await api.deleteTaskInterceptRule(taskId, ruleId);
      await loadAllowRules();
    } catch (e) {
      toast.error(`Failed to remove entry: ${(e as Error).message}`);
    }
  }

  async function handleSave() {
    setSaving(true);
    try {
      const saved = await api.updateTaskRoE(taskId, {
        client,
        auth_ref: authRef,
        approver,
        profile,
        notes,
        expires_at: expiresAt,
      });
      setActive(Boolean(saved.active));
      toast.success("RoE authorization saved");
    } catch (e) {
      toast.error(`Failed to save RoE: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between gap-2">
        <div>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4 text-emerald-500" /> Authorization &amp; RoE
          </CardTitle>
          <CardDescription>
            Standard TLDs (.ph, .io, .com) are allowed by default. Built-in .gov/.edu blocks require an active RoE
            reference and an exact or bounded-CIDR allow rule.
          </CardDescription>
        </div>
        <Badge variant={active ? "default" : "secondary"}>{active ? "RoE Active" : "Standard Scope"}</Badge>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="space-y-1">
            <Label htmlFor="roe-client">Client / Agency</Label>
            <Input
              id="roe-client"
              placeholder="Acme Corp"
              value={client}
              onChange={(e) => setClient(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="roe-ref">Authorization / Ticket Ref</Label>
            <Input
              id="roe-ref"
              placeholder="SOW-2026-001"
              value={authRef}
              onChange={(e) => setAuthRef(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="roe-approver">Approver</Label>
            <Input
              id="roe-approver"
              placeholder="CISO / Engagement Lead"
              value={approver}
              onChange={(e) => setApprover(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="roe-expires">Valid Until</Label>
            <Input
              id="roe-expires"
              type="date"
              value={expiresAt}
              onChange={(e) => setExpiresAt(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="roe-profile">Engagement Profile</Label>
            <NativeSelect
              id="roe-profile"
              value={profile}
              onChange={(e) => setProfile(e.target.value as RoEProfile)}
            >
              <NativeSelectOption value="conservative">Conservative</NativeSelectOption>
              <NativeSelectOption value="standard">Standard</NativeSelectOption>
              <NativeSelectOption value="thorough">Thorough-Authorized</NativeSelectOption>
            </NativeSelect>
          </div>
        </div>
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
          <div className="flex-1 space-y-1">
            <Label htmlFor="roe-notes">Scope Notes</Label>
            <Input
              id="roe-notes"
              placeholder="Optional testing window, rate-limit notes, or exclusions"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>
          <Button size="sm" onClick={() => void handleSave()} disabled={saving}>
            <SaveIcon className="size-3.5" /> {saving ? "Saving…" : "Save RoE"}
          </Button>
        </div>

        <div className="border-t pt-3 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <Label className="text-xs text-muted-foreground">
              Authorized Exact Hosts / CIDRs (bounded allowlist overrides for .gov/.edu when RoE is active)
            </Label>
            <Badge variant="outline" className="tabular-nums">
              {allowRules.length}
            </Badge>
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <NativeSelect
              value={newKind}
              onChange={(e) => setNewKind(e.target.value as AssetInterceptKind)}
              className="sm:w-40"
            >
              <NativeSelectOption value="exact_domain">Exact Domain</NativeSelectOption>
              <NativeSelectOption value="exact_ip">Exact IP</NativeSelectOption>
              <NativeSelectOption value="exact_url">Exact URL</NativeSelectOption>
              <NativeSelectOption value="cidr">CIDR (/24+ IPv4)</NativeSelectOption>
            </NativeSelect>
            <Input
              placeholder="portal.agency.gov or 203.0.113.0/24"
              value={newPattern}
              onChange={(e) => setNewPattern(e.target.value)}
            />
            <Button
              size="sm"
              variant="secondary"
              onClick={() => void handleAddAllowRule()}
              disabled={addingRule || !newPattern.trim()}
            >
              <PlusIcon className="size-3.5" /> Add
            </Button>
          </div>
          {allowRules.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {allowRules.map((rule) => (
                <Badge key={rule.id} variant="outline" className="gap-1 font-mono text-xs">
                  {rule.kind}: {rule.pattern}
                  <button
                    type="button"
                    onClick={() => void handleDeleteAllowRule(rule.id)}
                    aria-label={`Remove ${rule.pattern}`}
                    className="ml-1 text-muted-foreground hover:text-destructive"
                  >
                    <Trash2Icon className="size-3" />
                  </button>
                </Badge>
              ))}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
