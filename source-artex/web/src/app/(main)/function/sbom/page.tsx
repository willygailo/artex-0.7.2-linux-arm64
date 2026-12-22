"use client";

import * as React from "react";

import { GitCompareIcon, PackageSearchIcon, ScanSearchIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { AssetComponent, SBOMDiff, SBOMDocument } from "@/lib/types";

export default function SBOMPage() {
  const [sboms, setSboms] = React.useState<SBOMDocument[]>([]);
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [components, setComponents] = React.useState<AssetComponent[]>([]);
  const [ecoFilter, setEcoFilter] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [osvMatches, setOsvMatches] = React.useState<Array<{ component: AssetComponent; cves: string[] }>>([]);
  const [diff, setDiff] = React.useState<SBOMDiff | null>(null);
  const [busy, setBusy] = React.useState(false);

  const loadSBOMs = React.useCallback(async () => {
    try {
      const res = await api.sbomList();
      setSboms(res.sboms ?? []);
      if (!selectedId && res.sboms?.length) setSelectedId(res.sboms[0].id);
    } catch (e) {
      toast.error(`Failed to load SBOMs: ${(e as Error).message}`);
    }
  }, [selectedId]);

  React.useEffect(() => {
    void loadSBOMs();
  }, [loadSBOMs]);

  React.useEffect(() => {
    if (!selectedId) return;
    api
      .sbomComponents(selectedId, { ecosystem: ecoFilter || undefined, q: query || undefined })
      .then((res) => setComponents(res.components ?? []))
      .catch(() => setComponents([]));
  }, [selectedId, ecoFilter, query]);

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>, format: "syft-cyclonedx" | "spdx-json") {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    try {
      const text = await file.text();
      const res = await api.sbomUpload(file.name, format, text);
      await loadSBOMs();
      setSelectedId(res.sbom.id);
      toast.success(`Uploaded ${res.sbom.name} (${res.sbom.component_count} components)`);
    } catch (err) {
      toast.error(`Upload failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
      e.target.value = "";
    }
  }

  async function handleScanOSV() {
    if (!selectedId) return;
    setBusy(true);
    try {
      const res = await api.sbomScanOSV(selectedId);
      setOsvMatches(res.matches ?? []);
      toast.success(`Scanned ${res.scanned} components via OSV.dev — ${res.matches.length} vulnerable`);
    } catch (err) {
      toast.error(`OSV scan failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleDiffLatest() {
    if (sboms.length < 2) return;
    setBusy(true);
    try {
      const res = await api.sbomDiff(sboms[1].id, sboms[0].id);
      setDiff(res);
    } catch (err) {
      toast.error(`Diff failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 pb-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold tracking-tight">
            <PackageSearchIcon className="size-5 text-cyan-500" /> SBOM &amp; Supply Chain Explorer
          </h1>
          <p className="text-xs text-muted-foreground">
            CycloneDX &amp; SPDX inventory across Python, Node.js, Java, PHP, Go, Linux, Container, Android &amp; Firmware
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" asChild disabled={busy}>
            <label className="cursor-pointer">
              <UploadIcon className="size-3.5" /> Upload CycloneDX
              <input type="file" accept=".json" className="hidden" onChange={(e) => void handleUpload(e, "syft-cyclonedx")} />
            </label>
          </Button>
          <Button size="sm" variant="outline" asChild disabled={busy}>
            <label className="cursor-pointer">
              <UploadIcon className="size-3.5" /> Upload SPDX
              <input type="file" accept=".json" className="hidden" onChange={(e) => void handleUpload(e, "spdx-json")} />
            </label>
          </Button>
          {sboms.length >= 2 && (
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => void handleDiffLatest()}>
              <GitCompareIcon className="size-3.5" /> Diff Latest 2
            </Button>
          )}
        </div>
      </div>

      {diff && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">
              SBOM Diff (#{diff.base_id} → #{diff.target_id})
            </CardTitle>
            <CardDescription className="text-xs">
              Added: {diff.added} · Updated: {diff.updated} · Removed: {diff.removed}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-1.5 text-xs">
            {diff.entries.slice(0, 40).map((d) => (
              <Badge key={d.key} variant="outline" className="font-mono text-[10px]">
                [{d.change}] {d.ecosystem}:{d.name} {d.old_version ?? ""}→{d.new_version ?? ""}
              </Badge>
            ))}
          </CardContent>
        </Card>
      )}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[300px_1fr]">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Documents ({sboms.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5">
            {sboms.length === 0 ? (
              <p className="text-xs text-muted-foreground">Upload a CycloneDX or SPDX JSON file to inspect components.</p>
            ) : (
              sboms.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSelectedId(s.id)}
                  className={`w-full rounded border px-3 py-2 text-left text-xs ${selectedId === s.id ? "border-foreground bg-muted/60" : "hover:bg-muted/30"}`}
                >
                  <div className="font-medium truncate">{s.name}</div>
                  <div className="text-[10px] text-muted-foreground tabular-nums">
                    {s.format} · {s.component_count} pkgs
                  </div>
                </button>
              ))
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-col gap-2 pb-3 sm:flex-row sm:items-center sm:justify-between">
            <CardTitle className="text-sm">Components ({components.length})</CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Input placeholder="Ecosystem..." value={ecoFilter} onChange={(e) => setEcoFilter(e.target.value)} className="h-8 w-32 text-xs" />
              <Input placeholder="Search package / PURL..." value={query} onChange={(e) => setQuery(e.target.value)} className="h-8 w-44 text-xs" />
              <Button size="sm" disabled={!selectedId || busy} onClick={() => void handleScanOSV()}>
                <ScanSearchIcon className="size-3.5" /> Scan OSV.dev
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {osvMatches.length > 0 && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs space-y-1">
                <div className="font-semibold text-amber-500">OSV.dev Matches ({osvMatches.length})</div>
                {osvMatches.map((m) => (
                  <div key={m.component.id} className="font-mono text-[11px]">
                    {m.component.ecosystem}:{m.component.name}@{m.component.version} → {m.cves.join(", ")}
                  </div>
                ))}
              </div>
            )}
            <div className="max-h-[480px] overflow-auto divide-y text-xs">
              {components.map((c) => (
                <div key={c.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div>
                    <span className="font-mono font-medium">{c.name}</span>{" "}
                    <span className="text-muted-foreground">@{c.version || "?"}</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Badge variant="outline" className="text-[10px]">
                      {c.ecosystem || "generic"}
                    </Badge>
                    {c.license ? (
                      <Badge variant="secondary" className="text-[10px]">
                        {c.license}
                      </Badge>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
