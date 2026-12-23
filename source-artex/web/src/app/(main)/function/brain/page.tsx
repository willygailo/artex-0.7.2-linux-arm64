"use client";

import * as React from "react";

import { BrainIcon, CheckCircle2Icon, SearchIcon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { auth } from "@/lib/auth";

interface KBDocument {
  id: number;
  source_type: string;
  source_key: string;
  title: string;
  body: string;
  rank?: number;
  updated_at: string;
}

interface Proposal {
  id: number;
  kind: string;
  status: string;
  rationale: string;
  proposed_by: string;
  reviewed_by?: string;
  created_at: string;
}

function authHeaders(): HeadersInit {
  const token = auth.getToken();
  return token ? { Authorization: `Bearer ${token}`, "Content-Type": "application/json" } : { "Content-Type": "application/json" };
}

export default function BrainPage() {
  const [query, setQuery] = React.useState("");
  const [docs, setDocs] = React.useState<KBDocument[]>([]);
  const [proposals, setProposals] = React.useState<Proposal[]>([]);
  const [busy, setBusy] = React.useState(false);

  const loadData = React.useCallback(async (q: string) => {
    try {
      const [kbRes, propRes] = await Promise.all([
        fetch(`/api/brain/kb/search?q=${encodeURIComponent(q)}&limit=20`, { headers: authHeaders() }),
        fetch("/api/brain/proposals?limit=30", { headers: authHeaders() }),
      ]);
      if (kbRes.ok) {
        const kbData = (await kbRes.json()) as { documents?: KBDocument[] };
        setDocs(kbData.documents ?? []);
      }
      if (propRes.ok) {
        const propData = (await propRes.json()) as { proposals?: Proposal[] };
        setProposals(propData.proposals ?? []);
      }
    } catch (e) {
      toast.error(`Failed to load Brain KB: ${(e as Error).message}`);
    }
  }, []);

  React.useEffect(() => {
    void loadData("");
  }, [loadData]);

  async function reviewProposal(id: number, status: "approved" | "rejected") {
    setBusy(true);
    try {
      const res = await fetch(`/api/brain/proposals/${id}`, {
        method: "PATCH",
        headers: authHeaders(),
        body: JSON.stringify({ status }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      toast.success(`Proposal #${id} ${status}`);
      await loadData(query);
    } catch (e) {
      toast.error(`Failed to update proposal: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex items-center gap-3">
        <BrainIcon className="h-6 w-6" />
        <div>
          <h1 className="font-semibold text-2xl">Defensive Brain &amp; Approval Queue</h1>
          <p className="text-muted-foreground text-sm">
            Grounded defensive knowledge index (PostgreSQL FTS) and human-gated improvement proposals.
          </p>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Knowledge Base Search</CardTitle>
          <CardDescription>Redacted defensive entries (CVE, CWE, OWASP, hardening policies, verified fixes).</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex gap-2">
            <Input
              placeholder="Search CVE, control ID, or remediation guidance..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <Button type="button" onClick={() => void loadData(query)}>
              <SearchIcon className="mr-1.5 h-4 w-4" />
              Search
            </Button>
          </div>
          {docs.length === 0 ? (
            <p className="text-muted-foreground text-sm">No knowledge entries match your query yet.</p>
          ) : (
            <div className="flex flex-col gap-3">
              {docs.map((doc) => (
                <div key={doc.id} className="rounded-md border p-3">
                  <div className="mb-1 flex items-center gap-2">
                    <Badge variant="outline">{doc.source_type}</Badge>
                    <span className="font-mono text-xs">{doc.source_key}</span>
                    <span className="font-medium text-sm">{doc.title}</span>
                  </div>
                  <p className="text-muted-foreground text-xs">{doc.body}</p>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Human Approval Queue</CardTitle>
          <CardDescription>No draft proposal changes live scoring or knowledge until explicitly approved.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {proposals.length === 0 ? (
            <p className="text-muted-foreground text-sm">No proposals staged.</p>
          ) : (
            proposals.map((p) => (
              <div key={p.id} className="flex flex-col justify-between gap-3 rounded-md border p-3 md:flex-row md:items-center">
                <div>
                  <div className="mb-1 flex items-center gap-2">
                    <Badge variant={p.status === "approved" ? "default" : "outline"}>{p.status}</Badge>
                    <Badge variant="secondary">{p.kind}</Badge>
                    <span className="text-muted-foreground text-xs">#{p.id} · by {p.proposed_by}</span>
                  </div>
                  <p className="text-sm">{p.rationale}</p>
                </div>
                {p.status === "draft" && (
                  <div className="flex gap-2">
                    <Button type="button" size="sm" disabled={busy} onClick={() => void reviewProposal(p.id, "approved")}>
                      <CheckCircle2Icon className="mr-1 h-4 w-4" />
                      Approve
                    </Button>
                    <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void reviewProposal(p.id, "rejected")}>
                      <XCircleIcon className="mr-1 h-4 w-4" />
                      Reject
                    </Button>
                  </div>
                )}
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
