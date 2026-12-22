"use client";

import * as React from "react";

import { BookOpenCheckIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { PlaybookPreset } from "@/lib/types";

export function PlaybookSelector({
  onApply,
}: {
  onApply: (playbook: PlaybookPreset) => void;
}) {
  const [playbooks, setPlaybooks] = React.useState<PlaybookPreset[]>([]);
  const [selected, setSelected] = React.useState<string>("");

  React.useEffect(() => {
    api
      .playbooks()
      .then((res) => setPlaybooks(res.playbooks ?? []))
      .catch(() => setPlaybooks([]));
  }, []);

  if (playbooks.length === 0) return null;

  return (
    <div className="rounded-lg border p-3 space-y-2">
      <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
        <BookOpenCheckIcon className="size-3.5 text-primary" /> Authorized Methodology Playbooks
      </div>
      <div className="flex flex-wrap gap-1.5">
        {playbooks.map((pb) => (
          <Button
            key={pb.key}
            type="button"
            size="sm"
            variant={selected === pb.key ? "default" : "outline"}
            onClick={() => {
              setSelected(pb.key);
              onApply(pb);
            }}
            className="h-7 text-xs"
            title={pb.description}
          >
            {pb.name}
          </Button>
        ))}
      </div>
      {selected && (() => {
        const pb = playbooks.find((p) => p.key === selected);
        if (!pb) return null;
        return (
          <div className="text-[11px] text-muted-foreground space-y-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge variant="secondary" className="text-[10px]">
                {pb.standard}
              </Badge>
              <Badge variant="outline" className="text-[10px]">
                RoE: {pb.recommended_roe_profile}
              </Badge>
              <span>{pb.specialist_roles.length} specialist(s) · {pb.skills.length} skill(s)</span>
            </div>
            <p>{pb.description}</p>
          </div>
        );
      })()}
    </div>
  );
}
