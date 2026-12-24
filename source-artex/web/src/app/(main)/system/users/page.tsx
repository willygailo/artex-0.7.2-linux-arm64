"use client";

import * as React from "react";

import { PlusIcon, ShieldCheckIcon, UserCheckIcon, UserXIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";

type RBACUser = {
  id: number;
  username: string;
  role: "admin" | "operator" | "approver" | "viewer";
  disabled: boolean;
  created_at: string;
};

type RoEAuditEntry = {
  id: number;
  task_id: number;
  actor: string;
  action: string;
  auth_ref?: string;
  profile?: string;
  note?: string;
  created_at: string;
};

export default function UsersAndAuditPage() {
  const [users, setUsers] = React.useState<RBACUser[]>([]);
  const [strictRBAC, setStrictRBAC] = React.useState(false);
  const [audit, setAudit] = React.useState<RoEAuditEntry[]>([]);
  const [taskFilter, setTaskFilter] = React.useState("");
  const [username, setUsername] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [role, setRole] = React.useState<RBACUser["role"]>("approver");
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const [uRes, aRes] = await Promise.all([
        api.usersList(),
        api.roeAuditList(taskFilter.trim() ? Number(taskFilter.trim()) : undefined),
      ]);
      setUsers(uRes.users ?? []);
      setStrictRBAC(Boolean(uRes.strict_rbac));
      setAudit(aRes.entries ?? []);
    } catch (e) {
      toast.error(`Failed to load RBAC/audit data: ${(e as Error).message}`);
    }
  }, [taskFilter]);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function createUser(e: React.FormEvent) {
    e.preventDefault();
    if (!username.trim() || !password) {
      toast.error("Username and password are required");
      return;
    }
    setBusy(true);
    try {
      await api.usersCreate(username.trim(), password, role);
      toast.success(`Created ${username.trim()} (${role})`);
      setUsername("");
      setPassword("");
      await load();
    } catch (err) {
      toast.error(`Create failed: ${(err as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  async function toggleDisabled(u: RBACUser) {
    try {
      await api.usersPatch(u.id, { disabled: !u.disabled });
      toast.success(u.disabled ? `Enabled ${u.username}` : `Disabled ${u.username}`);
      await load();
    } catch (err) {
      toast.error(`Update failed: ${(err as Error).message}`);
    }
  }

  return (
    <div className="flex flex-col gap-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-2xl">
            <ShieldCheckIcon className="size-6 text-violet-500" /> Users & RoE Audit
          </h1>
          <p className="text-muted-foreground text-sm">
            Manage optional multi-operator RBAC accounts and review immutable Rules of Engagement / RBAC audit events.
          </p>
        </div>
        <Badge variant={strictRBAC ? "default" : "secondary"}>
          ARTEX_STRICT_RBAC={strictRBAC ? "1 (approver ≠ actor)" : "0 (standard)"}
        </Badge>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Add RBAC Operator Account</CardTitle>
          <CardDescription>
            Primary admin account (`ARTEX`) remains active; create separate approver/operator/viewer accounts for separation of duties.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={createUser} className="grid gap-3 md:grid-cols-4">
            <div className="grid gap-1">
              <Label htmlFor="u-name">Username</Label>
              <Input id="u-name" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="approver-alice" />
            </div>
            <div className="grid gap-1">
              <Label htmlFor="u-pass">Password</Label>
              <Input id="u-pass" type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Min 12 characters" />
            </div>
            <div className="grid gap-1">
              <Label>Role</Label>
              <Select value={role} onValueChange={(v) => setRole(v as RBACUser["role"])}>
                <SelectTrigger><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="admin">admin</SelectItem>
                  <SelectItem value="approver">approver</SelectItem>
                  <SelectItem value="operator">operator</SelectItem>
                  <SelectItem value="viewer">viewer</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex items-end">
              <Button type="submit" disabled={busy} className="w-full">
                <PlusIcon className="mr-1 size-4" /> Create User
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">RBAC Accounts ({users.length})</CardTitle>
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b text-muted-foreground text-xs">
              <tr>
                <th className="py-2 pr-3">Username</th>
                <th className="py-2 pr-3">Role</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Created</th>
                <th className="py-2 text-right">Action</th>
              </tr>
            </thead>
            <tbody>
              {users.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-4 text-center text-muted-foreground">
                    No secondary RBAC users created yet.
                  </td>
                </tr>
              )}
              {users.map((u) => (
                <tr key={u.id} className="border-b last:border-0">
                  <td className="py-2 pr-3 font-mono">{u.username}</td>
                  <td className="py-2 pr-3"><Badge variant="outline">{u.role}</Badge></td>
                  <td className="py-2 pr-3">
                    <Badge variant={u.disabled ? "destructive" : "default"}>
                      {u.disabled ? "disabled" : "active"}
                    </Badge>
                  </td>
                  <td className="py-2 pr-3 text-muted-foreground text-xs">{u.created_at}</td>
                  <td className="py-2 text-right">
                    <Button variant="outline" size="sm" onClick={() => void toggleDisabled(u)}>
                      {u.disabled ? <UserCheckIcon className="mr-1 size-3.5" /> : <UserXIcon className="mr-1 size-3.5" />}
                      {u.disabled ? "Enable" : "Disable"}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">Immutable RoE & RBAC Audit Log</CardTitle>
            <CardDescription>Newest entries first (read-only).</CardDescription>
          </div>
          <Input
            className="w-40"
            placeholder="Filter Task ID"
            value={taskFilter}
            onChange={(e) => setTaskFilter(e.target.value)}
          />
        </CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b text-muted-foreground text-xs">
              <tr>
                <th className="py-2 pr-3">Time</th>
                <th className="py-2 pr-3">Task</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Ref / Profile</th>
                <th className="py-2">Note</th>
              </tr>
            </thead>
            <tbody>
              {audit.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-4 text-center text-muted-foreground">
                    No audit entries found.
                  </td>
                </tr>
              )}
              {audit.map((a) => (
                <tr key={a.id} className="border-b last:border-0">
                  <td className="py-2 pr-3 whitespace-nowrap text-muted-foreground text-xs">{a.created_at}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{a.task_id > 0 ? `#${a.task_id}` : "—"}</td>
                  <td className="py-2 pr-3 font-mono text-xs">{a.actor}</td>
                  <td className="py-2 pr-3"><Badge variant="outline">{a.action}</Badge></td>
                  <td className="py-2 pr-3 text-xs">{[a.auth_ref, a.profile].filter(Boolean).join(" / ") || "—"}</td>
                  <td className="py-2 text-xs">{a.note || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}
