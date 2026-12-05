import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { StatusBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";

interface AccessRequestItem {
  id: string;
  email: string;
  full_name: string;
  request_type: string;
  organisation_id: string | null;
  requested_org_name: string | null;
  requested_org_domain: string | null;
  department: string;
  justification: string;
  status: string;
  email_verified?: boolean;
  created_at: string;
}

interface InviteItem {
  id: string;
  email: string;
  organisation_id: string;
  role: string;
  invited_by: string;
  used: boolean;
  created_at: string;
}

interface DevicesResponse {
  devices: {
    id: string;
    hostname: string;
    os: string;
    ip_address: string;
    user_email: string;
    status: string;
    last_seen: string;
  }[];
  users: {
    id: number;
    email: string;
    full_name: string;
    role: string;
    is_active: boolean;
  }[];
}

export const UsersDevices: React.FC = () => {
  const queryClient = useQueryClient();
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"analyst" | "admin">("analyst");
  const [inviteError, setInviteError] = useState<string | null>(null);

  const { data } = useQuery({
    queryKey: ["devices"],
    queryFn: () => apiFetch<DevicesResponse>("/api/devices"),
  });

  const { data: requests } = useQuery({
    queryKey: ["access-requests"],
    queryFn: () => apiFetch<AccessRequestItem[]>("/api/auth/access-requests"),
    retry: false,
  });

  const { data: invites } = useQuery({
    queryKey: ["invites"],
    queryFn: () => apiFetch<InviteItem[]>("/api/auth/invites"),
    retry: false,
  });

  const decisionMutation = useMutation({
    mutationFn: ({ id, decision, role }: { id: string; decision: "approve" | "reject"; role?: "analyst" | "admin" }) =>
      apiFetch(`/api/auth/access-requests/${id}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision, role: role || "analyst" }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["access-requests"] });
      queryClient.invalidateQueries({ queryKey: ["devices"] });
    },
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/auth/invites", {
        method: "POST",
        body: JSON.stringify({ email: inviteEmail, role: inviteRole }),
      }),
    onSuccess: () => {
      setInviteEmail("");
      setInviteError(null);
      queryClient.invalidateQueries({ queryKey: ["invites"] });
    },
    onError: (err) => setInviteError(err instanceof Error ? err.message : "Failed to invite"),
  });

  const deleteInviteMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/auth/invites/${id}`, { method: "DELETE" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["invites"] }),
  });

  const toggleUserMutation = useMutation({
    mutationFn: ({ id, is_active }: { id: number; is_active: boolean }) =>
      apiFetch(`/api/auth/users/${id}/access`, {
        method: "PATCH",
        body: JSON.stringify({ is_active }),
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["devices"] }),
  });

  const pendingRequests = (requests || []).filter((r) => r.status === "pending");

  return (
    <MainLayout
      title="Users & Devices"
      subtitle="Manage organisational identities, email allowlist invites, access approvals, and monitored endpoints."
    >
      {invites && (
        <Card className="space-y-3">
          <h2 className="text-[16px] font-semibold">Allowed Email Invites (Pre-Authorised Access)</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              inviteMutation.mutate();
            }}
            className="flex flex-wrap items-center gap-2"
          >
            <input
              type="email"
              required
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              placeholder="analyst@company.com"
              className="h-[38px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px] min-w-[240px]"
            />
            <select
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as "analyst" | "admin")}
              className="h-[38px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px]"
            >
              <option value="analyst">Analyst</option>
              <option value="admin">Admin</option>
            </select>
            <Button type="submit" className="h-[38px]" disabled={inviteMutation.isPending}>
              {inviteMutation.isPending ? "Adding..." : "Allow Email"}
            </Button>
          </form>
          {inviteError && <div className="text-[12px] text-[#FCA5A5]">{inviteError}</div>}
          {invites.length > 0 && (
            <div className="flex flex-wrap gap-2 pt-1">
              {invites.map((inv) => (
                <div
                  key={inv.id}
                  className="px-3 py-1.5 rounded bg-eri-surface border border-eri-border text-[12px] flex items-center gap-2"
                >
                  <span className="font-mono">{inv.email}</span>
                  <span className="uppercase text-[10px] text-eri-muted">({inv.role})</span>
                  <span className={inv.used ? "text-[#86EFAC]" : "text-[#FCD34D]"}>
                    {inv.used ? "Activated" : "Invited"}
                  </span>
                  {!inv.used && (
                    <button
                      type="button"
                      onClick={() => deleteInviteMutation.mutate(inv.id)}
                      className="text-eri-muted hover:text-[#FCA5A5] ml-1"
                    >
                      ×
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {requests && (
        <Card>
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-[16px] font-semibold">
              Pending Access Requests ({pendingRequests.length})
            </h2>
          </div>
          {pendingRequests.length === 0 ? (
            <div className="text-[13px] text-eri-secondary py-3">
              No pending organisation or department access requests.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                    <th className="py-2.5 px-3">Requester</th>
                    <th className="py-2.5 px-3">Email</th>
                    <th className="py-2.5 px-3">OTP Verified</th>
                    <th className="py-2.5 px-3">Type</th>
                    <th className="py-2.5 px-3">Department / Org</th>
                    <th className="py-2.5 px-3">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {pendingRequests.map((req) => (
                    <tr key={req.id} className="h-[52px] border-b border-eri-border text-[13px]">
                      <td className="px-3 font-medium">{req.full_name}</td>
                      <td className="px-3 font-mono text-[12px]">{req.email}</td>
                      <td className="px-3 text-[12px]">
                        <span className={req.email_verified ? "text-[#86EFAC]" : "text-[#FCD34D]"}>
                          {req.email_verified ? "Verified" : "Pending OTP"}
                        </span>
                      </td>
                      <td className="px-3 text-[12px]">
                        {req.request_type === "create_org" ? "New Organisation" : "Join Organisation"}
                      </td>
                      <td className="px-3 text-[12px] text-eri-secondary">
                        {req.department}
                        {req.requested_org_name ? ` · ${req.requested_org_name} (${req.requested_org_domain})` : ""}
                      </td>
                      <td className="px-3">
                        <div className="flex items-center gap-2">
                          <Button
                            className="h-8 px-3 text-[12px]"
                            disabled={decisionMutation.isPending}
                            onClick={() =>
                              decisionMutation.mutate({ id: req.id, decision: "approve", role: "analyst" })
                            }
                          >
                            Approve
                          </Button>
                          <Button
                            className="h-8 px-3 text-[12px]"
                            variant="secondary"
                            disabled={decisionMutation.isPending}
                            onClick={() =>
                              decisionMutation.mutate({ id: req.id, decision: "reject" })
                            }
                          >
                            Reject
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      <Card>
        <h2 className="text-[16px] font-semibold mb-3">Organisational Users</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Name</th>
                <th className="py-2.5 px-3">Email</th>
                <th className="py-2.5 px-3">Role</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Website Access</th>
              </tr>
            </thead>
            <tbody>
              {(data?.users || []).map((u) => (
                <tr key={u.id} className="h-[48px] border-b border-eri-border text-[13px]">
                  <td className="px-3 font-medium">{u.full_name}</td>
                  <td className="px-3 font-mono text-[12px]">{u.email}</td>
                  <td className="px-3 uppercase text-[12px]">{u.role}</td>
                  <td className="px-3">
                    <StatusBadge status={u.is_active ? "active" : "offline"} />
                  </td>
                  <td className="px-3">
                    {invites && (
                      <Button
                        variant="secondary"
                        className="h-7 px-2.5 text-[11px]"
                        onClick={() => toggleUserMutation.mutate({ id: u.id, is_active: !u.is_active })}
                      >
                        {u.is_active ? "Revoke" : "Restore"}
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card>
        <h2 className="text-[16px] font-semibold mb-3">
          Monitored Endpoints ({data?.devices.length || 0})
        </h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Device ID</th>
                <th className="py-2.5 px-3">Hostname</th>
                <th className="py-2.5 px-3">OS</th>
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Assigned User</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Last Seen</th>
              </tr>
            </thead>
            <tbody>
              {(data?.devices || []).map((d) => (
                <tr key={d.id} className="h-[48px] border-b border-eri-border text-[13px]">
                  <td className="px-3 font-mono text-[12px] text-eri-blue-light">{d.id}</td>
                  <td className="px-3 font-mono text-[12px] font-semibold">{d.hostname}</td>
                  <td className="px-3 text-eri-secondary">{d.os}</td>
                  <td className="px-3 font-mono text-[12px]">{d.ip_address}</td>
                  <td className="px-3 font-mono text-[12px]">{d.user_email}</td>
                  <td className="px-3">
                    <StatusBadge status={d.status} />
                  </td>
                  <td className="px-3 text-[12px] text-eri-secondary">
                    {formatUtcTimestamp(d.last_seen)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </MainLayout>
  );
};
