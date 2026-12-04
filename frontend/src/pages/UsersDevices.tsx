import React from "react";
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
  const { data } = useQuery({
    queryKey: ["devices"],
    queryFn: () => apiFetch<DevicesResponse>("/api/devices"),
  });

  const { data: requests } = useQuery({
    queryKey: ["access-requests"],
    queryFn: () => apiFetch<AccessRequestItem[]>("/api/auth/access-requests"),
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

  const pendingRequests = (requests || []).filter((r) => r.status === "pending");

  return (
    <MainLayout
      title="Users & Devices"
      subtitle="Manage organisational identities, access approvals, and monitored endpoints."
    >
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
