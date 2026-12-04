import React from "react";
import { useQuery } from "@tanstack/react-query";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { StatusBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";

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
  const { data } = useQuery({
    queryKey: ["devices"],
    queryFn: () => apiFetch<DevicesResponse>("/api/devices"),
  });

  return (
    <MainLayout
      title="Users & Devices"
      subtitle="Manage organisational identities and monitored endpoints."
    >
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
