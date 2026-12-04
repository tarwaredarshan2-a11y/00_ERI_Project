import React from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Download } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { apiFetch, getToken } from "../services/api";

interface ReportData {
  total_incidents: number;
  total_findings: number;
  severity_distribution: { name: string; value: number }[];
  status_distribution: { name: string; value: number }[];
  agent_findings: { agent: string; findings: number }[];
}

export const Reports: React.FC = () => {
  const { data } = useQuery({
    queryKey: ["reports"],
    queryFn: () => apiFetch<ReportData>("/api/reports"),
  });

  const exportCsv = async () => {
    const res = await fetch("/api/reports/export.csv", {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "eri-incidents.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <MainLayout
      title="Reports & Analytics"
      subtitle="Understand security trends and investigation outcomes across your organisation."
    >
      <div className="flex justify-end gap-2">
        <Button variant="secondary" onClick={() => window.print()}>
          Print / Save PDF
        </Button>
        <Button onClick={exportCsv}>
          <Download className="w-4 h-4" />
          Export CSV
        </Button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <Card>
          <h2 className="text-[16px] font-semibold mb-4">Incident Severity Distribution</h2>
          <div className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.severity_distribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#29364A" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#172337",
                    borderColor: "#29364A",
                    color: "#F8FAFC",
                  }}
                />
                <Bar dataKey="value" fill="#3B82F6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <h2 className="text-[16px] font-semibold mb-4">Agent-Wise Findings</h2>
          <div className="h-[260px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.agent_findings || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#29364A" />
                <XAxis dataKey="agent" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#172337",
                    borderColor: "#29364A",
                    color: "#F8FAFC",
                  }}
                />
                <Bar dataKey="findings" fill="#34D399" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>
    </MainLayout>
  );
};
