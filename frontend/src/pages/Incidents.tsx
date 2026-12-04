import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Download, Search } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { AgentBadge, SeverityBadge, StatusBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp, getToken } from "../services/api";
import type { IncidentSummary } from "../types/eri";

export const Incidents: React.FC = () => {
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [agent, setAgent] = useState("");

  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (severity) params.set("severity", severity);
  if (status) params.set("status", status);
  if (agent) params.set("agent", agent);

  const { data: incidents = [], isLoading } = useQuery({
    queryKey: ["incidents", q, severity, status, agent],
    queryFn: () => apiFetch<IncidentSummary[]>(`/api/incidents?${params.toString()}`),
  });

  const handleExportCsv = async () => {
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
      title="Incident Management"
      subtitle="Review, prioritise and investigate security incidents."
    >
      <Card>
        <div className="flex flex-wrap items-center gap-3 mb-5">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-eri-muted absolute left-3 top-3" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search incidents by ID, title, or entity..."
              className="w-full h-[40px] pl-9 pr-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text placeholder:text-eri-muted focus:outline-none focus:border-eri-blue"
            />
          </div>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px] text-eri-text"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px] text-eri-text"
          >
            <option value="">All Statuses</option>
            <option value="new">New</option>
            <option value="under_investigation">Under investigation</option>
            <option value="awaiting_approval">Awaiting approval</option>
            <option value="confirmed">Confirmed</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False positive</option>
            <option value="closed">Closed</option>
          </select>

          <select
            value={agent}
            onChange={(e) => setAgent(e.target.value)}
            className="h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px] text-eri-text"
          >
            <option value="">All Agents</option>
            <option value="email_security">Email Agent</option>
            <option value="file_security">File Agent</option>
            <option value="network_security">Network Agent</option>
            <option value="log_analysis">Log Agent</option>
          </select>

          <Button variant="secondary" onClick={handleExportCsv}>
            <Download className="w-4 h-4" />
            Export CSV
          </Button>
        </div>

        {isLoading ? (
          <div className="py-12 text-center text-eri-secondary">Loading incidents...</div>
        ) : incidents.length === 0 ? (
          <div className="py-12 text-center space-y-1">
            <div className="text-[16px] font-semibold text-eri-text">No incidents found</div>
            <div className="text-[13px] text-eri-secondary">
              There are no incidents matching your current filters.
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-eri-surface border-b border-eri-border text-[12px] font-semibold text-eri-secondary">
                  <th className="py-2.5 px-3">Incident ID</th>
                  <th className="py-2.5 px-3">Title</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Confidence</th>
                  <th className="py-2.5 px-3">Related agents</th>
                  <th className="py-2.5 px-3">Affected entity</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Created</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    onClick={() => navigate(`/incidents/${inc.incident_id}`)}
                    className="h-[48px] border-b border-eri-border hover:bg-eri-card-hover cursor-pointer text-[13px]"
                  >
                    <td className="px-3 font-mono text-[12px] text-eri-blue-light font-medium">
                      {inc.incident_id}
                    </td>
                    <td className="px-3 font-medium text-eri-text">{inc.title}</td>
                    <td className="px-3">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td
                      className="px-3 font-mono text-[12px] text-eri-secondary"
                      title={`Method: ${inc.confidence_method}`}
                    >
                      {inc.confidence !== null && inc.confidence !== undefined
                        ? `${inc.confidence}%`
                        : "N/A"}
                    </td>
                    <td className="px-3">
                      <div className="flex flex-wrap gap-1">
                        {inc.related_agents.map((ag) => (
                          <AgentBadge key={ag} agentName={ag} />
                        ))}
                      </div>
                    </td>
                    <td className="px-3 font-mono text-[12px] text-eri-text">
                      {inc.affected_entity}
                    </td>
                    <td className="px-3">
                      <StatusBadge status={inc.status} />
                    </td>
                    <td className="px-3 text-[12px] text-eri-secondary whitespace-nowrap">
                      {formatUtcTimestamp(inc.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </MainLayout>
  );
};
