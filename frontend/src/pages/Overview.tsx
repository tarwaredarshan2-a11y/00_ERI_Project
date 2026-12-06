import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { ArrowRight, Cpu, FileWarning, MonitorCheck, ShieldAlert } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { AgentBadge, SeverityBadge, StatusBadge } from "../components/ui/Badge";
import { AGENT_META, apiFetch, formatUtcTimestamp } from "../services/api";
import type { OverviewData } from "../types/eri";

export const Overview: React.FC = () => {
  const [windowFilter, setWindowFilter] = useState<"24h" | "7d" | "30d">("7d");
  const [originFilter, setOriginFilter] = useState<"ALL" | "LIVE" | "MANUAL" | "RECORDED" | "SIMULATED">("ALL");
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const { data, isLoading } = useQuery({
    queryKey: ["overview", windowFilter],
    queryFn: () => apiFetch<OverviewData>(`/api/overview?window=${windowFilter}`),
    refetchInterval: 15000,
  });

  const { data: liveEvents = [] } = useQuery({
    queryKey: ["overview-live-events", originFilter],
    queryFn: () =>
      apiFetch<{
        finding_id: string;
        agent_name: string;
        source_id: string;
        data_origin: string;
        title: string;
        severity: string;
        observed_at: string;
      }[]>(`/api/evidence${originFilter === "ALL" ? "" : `?data_origin=${originFilter}`}`),
    refetchInterval: 15000,
  });

  const replayMutation = useMutation({
    mutationFn: () => apiFetch("/api/replay/load", { method: "POST" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const kpis = data?.kpis;

  return (
    <MainLayout
      title="Security Overview"
      subtitle="Live monitoring across your organisation (Scenario Replay available on demand)."
    >
      <div className="flex items-center justify-between mb-4">
        <div className="flex items-center gap-2 text-[12px] text-eri-secondary">
          <span className="text-eri-muted">Agent activity and source health below reflect persisted backend records.</span>
        </div>
        <button
          onClick={() => replayMutation.mutate()}
          disabled={replayMutation.isPending}
          className="text-[12px] px-3 py-1.5 rounded bg-eri-surface border border-eri-border text-eri-secondary hover:text-white transition"
        >
          {replayMutation.isPending ? "Loading Replay..." : "Load Scenario Replay (Demo)"}
        </button>
      </div>
      {/* Row 1: 4 KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[13px] text-eri-secondary">
            <span>Open incidents</span>
            <ShieldAlert className="w-4 h-4 text-[#F97316]" />
          </div>
          <div className="text-[30px] font-bold leading-[36px] text-eri-text">
            {isLoading ? "—" : kpis?.open_incidents ?? 0}
          </div>
          <div className="text-[12px] text-eri-muted">
            {kpis ? `${kpis.high_priority_open} require attention` : "Loading..."}
          </div>
        </Card>

        <Card className="h-[116px] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[13px] text-eri-secondary">
            <span>Critical &amp; high findings</span>
            <FileWarning className="w-4 h-4 text-[#EF4444]" />
          </div>
          <div className="text-[30px] font-bold leading-[36px] text-eri-text">
            {isLoading ? "—" : String(kpis?.critical_findings ?? 0).padStart(2, "0")}
          </div>
          <div className="text-[12px] text-eri-muted">Requires investigation</div>
        </Card>

        <Card className="h-[116px] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[13px] text-eri-secondary">
            <span>Agents with recorded tasks</span>
            <Cpu className="w-4 h-4 text-eri-blue" />
          </div>
          <div className="text-[30px] font-bold leading-[36px] text-eri-text">
            {isLoading ? "—" : `${kpis?.active_agents ?? 0}/${kpis?.total_agents ?? 4}`}
          </div>
          <div className="text-[12px] text-eri-muted">Task history, not host-process health</div>
        </Card>

        <Card className="h-[116px] flex flex-col justify-between">
          <div className="flex items-center justify-between text-[13px] text-eri-secondary">
            <span>Monitored endpoints</span>
            <MonitorCheck className="w-4 h-4 text-[#34D399]" />
          </div>
          <div className="text-[30px] font-bold leading-[36px] text-eri-text">
            {isLoading ? "—" : kpis?.monitored_endpoints ?? 0}
          </div>
          <div className="text-[12px] text-eri-muted">
            {kpis ? `${kpis.online_endpoints} online` : "Loading..."}
          </div>
        </Card>
      </div>

      {/* Row 2: Security Activity (65%) + Agent Health (35%) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <Card className="xl:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <div>
              <h2 className="text-[16px] font-semibold text-eri-text">Security Activity</h2>
              <p className="text-[12px] text-eri-secondary">
                Correlated incidents and specialist agent findings over time
              </p>
            </div>
            <div className="flex items-center gap-1 bg-eri-surface p-1 rounded-[6px] border border-eri-border">
              {(["24h", "7d", "30d"] as const).map((w) => (
                <button
                  key={w}
                  onClick={() => setWindowFilter(w)}
                  className={`px-2.5 py-1 text-[12px] font-medium rounded ${
                    windowFilter === w
                      ? "bg-eri-blue text-white"
                      : "text-eri-secondary hover:text-eri-text"
                  }`}
                >
                  {w === "24h" ? "24 hours" : w === "7d" ? "7 days" : "30 days"}
                </button>
              ))}
            </div>
          </div>
          <div className="h-[250px]">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data?.activity_series || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#29364A" />
                <XAxis dataKey="label" stroke="#94A3B8" fontSize={12} />
                <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#172337",
                    borderColor: "#29364A",
                    borderRadius: "8px",
                    color: "#F8FAFC",
                  }}
                />
                <Legend />
                <Line
                  type="monotone"
                  dataKey="findings"
                  name="Agent Findings"
                  stroke="#60A5FA"
                  strokeWidth={2}
                  dot={{ r: 3 }}
                />
                <Line
                  type="monotone"
                  dataKey="incidents"
                  name="Incidents"
                  stroke="#F97316"
                  strokeWidth={2}
                  dot={{ r: 3 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card className="xl:col-span-4 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-[16px] font-semibold text-eri-text">Agent Health</h2>
            <Link
              to="/agents/manage"
              className="text-[12px] font-medium text-eri-blue hover:underline"
            >
              Details
            </Link>
          </div>
          <div className="space-y-3 flex-1">
            {(data?.agent_health || []).map((a) => {
              const meta = AGENT_META[a.agent_name];
              return (
                <div
                  key={a.agent_name}
                  className="p-3 rounded-[8px] bg-eri-surface border border-eri-border border-l-[3px] flex items-center justify-between gap-2 transition-colors hover:bg-eri-card-hover"
                  style={{ borderLeftColor: meta?.color || "#94A3B8" }}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{ backgroundColor: meta?.color || "#94A3B8" }}
                      />
                      <span className="text-[13px] font-semibold text-eri-text truncate">
                        {a.display_name}
                      </span>
                    </div>
                    <div className="text-[11px] text-eri-muted mt-0.5">
                      {a.tasks_completed} tasks · {a.avg_processing_ms == null ? "—" : `${a.avg_processing_ms} ms avg`}
                    </div>
                  </div>
                  <StatusBadge status={a.status} />
                </div>
              );
            })}
          </div>
        </Card>
      </div>

      {/* Row 3: Recent Incidents */}
      <Card>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-[16px] font-semibold text-eri-text">Recent Incidents</h2>
          <Link
            to="/incidents"
            className="inline-flex items-center gap-1 text-[13px] font-semibold text-eri-blue hover:underline"
          >
            View All Incidents
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] font-semibold text-eri-secondary">
                <th className="py-2.5 px-3 w-[14%]">Incident ID</th>
                <th className="py-2.5 px-3 w-[30%]">Incident title</th>
                <th className="py-2.5 px-3 w-[15%]">Source</th>
                <th className="py-2.5 px-3 w-[12%]">Severity</th>
                <th className="py-2.5 px-3 w-[14%]">Status</th>
                <th className="py-2.5 px-3 w-[15%]">Created</th>
              </tr>
            </thead>
            <tbody>
              {(data?.recent_incidents || []).map((inc) => (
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
                    <div className="flex flex-wrap gap-1">
                      {inc.related_agents.map((ag) => (
                        <AgentBadge key={ag} agentName={ag} />
                      ))}
                    </div>
                  </td>
                  <td className="px-3">
                    <SeverityBadge severity={inc.severity} />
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
      </Card>

      {/* Row 4: Live Event Stream */}
      <Card>
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-[16px] font-semibold text-eri-text">Recent Evidence</h2>
            <p className="text-[12px] text-eri-secondary">Filter by evidence provenance; only LIVE represents active-source telemetry.</p>
          </div>
          <select
            value={originFilter}
            onChange={(event) => setOriginFilter(event.target.value as typeof originFilter)}
            className="rounded border border-eri-border bg-eri-surface px-2 py-1 text-xs text-eri-text"
            aria-label="Filter evidence by provenance"
          >
            <option value="ALL">All provenance</option>
            <option value="LIVE">LIVE</option>
            <option value="MANUAL">MANUAL</option>
            <option value="RECORDED">RECORDED</option>
            <option value="SIMULATED">SIMULATED</option>
          </select>
        </div>
        <div className="flex justify-end mb-3">
          <Link
            to="/agent-network"
            className="inline-flex items-center gap-1 text-[13px] font-semibold text-eri-blue hover:underline"
          >
            Open Agent Network
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
        {liveEvents.length === 0 ? (
          <p className="text-[12px] text-eri-secondary">
            No evidence matches this provenance filter.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="bg-eri-surface border-b border-eri-border text-[12px] font-semibold text-eri-secondary">
                  <th className="py-2 px-3">Timestamp</th>
                  <th className="py-2 px-3">Source</th>
                  <th className="py-2 px-3">Provenance</th>
                  <th className="py-2 px-3">Event</th>
                  <th className="py-2 px-3">Severity</th>
                </tr>
              </thead>
              <tbody>
                {liveEvents.slice(0, 8).map((ev) => (
                  <tr key={ev.finding_id} className="h-[42px] border-b border-eri-border text-[12px]">
                    <td className="px-3 text-eri-secondary whitespace-nowrap">
                      {formatUtcTimestamp(ev.observed_at)}
                    </td>
                    <td className="px-3 font-mono text-eri-muted">{ev.source_id}</td>
                    <td className="px-3 font-mono text-eri-secondary">{ev.data_origin}</td>
                    <td className="px-3 text-eri-text">{ev.title}</td>
                    <td className="px-3">
                      <SeverityBadge severity={ev.severity} />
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
