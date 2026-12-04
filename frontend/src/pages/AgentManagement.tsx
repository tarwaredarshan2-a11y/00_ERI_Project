import React from "react";
import { useQuery } from "@tanstack/react-query";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { StatusBadge } from "../components/ui/Badge";
import { AGENT_META, apiFetch, formatUtcTimestamp } from "../services/api";
import type { AgentHealth } from "../types/eri";

export const AgentManagement: React.FC = () => {
  const { data: agents = [] } = useQuery({
    queryKey: ["agents-list"],
    queryFn: () => apiFetch<AgentHealth[]>("/api/agents"),
  });

  return (
    <MainLayout
      title="Agent Management"
      subtitle="Monitor the availability, throughput and resource telemetry of ERI specialist agents."
    >
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        {agents.map((a) => {
          const meta = AGENT_META[a.agent_name];
          return (
            <Card key={a.agent_name} className="space-y-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <span
                    className="w-3 h-3 rounded-full"
                    style={{ backgroundColor: meta?.color || "#94A3B8" }}
                  />
                  <div>
                    <h2 className="text-[16px] font-semibold text-eri-text">{a.display_name}</h2>
                    <div className="font-mono text-[11px] text-eri-muted">{a.agent_name}</div>
                  </div>
                </div>
                <StatusBadge status={a.status} />
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-[12px]">
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Tasks Completed</div>
                  <div className="text-[16px] font-bold mt-0.5">{a.tasks_completed}</div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Failed Tasks</div>
                  <div className="text-[16px] font-bold mt-0.5">{a.failed_tasks}</div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Avg Latency</div>
                  <div className="text-[16px] font-bold mt-0.5">{a.avg_processing_ms} ms</div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">CPU Usage</div>
                  <div className="font-mono text-[13px] font-semibold mt-0.5">{a.cpu_pct ?? 0}%</div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Memory</div>
                  <div className="font-mono text-[13px] font-semibold mt-0.5">{a.mem_mb ?? 0} MB</div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Findings</div>
                  <div className="font-mono text-[13px] font-semibold mt-0.5">
                    {a.findings_generated ?? 0}
                  </div>
                </div>
              </div>

              <div className="text-[12px] text-eri-secondary">
                Last heartbeat: {formatUtcTimestamp(a.last_heartbeat)}
              </div>
            </Card>
          );
        })}
      </div>
    </MainLayout>
  );
};
