import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { StatusBadge } from "../components/ui/Badge";
import { AGENT_META, apiFetch, formatUtcTimestamp } from "../services/api";
import type { AgentHealth } from "../types/eri";

interface CommLogItem {
  id: string;
  orchestration_id: string;
  step_order: number;
  from_agent: string;
  to_agent: string;
  indicator_type: string;
  indicator_value: string;
  status: string;
  reason: string;
  duration_ms: number;
  created_at: string;
}

interface CollaborationMetrics {
  total_investigations: number;
  single_agent_count: number;
  two_agent_count: number;
  three_agent_count: number;
  four_agent_count: number;
  parallel_investigations_count: number;
  successful_delegation_rate: number;
  failed_delegation_rate: number;
  duplicate_task_rate: number;
  avg_tasks_per_investigation: number;
  avg_task_execution_ms: number;
}

interface CollectorStatusResponse {
  inbox_directory: string;
  files_waiting: number;
  auto_collector_enabled?: boolean;
  interval_seconds?: number;
  last_run_at?: string | null;
  collectors: {
    id: string;
    name: string;
    status: string;
    scope: string;
    limitation: string;
  }[];
}

export const AgentManagement: React.FC = () => {
  const queryClient = useQueryClient();
  const [orchResult, setOrchResult] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<string | null>(null);

  const { data: agents = [] } = useQuery({
    queryKey: ["agents-list"],
    queryFn: () => apiFetch<AgentHealth[]>("/api/agents"),
  });

  const { data: commLogs = [] } = useQuery({
    queryKey: ["comm-logs"],
    queryFn: () => apiFetch<CommLogItem[]>("/api/agents/comm-logs"),
  });

  const { data: collectorStatus } = useQuery({
    queryKey: ["collector-status"],
    queryFn: () => apiFetch<CollectorStatusResponse>("/api/agents/collectors/status"),
  });

  const { data: collabMetrics } = useQuery({
    queryKey: ["collaboration-metrics"],
    queryFn: () => apiFetch<CollaborationMetrics>("/api/investigations/metrics"),
  });

  const orchMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ orchestration_id: string; incident_id: string | null; comm_trace: CommLogItem[] }>(
        "/api/agents/orchestrate",
        {
          method: "POST",
          body: JSON.stringify({
          is_synthetic: true,
            sender: "billing@spoofed-vendor.xyz",
            recipient: "finance@acme-sme.local",
            subject: "URGENT wire transfer verification",
            body: "Verify at https://evil-pipe-1.xyz/a https://evil-pipe-2.xyz/b https://evil-pipe-3.xyz/c https://evil-pipe-4.xyz/d https://evil-pipe-1.xyz/dup",
            auth_results_header: "spf=fail dkim=fail dmarc=fail",
          }),
        }
      ),
    onSuccess: (res) => {
      setOrchResult(
        `Run ${res.orchestration_id} completed (${res.comm_trace.length} trace steps, incident=${res.incident_id || "none"}).`
      );
      queryClient.invalidateQueries({ queryKey: ["comm-logs"] });
      queryClient.invalidateQueries({ queryKey: ["agents-list"] });
    },
  });

  const scanMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ processed_count: number; skipped_duplicates: number }>(
        "/api/agents/collectors/scan-inbox",
        { method: "POST" }
      ),
    onSuccess: (res) => {
      setScanResult(
        `Inbox scan complete: ${res.processed_count} new file(s) analysed, ${res.skipped_duplicates} duplicate(s) skipped.`
      );
      queryClient.invalidateQueries({ queryKey: ["collector-status"] });
      queryClient.invalidateQueries({ queryKey: ["agents-list"] });
    },
  });

  const runAllMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ last_run_at: string; results: Record<string, Record<string, unknown>> }>(
        "/api/agents/collectors/run-all",
        { method: "POST" }
      ),
    onSuccess: (res) => {
      setScanResult(`All 4 Level 2 collectors ran at ${res.last_run_at}.`);
      queryClient.invalidateQueries({ queryKey: ["collector-status"] });
      queryClient.invalidateQueries({ queryKey: ["agents-list"] });
      queryClient.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  return (
    <MainLayout
      title="Agent Management"
      subtitle="Tenant-scoped task and finding activity. Agent host CPU and memory are not measured."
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
                  <div className="text-[16px] font-bold mt-0.5">
                    {a.avg_processing_ms === null ? "—" : `${a.avg_processing_ms} ms`}
                  </div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">CPU Usage</div>
                  <div className="font-mono text-[13px] font-semibold mt-0.5">
                    {a.cpu_pct == null ? "Not measured" : `${a.cpu_pct}%`}
                  </div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Memory</div>
                  <div className="font-mono text-[13px] font-semibold mt-0.5">
                    {a.mem_mb == null ? "Not measured" : `${a.mem_mb} MB`}
                  </div>
                </div>
                <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
                  <div className="text-eri-muted">Findings</div>
                  <div className="font-mono text-[13px] font-semibold mt-0.5">
                    {a.findings_generated ?? 0}
                  </div>
                </div>
              </div>

              <div className="text-[12px] text-eri-secondary">
                Last task: {a.last_heartbeat ? formatUtcTimestamp(a.last_heartbeat) : "No task has run"}
              </div>
            </Card>
          );
        })}
      </div>

      {/* Bounded Multi-Agent Orchestration & Communication Trace */}
      {collabMetrics && (
        <Card className="space-y-3">
          <div>
            <h2 className="text-[16px] font-semibold text-eri-text">
              Persisted Multi-Agent Collaboration Metrics
            </h2>
            <p className="text-[12px] text-eri-secondary">
              Measured strictly from persisted investigation, task, proposal, and evidence records.
            </p>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-[12px]">
            <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
              <div className="text-eri-muted">2-Agent Cases</div>
              <div className="text-[18px] font-bold mt-0.5">{collabMetrics.two_agent_count}</div>
            </div>
            <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
              <div className="text-eri-muted">3-Agent Cases</div>
              <div className="text-[18px] font-bold mt-0.5">{collabMetrics.three_agent_count}</div>
            </div>
            <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
              <div className="text-eri-muted">4-Agent Cases</div>
              <div className="text-[18px] font-bold mt-0.5">{collabMetrics.four_agent_count}</div>
            </div>
            <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
              <div className="text-eri-muted">Parallel Waves</div>
              <div className="text-[18px] font-bold mt-0.5">{collabMetrics.parallel_investigations_count}</div>
            </div>
            <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
              <div className="text-eri-muted">Delegation Success</div>
              <div className="text-[18px] font-bold mt-0.5">
                {Math.round(collabMetrics.successful_delegation_rate * 100)}%
              </div>
            </div>
            <div className="p-2.5 rounded bg-eri-surface border border-eri-border">
              <div className="text-eri-muted">Avg Task Time</div>
              <div className="text-[18px] font-bold mt-0.5">{collabMetrics.avg_task_execution_ms} ms</div>
            </div>
          </div>
        </Card>
      )}

      <Card className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-[16px] font-semibold text-eri-text">
              Bounded Agent Communication &amp; Orchestration Trace
            </h2>
            <p className="text-[12px] text-eri-secondary">
              Guardrails: indicator validation, deduplication, risk-based triggering, max 3 follow-up
              indicators, and 5s timeout.
            </p>
          </div>
          <Button onClick={() => orchMutation.mutate()} disabled={orchMutation.isPending}>
            {orchMutation.isPending ? "Running Pipeline..." : "Run Bounded Pipeline Test"}
          </Button>
        </div>

        {orchResult && (
          <div className="p-3 rounded-[6px] bg-[#0F291E] border border-[#22C55E]/30 text-[12px] text-[#86EFAC]">
            {orchResult}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2 px-3">Run ID</th>
                <th className="py-2 px-3">Flow</th>
                <th className="py-2 px-3">Indicator</th>
                <th className="py-2 px-3">Status</th>
                <th className="py-2 px-3">Reason</th>
              </tr>
            </thead>
            <tbody>
              {commLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-4 px-3 text-[13px] text-eri-secondary">
                    No orchestration traces recorded yet. Click &quot;Run Bounded Pipeline Test&quot; to observe
                    Email → Coordinator → Network/Log hand-offs.
                  </td>
                </tr>
              ) : (
                commLogs.slice(0, 15).map((log) => (
                  <tr key={log.id} className="border-b border-eri-border text-[12px]">
                    <td className="py-2 px-3 font-mono text-eri-blue-light">{log.orchestration_id}</td>
                    <td className="py-2 px-3 font-mono">
                      {log.from_agent} → {log.to_agent}
                    </td>
                    <td className="py-2 px-3 font-mono">{log.indicator_value}</td>
                    <td className="py-2 px-3">
                      <span className="px-2 py-0.5 rounded bg-eri-surface border border-eri-border font-mono text-[11px]">
                        {log.status}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-eri-secondary">{log.reason}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Card>

      {/* Level 2 Local Collectors */}
      {collectorStatus && (
        <Card className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-[16px] font-semibold text-eri-text">
                Level 2 Autonomous Telemetry Collectors
              </h2>
              <p className="text-[12px] text-eri-secondary font-mono">
                Auto-Collector: {collectorStatus.auto_collector_enabled ? `ON (every ${collectorStatus.interval_seconds}s)` : "OFF"} · Drop-folder: {collectorStatus.inbox_directory} ({collectorStatus.files_waiting} file(s))
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button
                onClick={() => runAllMutation.mutate()}
                disabled={runAllMutation.isPending}
              >
                {runAllMutation.isPending ? "Running Collectors..." : "Run All Live Collectors Now"}
              </Button>
              <Button
                variant="secondary"
                onClick={() => scanMutation.mutate()}
                disabled={scanMutation.isPending}
              >
                {scanMutation.isPending ? "Scanning Inbox..." : "Scan Drop-Folder Now"}
              </Button>
            </div>
          </div>

          {scanResult && (
            <div className="p-3 rounded-[6px] bg-eri-surface border border-eri-border text-[12px] text-eri-text">
              {scanResult}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {collectorStatus.collectors.map((c) => (
              <div key={c.id} className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border space-y-1.5">
                <div className="text-[13px] font-semibold text-eri-text">{c.name}</div>
                <div className="text-[12px] text-eri-secondary">{c.scope}</div>
                <div className="text-[11px] text-[#FCD34D]">Limitation: {c.limitation}</div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </MainLayout>
  );
};
