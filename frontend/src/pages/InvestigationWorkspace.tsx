import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { SeverityBadge, StatusBadge } from "../components/ui/Badge";
import { AGENT_META, apiFetch, formatUtcTimestamp } from "../services/api";

interface InvestigationSummary {
  investigation_id: string;
  incident_id?: string | null;
  orchestration_id?: string | null;
  title: string;
  status: string;
  analysis_verdict: string;
  initial_event_type: string;
  summary: string;
  created_at: string;
}

interface InvestigationDetail extends InvestigationSummary {
  missing_telemetry: string[];
  conflicting_findings: { entity_type: string; entity_value: string; reason: string }[];
  completion_checks: Record<string, unknown>;
  tasks: {
    task_id: string;
    agent_name: string;
    task_type: string;
    indicator_type: string;
    indicator_value: string;
    priority: string;
    depth: number;
    status: string;
    result_finding_id?: string | null;
    error_message?: string | null;
    duration_ms: number;
  }[];
  proposals: {
    proposal_id: string;
    from_agent: string;
    target_agent: string;
    indicator_type: string;
    indicator_value: string;
    reason: string;
    validation_status: string;
    validation_reason: string;
  }[];
  findings: {
    finding_id: string;
    agent_name: string;
    severity: string;
    confidence: string;
    title: string;
    summary: string;
    analysis_status: string;
  }[];
}

export const InvestigationWorkspace: React.FC = () => {
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data: investigations = [] } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => apiFetch<InvestigationSummary[]>("/api/investigations"),
  });

  const activeId = selectedId || investigations[0]?.investigation_id || null;

  const { data: detail } = useQuery({
    queryKey: ["investigation-detail", activeId],
    queryFn: () => apiFetch<InvestigationDetail>(`/api/investigations/${activeId}`),
    enabled: Boolean(activeId),
  });

  const runNetworkChain = useMutation({
    mutationFn: () =>
      apiFetch<{ investigation_id: string }>("/api/investigations", {
        method: "POST",
        body: JSON.stringify({
          event_type: "network",
          title: "Multi-Agent Network C2 -> Endpoint Investigation",
          source_id: "SRC-WORKSPACE-NET",
          payload: {
            events: [
              {
                src_ip: "10.20.4.22",
                dst_ip: "185.220.101.7",
                dst_port: 4444,
                domain: "beacon-c2.xyz",
                device: "WS-FIN-22",
                user: "bob@acme-sme.local",
              },
            ],
            endpoint_events: [
              {
                user: "bob@acme-sme.local",
                device: "WS-FIN-22",
                parent_process: "winword.exe",
                process: "powershell.exe",
                command_line: "powershell -EncodedCommand SQBFAFgA",
              },
            ],
          },
        }),
      }),
    onSuccess: (res) => {
      setSelectedId(res.investigation_id);
      queryClient.invalidateQueries({ queryKey: ["investigations"] });
    },
  });

  return (
    <MainLayout
      title="Investigation Workspace"
      subtitle="Dynamic multi-agent task proposals, orchestrator validation, and completion checks."
    >
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-[#94A3B8]">
            Inspect shared investigation state, agent proposals, and execution outcomes.
          </div>
          <Button onClick={() => runNetworkChain.mutate()} disabled={runNetworkChain.isPending}>
            {runNetworkChain.isPending ? "Running..." : "Run Network → Endpoint Chain"}
          </Button>
        </div>

        <div className="grid gap-6 lg:grid-cols-3">
          <Card className="space-y-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Investigations</h3>
              <p className="text-xs text-[#94A3B8]">{investigations.length} recorded</p>
            </div>
            <div className="space-y-2 max-h-[520px] overflow-y-auto">
              {investigations.length === 0 ? (
                <p className="text-xs text-[#94A3B8]">No dynamic investigations yet. Trigger one above or via Email/Network.</p>
              ) : (
                investigations.map((inv) => (
                  <button
                    key={inv.investigation_id}
                    onClick={() => setSelectedId(inv.investigation_id)}
                    className={`w-full text-left p-3 rounded border transition ${
                      activeId === inv.investigation_id
                        ? "bg-[#111C2D] border-[#60A5FA]"
                        : "bg-[#0F172A] border-[#1E293B] hover:border-[#334155]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-[#60A5FA]">{inv.investigation_id}</span>
                      <StatusBadge status={inv.status} />
                    </div>
                    <div className="text-xs font-medium text-white mt-1 truncate">{inv.title}</div>
                    <div className="text-[11px] text-[#64748B] mt-1">
                      {inv.initial_event_type} · verdict: {inv.analysis_verdict} · {formatUtcTimestamp(inv.created_at)}
                    </div>
                  </button>
                ))
              )}
            </div>
          </Card>

          <div className="lg:col-span-2 space-y-6">
            {detail ? (
              <>
                <Card className="space-y-2">
                  <div className="text-sm font-semibold text-white">
                    {detail.investigation_id} — {detail.title}
                  </div>
                  <div className="text-xs text-[#94A3B8]">
                    Status: {detail.status} | Verdict: {detail.analysis_verdict}
                    {detail.incident_id ? ` | Incident: ${detail.incident_id}` : ""}
                  </div>
                  <p className="text-xs text-[#CBD5E1]">{detail.summary}</p>
                  {detail.missing_telemetry.length > 0 && (
                    <div className="p-2.5 rounded bg-[#451A03]/40 border border-[#F59E0B]/40 text-xs text-[#FCD34D]">
                      Missing Telemetry: {detail.missing_telemetry.join("; ")}
                    </div>
                  )}
                  {detail.conflicting_findings.length > 0 && (
                    <div className="p-2.5 rounded bg-[#450A0A]/40 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
                      Conflicting Findings: {detail.conflicting_findings.map((c) => c.reason).join("; ")}
                    </div>
                  )}
                </Card>

                <Card className="space-y-3">
                  <div>
                    <h3 className="text-sm font-semibold text-white">Agent Tasks (Pending / Completed / Failed)</h3>
                    <p className="text-xs text-[#94A3B8]">{detail.tasks.length} tasks</p>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-[#1E293B] text-[#94A3B8]">
                          <th className="py-2 pr-3">Task</th>
                          <th className="py-2 pr-3">Agent</th>
                          <th className="py-2 pr-3">Indicator</th>
                          <th className="py-2 pr-3">Depth</th>
                          <th className="py-2 pr-3">Status</th>
                          <th className="py-2">Result / Error</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E293B]/60">
                        {detail.tasks.map((t) => (
                          <tr key={t.task_id}>
                            <td className="py-2 pr-3 font-mono text-[#CBD5E1]">{t.task_id}</td>
                            <td className="py-2 pr-3 text-white">{AGENT_META[t.agent_name]?.label || t.agent_name}</td>
                            <td className="py-2 pr-3 font-mono text-[#94A3B8]">{t.indicator_type}: {t.indicator_value}</td>
                            <td className="py-2 pr-3">{t.depth}</td>
                            <td className="py-2 pr-3"><StatusBadge status={t.status} /></td>
                            <td className="py-2 text-[#94A3B8]">{t.result_finding_id || t.error_message || `${t.duration_ms}ms`}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Card>

                <Card className="space-y-3">
                  <div>
                    <h3 className="text-sm font-semibold text-white">Dynamic Task Proposals & Orchestrator Decisions</h3>
                    <p className="text-xs text-[#94A3B8]">{detail.proposals.length} proposals</p>
                  </div>
                  {detail.proposals.length === 0 ? (
                    <p className="text-xs text-[#94A3B8]">No follow-up proposals were emitted for this investigation.</p>
                  ) : (
                    <div className="space-y-2">
                      {detail.proposals.map((p) => (
                        <div key={p.proposal_id} className="p-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-white font-medium">
                              {p.from_agent} → {p.target_agent} ({p.indicator_type}: {p.indicator_value})
                            </span>
                            <StatusBadge status={p.validation_status} />
                          </div>
                          <div className="text-[#94A3B8] mt-1">{p.validation_reason || p.reason}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </Card>

                <Card className="space-y-3">
                  <div>
                    <h3 className="text-sm font-semibold text-white">Correlated Findings</h3>
                    <p className="text-xs text-[#94A3B8]">{detail.findings.length} findings</p>
                  </div>
                  <div className="space-y-2">
                    {detail.findings.map((f) => (
                      <div key={f.finding_id} className="p-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs flex items-start justify-between gap-3">
                        <div>
                          <div className="font-medium text-white">{f.title}</div>
                          <div className="text-[#94A3B8] mt-0.5">{f.summary}</div>
                        </div>
                        <SeverityBadge severity={f.severity} />
                      </div>
                    ))}
                  </div>
                </Card>
              </>
            ) : (
              <Card>
                <h3 className="text-sm font-semibold text-white mb-1">Investigation Details</h3>
                <p className="text-xs text-[#94A3B8]">Select an investigation on the left to inspect its tasks, proposals, and findings.</p>
              </Card>
            )}
          </div>
        </div>
      </div>
    </MainLayout>
  );
};
