import React, { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Background,
  Controls,
  Edge,
  MarkerType,
  Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  PolarAngleAxis,
  PolarGrid,
  Radar,
  RadarChart,
  ResponsiveContainer,
} from "recharts";
import { ArrowRight, Cpu, FileSearch, Globe, Mail, Terminal } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { SeverityBadge, StatusBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";

interface InvSummary {
  investigation_id: string;
  incident_id?: string | null;
  title: string;
  status: string;
  analysis_verdict: string;
  initial_event_type: string;
  created_at: string;
}

interface InvTask {
  task_id: string;
  proposal_id?: string | null;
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
}

interface InvProposal {
  proposal_id: string;
  from_agent: string;
  target_agent: string;
  indicator_type: string;
  indicator_value: string;
  reason: string;
  validation_status: string;
  validation_reason: string;
}

interface InvFinding {
  finding_id: string;
  evidence_id: string;
  agent_name: string;
  severity: string;
  confidence: string;
  title: string;
  summary: string;
  analysis_status: string;
  event_time?: string;
}

interface InvDetail extends InvSummary {
  summary: string;
  missing_telemetry: string[];
  tasks: InvTask[];
  proposals: InvProposal[];
  findings: InvFinding[];
  graph: {
    nodes: { id: string; label: string; kind: string }[];
    edges: { id: string; source: string; target: string; label: string; link_kind: string; reason: string }[];
  };
}

const PIPELINE_AGENTS = [
  { key: "email_security", title: "EMAIL AGENT", icon: Mail, color: "#38BDF8" },
  { key: "file_security", title: "FILE AGENT", icon: FileSearch, color: "#22C55E" },
  { key: "network_security", title: "NETWORK AGENT", icon: Globe, color: "#EAB308" },
  { key: "log_analysis", title: "LOG AGENT", icon: Terminal, color: "#A78BFA" },
];

const AGENT_POSITIONS: Record<string, { x: number; y: number; label: string; accent: string }> = {
  coordinator: { x: 300, y: 15, label: "ERI COORDINATOR", accent: "#38BDF8" },
  email_security: { x: 30, y: 155, label: "EMAIL AGENT", accent: "#38BDF8" },
  file_security: { x: 290, y: 155, label: "FILE AGENT", accent: "#22C55E" },
  network_security: { x: 550, y: 155, label: "NETWORK AGENT", accent: "#EAB308" },
  log_analysis: { x: 290, y: 310, label: "LOG AGENT", accent: "#A78BFA" },
};

const SEV_SCORE: Record<string, number> = {
  informational: 20,
  low: 40,
  medium: 65,
  high: 85,
  critical: 100,
};

export const AgentNetwork: React.FC = () => {
  const [selectedInvId, setSelectedInvId] = useState<string | null>(null);
  const [selectedAgent, setSelectedAgent] = useState<string>("coordinator");

  const { data: investigations = [] } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => apiFetch<InvSummary[]>("/api/investigations"),
  });

  const activeId = selectedInvId || investigations[0]?.investigation_id || null;

  const { data: detail } = useQuery({
    queryKey: ["investigation-detail", activeId],
    queryFn: () => apiFetch<InvDetail>(`/api/investigations/${activeId}`),
    enabled: Boolean(activeId),
  });

  const { nodes, edges, radarData, agentStats } = useMemo(() => {
    const tasksByAgent: Record<string, InvTask[]> = {};
    const findingsByAgent: Record<string, InvFinding[]> = {};

    (detail?.tasks || []).forEach((t) => {
      tasksByAgent[t.agent_name] = tasksByAgent[t.agent_name] || [];
      tasksByAgent[t.agent_name].push(t);
    });
    (detail?.findings || []).forEach((f) => {
      findingsByAgent[f.agent_name] = findingsByAgent[f.agent_name] || [];
      findingsByAgent[f.agent_name].push(f);
    });

    const stats: Record<string, { state: string; tasks: number; findings: number; ms: number; summary: string }> = {};
    Object.keys(AGENT_POSITIONS).forEach((key) => {
      const aTasks = tasksByAgent[key] || [];
      const aFindings = findingsByAgent[key] || [];
      const hasFailed = aTasks.some((t) => t.status === "failed" || t.status === "timeout");
      const hasPending = aTasks.some((t) => t.status === "pending" || t.status === "running");
      const state =
        key === "coordinator"
          ? detail?.status || "STANDBY"
          : hasFailed
          ? "FAILED"
          : hasPending
          ? "WAITING"
          : aTasks.length > 0
          ? "COMPLETED"
          : "STANDBY";
      const totalMs = aTasks.reduce((acc, t) => acc + (t.duration_ms || 0), 0);
      stats[key] = {
        state,
        tasks: aTasks.length,
        findings: aFindings.length,
        ms: totalMs,
        summary: aFindings[0]?.summary || (aTasks.length ? `${aTasks.length} task(s) executed` : "Awaiting trigger"),
      };
    });

    const builtNodes: Node[] = Object.entries(AGENT_POSITIONS).map(([key, pos]) => {
      const st = stats[key];
      return {
        id: key,
        position: { x: pos.x, y: pos.y },
        data: {
          label: (
            <div className="text-left min-w-[160px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold tracking-wide text-[#F1F5F9]">{pos.label}</span>
                <span
                  className="text-[10px] font-mono px-1.5 py-0.5 rounded"
                  style={{
                    backgroundColor:
                      st.state === "FAILED"
                        ? "#450A0A"
                        : st.state === "COMPLETED" || st.state === "RESOLVED"
                        ? "#052E16"
                        : "#1E293B",
                    color:
                      st.state === "FAILED"
                        ? "#FCA5A5"
                        : st.state === "COMPLETED" || st.state === "RESOLVED"
                        ? "#4ADE80"
                        : "#94A3B8",
                  }}
                >
                  {st.state}
                </span>
              </div>
              {key !== "coordinator" && (
                <div className="text-[11px] text-[#94A3B8] mt-1">
                  {st.tasks} task(s) · {st.findings} finding(s)
                </div>
              )}
            </div>
          ),
        },
        style: {
          background: "#151F32",
          border: `1.5px solid ${selectedAgent === key ? "#38BDF8" : pos.accent}`,
          borderRadius: "8px",
          padding: "10px 12px",
          color: "#F1F5F9",
        },
      };
    });

    // Add entity nodes observed in the investigation graph (up to 6)
    (detail?.graph?.nodes || [])
      .filter((n) => n.kind !== "incident")
      .slice(0, 6)
      .forEach((n, idx) => {
        builtNodes.push({
          id: n.id,
          position: { x: 40 + (idx % 3) * 260, y: 430 + Math.floor(idx / 3) * 75 },
          data: {
            label: (
              <div className="text-[11px] font-mono text-[#F1F5F9]">
                <span className="text-[#94A3B8] uppercase mr-1">{n.kind}:</span>
                {n.label}
              </div>
            ),
          },
          style: {
            background: "#0F172A",
            border: "1px solid #263449",
            borderRadius: "6px",
            padding: "6px 10px",
          },
        });
      });

    const builtEdges: Edge[] = [];
    const seen = new Set<string>();

    (detail?.tasks || []).forEach((t, idx) => {
      const prop = detail?.proposals.find((p) => p.proposal_id === t.proposal_id);
      const src = prop ? prop.from_agent : "coordinator";
      const dst = t.agent_name;
      if (!AGENT_POSITIONS[src] || !AGENT_POSITIONS[dst] || src === dst) return;
      const edgeKey = `${src}->${dst}:solid`;
      if (seen.has(edgeKey)) return;
      seen.add(edgeKey);
      builtEdges.push({
        id: `task-edge-${idx}`,
        source: src,
        target: dst,
        label: `${t.indicator_type || t.task_type} (observed)`,
        animated: t.status === "running" || t.status === "completed",
        style: { stroke: "#38BDF8", strokeWidth: 2 },
        labelStyle: { fill: "#F1F5F9", fontSize: 10 },
        labelBgStyle: { fill: "#0F172A" },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#38BDF8" },
      });
    });

    (detail?.proposals || []).forEach((p, idx) => {
      if (!AGENT_POSITIONS[p.from_agent] || !AGENT_POSITIONS[p.target_agent]) return;
      if (p.validation_status !== "approved") {
        builtEdges.push({
          id: `prop-edge-${idx}`,
          source: p.from_agent,
          target: p.target_agent,
          label: `${p.indicator_value} (${p.validation_status})`,
          style: { stroke: "#EAB308", strokeWidth: 1.5, strokeDasharray: "5 5" },
          labelStyle: { fill: "#FCD34D", fontSize: 10 },
          labelBgStyle: { fill: "#0F172A" },
          markerEnd: { type: MarkerType.ArrowClosed, color: "#EAB308" },
        });
      }
    });

    ["email_security", "file_security", "network_security", "log_analysis"].forEach((ag, i) => {
      if (!seen.has(`coordinator->${ag}:solid`)) {
        builtEdges.push({
          id: `standby-${i}`,
          source: "coordinator",
          target: ag,
          style: { stroke: "#263449", strokeWidth: 1, strokeDasharray: "4 4" },
        });
      }
    });

    const radar = [
      {
        axis: "Email",
        score: Math.max(0, ...(findingsByAgent["email_security"] || []).map((f) => SEV_SCORE[f.severity] || 0)),
      },
      {
        axis: "File",
        score: Math.max(0, ...(findingsByAgent["file_security"] || []).map((f) => SEV_SCORE[f.severity] || 0)),
      },
      {
        axis: "Network",
        score: Math.max(0, ...(findingsByAgent["network_security"] || []).map((f) => SEV_SCORE[f.severity] || 0)),
      },
      {
        axis: "Endpoint",
        score: Math.max(0, ...(findingsByAgent["log_analysis"] || []).map((f) => SEV_SCORE[f.severity] || 0)),
      },
      {
        axis: "Correlation",
        score: Math.min(100, (detail?.findings?.length || 0) * 25),
      },
    ];

    return { nodes: builtNodes, edges: builtEdges, radarData: radar, agentStats: stats };
  }, [detail, selectedAgent]);

  const agentTasks = (detail?.tasks || []).filter((t) =>
    selectedAgent === "coordinator" ? true : t.agent_name === selectedAgent
  );
  const agentProposals = (detail?.proposals || []).filter((p) =>
    selectedAgent === "coordinator" ? true : p.target_agent === selectedAgent || p.from_agent === selectedAgent
  );
  const agentFindings = (detail?.findings || []).filter((f) =>
    selectedAgent === "coordinator" ? true : f.agent_name === selectedAgent
  );

  return (
    <MainLayout
      title="Agent Network"
      subtitle="Live multi-agent pipeline, cyber situation graph, risk radar, and swimlane timeline."
    >
      <div className="space-y-5">
        {/* Top Selector Bar */}
        <Card className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <Cpu className="w-4 h-4 text-[#38BDF8]" />
            <span className="text-xs font-semibold text-eri-secondary uppercase">Investigation:</span>
            <select
              value={activeId || ""}
              onChange={(e) => setSelectedInvId(e.target.value)}
              className="bg-eri-input border border-eri-border rounded px-3 py-1.5 text-xs text-eri-text"
            >
              {investigations.length === 0 && <option value="">No live investigations recorded yet</option>}
              {investigations.map((inv) => (
                <option key={inv.investigation_id} value={inv.investigation_id}>
                  {inv.investigation_id} — {inv.title} ({inv.status})
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-4 text-[11px] text-eri-secondary">
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 h-0.5 bg-[#38BDF8]" /> Solid: Observed / Executed
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 h-0.5 border-t-2 border-dashed border-[#EAB308]" /> Dashed: Inferred / Proposed
            </span>
          </div>
        </Card>

        {/* Orchestra-style 4-Stage Pipeline Strip */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
          {PIPELINE_AGENTS.map((ag, idx) => {
            const Icon = ag.icon;
            const st = agentStats[ag.key];
            const isSelected = selectedAgent === ag.key;
            return (
              <div key={ag.key} className="relative flex items-stretch">
                <button
                  onClick={() => setSelectedAgent(ag.key)}
                  className="w-full text-left p-4 rounded-[10px] bg-[#151F32] border transition flex flex-col justify-between gap-2"
                  style={{
                    borderColor: isSelected ? "#38BDF8" : ag.color,
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Icon className="w-4 h-4" style={{ color: ag.color }} />
                      <span className="text-xs font-bold tracking-wide text-[#F1F5F9]">{ag.title}</span>
                    </div>
                    <StatusBadge status={st?.state || "STANDBY"} />
                  </div>
                  <div className="h-1.5 w-full rounded bg-[#0B1120] overflow-hidden">
                    <div
                      className="h-full transition-all"
                      style={{
                        width: st?.state === "COMPLETED" ? "100%" : st?.state === "WAITING" ? "55%" : "10%",
                        backgroundColor: ag.color,
                      }}
                    />
                  </div>
                  <div className="text-[11px] text-[#94A3B8] line-clamp-2">{st?.summary}</div>
                  <div className="text-[10px] font-mono text-[#64748B]">
                    {st?.tasks || 0} task(s) · {st?.findings || 0} finding(s) · {st?.ms || 0}ms
                  </div>
                </button>
                {idx < PIPELINE_AGENTS.length - 1 && (
                  <ArrowRight className="hidden xl:block w-4 h-4 text-[#38BDF8] self-center mx-1 shrink-0" />
                )}
              </div>
            );
          })}
        </div>

        {/* Middle: Situation Graph (Left) + Inspector & Radar (Right) */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <Card className="xl:col-span-7 p-0 overflow-hidden h-[480px]">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodeClick={(_, node) => {
                if (AGENT_POSITIONS[node.id]) setSelectedAgent(node.id);
              }}
              fitView
            >
              <Background color="#263449" gap={20} />
              <Controls />
            </ReactFlow>
          </Card>

          <Card className="xl:col-span-5 space-y-4 max-h-[480px] overflow-y-auto">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-eri-text">
                  {AGENT_POSITIONS[selectedAgent]?.label || selectedAgent} Inspector
                </h3>
                <p className="text-xs text-eri-secondary">
                  {detail ? `Investigation ${detail.investigation_id} · ${detail.status}` : "Select an investigation"}
                </p>
              </div>
              {detail && <StatusBadge status={detail.status} />}
            </div>

            {/* CyCarrier-style 5-Axis Risk & Coverage Radar */}
            <div className="h-[170px] bg-[#0B1120] rounded border border-[#263449] p-2">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={radarData}>
                  <PolarGrid stroke="#263449" />
                  <PolarAngleAxis dataKey="axis" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                  <Radar dataKey="score" stroke="#38BDF8" fill="#38BDF8" fillOpacity={0.35} />
                </RadarChart>
              </ResponsiveContainer>
            </div>

            {detail?.missing_telemetry && detail.missing_telemetry.length > 0 && (
              <div className="p-2.5 rounded bg-[#451A03]/40 border border-[#EAB308]/40 text-xs text-[#FDE047]">
                Missing Telemetry: {detail.missing_telemetry.join("; ")}
              </div>
            )}

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase text-eri-muted">
                Tasks &amp; Triggers ({agentTasks.length})
              </div>
              {agentTasks.map((t) => (
                <div key={t.task_id} className="p-2.5 rounded bg-eri-surface border border-eri-border text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[#38BDF8]">{t.task_id} ({t.agent_name})</span>
                    <StatusBadge status={t.status} />
                  </div>
                  <div className="text-eri-secondary">
                    Trigger: <span className="font-mono text-eri-text">{t.indicator_type}: {t.indicator_value}</span>
                  </div>
                  <div className="text-eri-muted">
                    {t.result_finding_id ? `Finding ${t.result_finding_id} (${t.duration_ms}ms)` : t.error_message || "Pending"}
                  </div>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase text-eri-muted">
                Coordinator Validation ({agentProposals.length})
              </div>
              {agentProposals.map((p) => (
                <div key={p.proposal_id} className="p-2.5 rounded bg-eri-surface border border-eri-border text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-eri-text font-medium">{p.from_agent} → {p.target_agent}</span>
                    <StatusBadge status={p.validation_status} />
                  </div>
                  <div className="text-eri-secondary">{p.validation_reason || p.reason}</div>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase text-eri-muted">
                Findings ({agentFindings.length})
              </div>
              {agentFindings.map((f) => (
                <div key={f.finding_id} className="p-2.5 rounded bg-eri-surface border border-eri-border text-xs flex items-start justify-between gap-2">
                  <div>
                    <div className="font-medium text-eri-text">{f.title}</div>
                    <div className="text-eri-secondary">{f.summary}</div>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </div>
              ))}
            </div>
          </Card>
        </div>

        {/* Bottom: Investigation Swimlane Timeline */}
        <Card className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-eri-text">Investigation Swimlane Timeline</h3>
            <span className="text-[11px] font-mono text-eri-muted">
              {detail ? `${detail.findings.length} event(s) · Verdict: ${detail.analysis_verdict}` : "No active timeline"}
            </span>
          </div>
          {!detail || detail.findings.length === 0 ? (
            <p className="text-xs text-eri-secondary">No agent timeline events recorded for this selection yet.</p>
          ) : (
            <div className="space-y-2">
              {PIPELINE_AGENTS.map((ag) => {
                const rowFindings = detail.findings.filter((f) => f.agent_name === ag.key);
                return (
                  <div key={ag.key} className="grid grid-cols-12 items-center gap-2 py-1.5 border-b border-[#263449]/60 text-xs">
                    <div className="col-span-2 font-mono font-semibold" style={{ color: ag.color }}>
                      {ag.title}
                    </div>
                    <div className="col-span-10 flex flex-wrap gap-2">
                      {rowFindings.length === 0 ? (
                        <span className="text-[#64748B] text-[11px]">No events</span>
                      ) : (
                        rowFindings.map((rf) => (
                          <div
                            key={rf.finding_id}
                            className="px-2.5 py-1 rounded bg-[#0B1120] border border-[#263449] flex items-center gap-2"
                          >
                            <span className="font-mono text-[#38BDF8]">{rf.finding_id}</span>
                            <span className="text-eri-text truncate max-w-[260px]">{rf.title}</span>
                            <SeverityBadge severity={rf.severity} />
                            {rf.event_time && (
                              <span className="text-[10px] text-eri-muted">{formatUtcTimestamp(rf.event_time)}</span>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
    </MainLayout>
  );
};
