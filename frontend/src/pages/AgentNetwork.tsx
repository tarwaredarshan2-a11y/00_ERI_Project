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
}

interface InvDetail extends InvSummary {
  summary: string;
  missing_telemetry: string[];
  tasks: InvTask[];
  proposals: InvProposal[];
  findings: InvFinding[];
  graph: {
    edges: { id: string; source: string; target: string; label: string; link_kind: string; reason: string }[];
  };
}

const AGENT_POSITIONS: Record<string, { x: number; y: number; label: string; accent: string }> = {
  coordinator: { x: 320, y: 20, label: "ERI COORDINATOR", accent: "#38BDF8" },
  email_security: { x: 40, y: 170, label: "EMAIL AGENT", accent: "#38BDF8" },
  file_security: { x: 320, y: 170, label: "FILE AGENT", accent: "#22C55E" },
  network_security: { x: 600, y: 170, label: "NETWORK AGENT", accent: "#EAB308" },
  log_analysis: { x: 320, y: 340, label: "LOG AGENT", accent: "#A78BFA" },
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

  const { nodes, edges } = useMemo(() => {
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

    const builtNodes: Node[] = Object.entries(AGENT_POSITIONS).map(([key, pos]) => {
      const aTasks = tasksByAgent[key] || [];
      const aFindings = findingsByAgent[key] || [];
      const hasFailed = aTasks.some((t) => t.status === "failed" || t.status === "timeout");
      const hasPending = aTasks.some((t) => t.status === "pending" || t.status === "running");
      const stateLabel =
        key === "coordinator"
          ? detail?.status || "IDLE"
          : hasFailed
          ? "FAILED"
          : hasPending
          ? "WAITING"
          : aTasks.length > 0
          ? "COMPLETED"
          : "STANDBY";

      return {
        id: key,
        position: { x: pos.x, y: pos.y },
        data: {
          label: (
            <div className="text-left min-w-[165px]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-bold tracking-wide text-[#F1F5F9]">{pos.label}</span>
                <span
                  className="text-[10px] font-mono px-1.5 py-0.5 rounded"
                  style={{
                    backgroundColor:
                      stateLabel === "FAILED"
                        ? "#450A0A"
                        : stateLabel === "COMPLETED" || stateLabel === "RESOLVED"
                        ? "#052E16"
                        : "#1E293B",
                    color:
                      stateLabel === "FAILED"
                        ? "#FCA5A5"
                        : stateLabel === "COMPLETED" || stateLabel === "RESOLVED"
                        ? "#4ADE80"
                        : "#94A3B8",
                  }}
                >
                  {stateLabel}
                </span>
              </div>
              {key !== "coordinator" && (
                <div className="text-[11px] text-[#94A3B8] mt-1">
                  {aTasks.length} task(s) · {aFindings.length} finding(s)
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

    const builtEdges: Edge[] = [];
    const seen = new Set<string>();

    // Solid edges for executed/observed Coordinator -> Agent dispatches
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
        animated: t.status === "running",
        style: { stroke: "#38BDF8", strokeWidth: 2 },
        labelStyle: { fill: "#F1F5F9", fontSize: 10 },
        labelBgStyle: { fill: "#0F172A" },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#38BDF8" },
      });
    });

    // Dashed edges for inferred / proposed / rejected / cross-agent links
    (detail?.proposals || []).forEach((p, idx) => {
      if (!AGENT_POSITIONS[p.from_agent] || !AGENT_POSITIONS[p.target_agent]) return;
      const isApproved = p.validation_status === "approved";
      if (!isApproved) {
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

    // Ensure baseline Coordinator -> 4-agent topology links appear as dashed inferred standby paths when idle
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

    return { nodes: builtNodes, edges: builtEdges };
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
      subtitle="Live Coordinator-to-Agent task routing, evidence triggers, and observed vs. inferred links."
    >
      <div className="space-y-5">
        <Card className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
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
              <span className="inline-block w-5 h-0.5 bg-[#38BDF8]" /> Solid: Executed / Observed Task
            </span>
            <span className="flex items-center gap-1.5">
              <span className="inline-block w-5 h-0.5 border-t-2 border-dashed border-[#EAB308]" /> Dashed: Proposed / Inferred / Skipped
            </span>
          </div>
        </Card>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <Card className="xl:col-span-7 p-0 overflow-hidden h-[460px]">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              onNodeClick={(_, node) => setSelectedAgent(node.id)}
              fitView
            >
              <Background color="#263449" gap={20} />
              <Controls />
            </ReactFlow>
          </Card>

          <Card className="xl:col-span-5 space-y-4 max-h-[460px] overflow-y-auto">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-eri-text">
                  {AGENT_POSITIONS[selectedAgent]?.label || selectedAgent} Inspector
                </h3>
                <p className="text-xs text-eri-secondary">
                  {detail
                    ? `Investigation ${detail.investigation_id} · Status: ${detail.status}`
                    : "Click a node or trigger an investigation to inspect coordination"}
                </p>
              </div>
              {detail && <StatusBadge status={detail.status} />}
            </div>

            {detail?.missing_telemetry && detail.missing_telemetry.length > 0 && (
              <div className="p-2.5 rounded bg-[#451A03]/40 border border-[#EAB308]/40 text-xs text-[#FDE047]">
                Missing Telemetry: {detail.missing_telemetry.join("; ")}
              </div>
            )}

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase text-eri-muted">
                Tasks Assigned &amp; Execution Status ({agentTasks.length})
              </div>
              {agentTasks.length === 0 ? (
                <p className="text-xs text-eri-secondary">No tasks executed for this node in the selected investigation.</p>
              ) : (
                agentTasks.map((t) => (
                  <div key={t.task_id} className="p-2.5 rounded bg-eri-surface border border-eri-border text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[#38BDF8]">{t.task_id} ({t.agent_name})</span>
                      <StatusBadge status={t.status} />
                    </div>
                    <div className="text-eri-secondary">
                      Trigger: <span className="font-mono text-eri-text">{t.indicator_type}: {t.indicator_value}</span>
                    </div>
                    <div className="text-eri-muted">
                      {t.result_finding_id ? `Returned finding ${t.result_finding_id} (${t.duration_ms}ms)` : t.error_message || "Pending"}
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="space-y-2">
              <div className="text-[11px] font-semibold uppercase text-eri-muted">
                Coordinator Validation Decisions ({agentProposals.length})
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
                Findings Returned ({agentFindings.length})
              </div>
              {agentFindings.map((f) => (
                <div key={f.finding_id} className="p-2.5 rounded bg-eri-surface border border-eri-border text-xs flex items-start justify-between gap-2">
                  <div>
                    <div className="font-medium text-eri-text">{f.title}</div>
                    <div className="text-eri-secondary">{f.summary}</div>
                    <div className="text-[10px] font-mono text-eri-muted mt-0.5">
                      {f.finding_id} · {f.evidence_id}
                    </div>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </div>
              ))}
            </div>
          </Card>
        </div>

        {detail && (
          <div className="text-[11px] text-eri-muted">
            Last updated: {formatUtcTimestamp(detail.created_at)} · Verdict: {detail.analysis_verdict}
          </div>
        )}
      </div>
    </MainLayout>
  );
};
