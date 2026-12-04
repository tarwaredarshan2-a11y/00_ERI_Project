import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  ShieldCheck,
} from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { AgentBadge, SeverityBadge, StatusBadge } from "../components/ui/Badge";
import { AGENT_META, apiFetch, formatUtcTimestamp, getToken } from "../services/api";
import type { IncidentDetail } from "../types/eri";

const AGENT_ORDER = [
  "email_security",
  "file_security",
  "network_security",
  "log_analysis",
];

export const IncidentDetails: React.FC = () => {
  const { id = "INC-2026-001" } = useParams();
  const queryClient = useQueryClient();
  const [activeTab, setActiveTab] = useState<string>("all");
  const [selectedEvidenceId, setSelectedEvidenceId] = useState<string | null>(null);

  const { data: incident, isLoading } = useQuery({
    queryKey: ["incident", id],
    queryFn: () => apiFetch<IncidentDetail>(`/api/incidents/${id}`),
  });

  const updateMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      apiFetch<IncidentDetail>(`/api/incidents/${id}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(["incident", id], updated);
    },
  });

  const handleExport = async () => {
    const res = await fetch(`/api/incidents/${id}/export`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${id}-report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (isLoading || !incident) {
    return (
      <MainLayout title="Incident Investigation" subtitle="Loading incident record...">
        <Card>
          <div className="py-12 text-center text-eri-secondary">Loading investigation...</div>
        </Card>
      </MainLayout>
    );
  }

  const filteredEvidence = incident.evidence.filter(
    (e) => activeTab === "all" || e.agent_name === activeTab
  );

  return (
    <MainLayout
      title={`Incident ${incident.incident_id}`}
      subtitle="Multi-agent evidence correlation, timeline reconstruction, and decision support."
    >
      {/* Top Header Card */}
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-[12px] px-2 py-0.5 rounded bg-eri-surface border border-eri-border text-eri-blue-light">
                {incident.incident_id}
              </span>
              <SeverityBadge severity={incident.severity} />
              <StatusBadge status={incident.status} />
              {incident.confidence !== null && incident.confidence !== undefined && (
                <span
                  className="text-[12px] font-mono text-eri-secondary"
                  title={`Method: ${incident.confidence_method}`}
                >
                  Coverage Confidence: {incident.confidence}%
                </span>
              )}
            </div>
            <h2 className="text-[24px] font-bold text-eri-text leading-snug">
              {incident.title}
            </h2>
            <div className="text-[12px] text-eri-secondary flex flex-wrap gap-4">
              <span>Created: {formatUtcTimestamp(incident.created_at)}</span>
              <span>Affected Entity: <code className="text-eri-text">{incident.affected_entity}</code></span>
              <span>Analyst: {incident.assigned_analyst || "Unassigned"}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Assign analyst"
              value={incident.assigned_analyst || ""}
              onChange={(e) => updateMutation.mutate({ assigned_analyst: e.target.value })}
              className="h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px] text-eri-text"
            >
              <option value="">Unassigned</option>
              <option value="Darshan Tarware">Darshan Tarware</option>
              <option value="SOC Analyst">SOC Analyst</option>
            </select>

            <select
              aria-label="Change status"
              value={incident.status}
              onChange={(e) => updateMutation.mutate({ status: e.target.value })}
              className="h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px] text-eri-text"
            >
              <option value="new">New</option>
              <option value="under_investigation">Under investigation</option>
              <option value="awaiting_approval">Awaiting approval</option>
              <option value="confirmed">Confirmed</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False positive</option>
              <option value="closed">Closed</option>
            </select>

            <Button variant="secondary" onClick={handleExport}>
              <Download className="w-4 h-4" />
              Export Report
            </Button>
          </div>
        </div>
      </Card>

      {/* Transparent Risk Assessment (Severity vs Confidence vs Risk) */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="text-[16px] font-semibold text-eri-text">
            Transparent Risk Assessment
          </h3>
          <span className="font-mono text-[11px] text-eri-muted">
            Severity ≠ Confidence ≠ Risk
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-3">
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-eri-muted">Severity (Impact)</div>
            <div className="mt-1 flex items-center gap-2">
              <SeverityBadge severity={incident.severity} />
              <span className="font-mono text-[12px] text-eri-secondary">
                Weight: {incident.risk_breakdown?.severity_weight ?? "—"}
              </span>
            </div>
          </div>
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-eri-muted">
              Confidence (Evidence Coverage)
            </div>
            <div className="mt-1 font-mono text-[18px] font-bold text-eri-text">
              {incident.risk_breakdown?.confidence_pct ?? incident.confidence ?? "—"}%
            </div>
            <div className="text-[11px] text-eri-muted mt-0.5">{incident.confidence_method}</div>
          </div>
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-eri-muted">
              Calculated Risk Score
            </div>
            <div className="mt-1 flex items-center gap-2">
              <span className="font-mono text-[20px] font-bold text-eri-blue-light">
                {incident.risk_score ?? "—"} / 100
              </span>
              {incident.risk_level && <SeverityBadge severity={incident.risk_level} />}
            </div>
          </div>
        </div>
        {incident.risk_breakdown?.explanation && (
          <div className="p-3 rounded-[8px] bg-eri-surface border border-eri-border text-[12px] text-eri-secondary space-y-1">
            <div>{incident.risk_breakdown.explanation}</div>
            {incident.risk_breakdown.formula && (
              <div className="font-mono text-[11px] text-eri-muted">
                Formula: {incident.risk_breakdown.formula}
              </div>
            )}
          </div>
        )}
      </Card>

      {/* Explainable Cross-Agent Correlations */}
      {incident.correlation_explanations && incident.correlation_explanations.length > 0 && (
        <Card>
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-[16px] font-semibold text-eri-text">
              Why Events Are Connected (Explainable Correlation)
            </h3>
            <span className="text-[11px] font-mono text-eri-muted">
              {incident.correlation_explanations.length} link(s)
            </span>
          </div>
          <div className="space-y-2">
            {incident.correlation_explanations.map((c, idx) => (
              <div
                key={`${c.source_finding}-${c.target_finding}-${idx}`}
                className="p-3 rounded-[8px] bg-eri-surface border border-eri-border flex flex-wrap items-center justify-between gap-2 text-[12px]"
              >
                <div className="space-y-0.5">
                  <div className="font-mono text-eri-text">
                    {c.source_finding} ({c.source_agent}) ↔ {c.target_finding} ({c.target_agent})
                  </div>
                  <div className="text-eri-secondary">{c.reason}</div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded text-[11px] font-semibold uppercase ${
                    c.link_kind === "observed"
                      ? "bg-[#1E3A5F] text-[#93C5FD]"
                      : "bg-[#422006] text-[#FCD34D]"
                  }`}
                >
                  {c.link_kind}
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Section A: AI-Assisted Investigation Summary */}
      <Card>
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-[16px] font-semibold text-eri-text">
            AI-Assisted Investigation Summary
          </h3>
          <span className="text-[11px] font-semibold uppercase tracking-wider text-eri-muted">
            Evidence-Grounded
          </span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-[13px]">
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-eri-muted mb-1">
              What Happened
            </div>
            <p className="text-eri-text leading-relaxed">{incident.summary_what}</p>
          </div>
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-eri-muted mb-1">
              Why It Is Suspicious
            </div>
            <p className="text-eri-text leading-relaxed">{incident.summary_why}</p>
          </div>
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-eri-muted mb-1">
              Affected Assets
            </div>
            <p className="font-mono text-[12px] text-eri-text leading-relaxed">
              {incident.summary_assets}
            </p>
          </div>
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border md:col-span-1 lg:col-span-2">
            <div className="text-[11px] font-semibold uppercase text-[#86EFAC] mb-1">
              Confirmed Observations
            </div>
            <p className="text-eri-text leading-relaxed">{incident.summary_confirmed}</p>
          </div>
          <div className="p-3.5 rounded-[8px] bg-eri-surface border border-eri-border">
            <div className="text-[11px] font-semibold uppercase text-[#FCD34D] mb-1">
              Uncertain / Requires Verification
            </div>
            <p className="text-eri-secondary leading-relaxed">{incident.summary_uncertain}</p>
          </div>
        </div>
      </Card>

      {/* Section B: Four Agent Findings Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {AGENT_ORDER.map((agentKey) => {
          const meta = AGENT_META[agentKey];
          const agentEvidence = incident.evidence.filter((e) => e.agent_name === agentKey);
          return (
            <Card
              key={agentKey}
              className="flex flex-col justify-between border-t-[3px]"
              style={{ borderTopColor: meta.color }}
            >
              <div>
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <span
                      className="w-2.5 h-2.5 rounded-full"
                      style={{ backgroundColor: meta.color }}
                    />
                    <span className="text-[14px] font-semibold text-eri-text">{meta.label}</span>
                  </div>
                  <span className="font-mono text-[12px] text-eri-secondary">
                    {agentEvidence.length} finding(s)
                  </span>
                </div>
                {agentEvidence.length > 0 ? (
                  <div className="space-y-2 mt-2">
                    {agentEvidence.map((ev) => (
                      <div key={ev.finding_id} className="text-[12px] text-eri-secondary">
                        <span className="font-mono text-eri-text mr-1.5">{ev.finding_id}</span>
                        {ev.summary}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-[12px] text-eri-muted mt-2">
                    No findings reported by this agent for this incident.
                  </p>
                )}
              </div>
              <div className="mt-3 pt-2 border-t border-eri-border flex items-center justify-between text-[11px]">
                <span className="text-eri-muted">
                  {agentEvidence.length > 0 ? "Evidence linked" : "Not observed"}
                </span>
                {agentEvidence.length > 0 && (
                  <button
                    onClick={() => {
                      setActiveTab(agentKey);
                      setSelectedEvidenceId(agentEvidence[0].evidence_id);
                    }}
                    className="text-eri-blue hover:underline font-medium"
                  >
                    Inspect
                  </button>
                )}
              </div>
            </Card>
          );
        })}
      </div>

      {/* Section C & D: Incident Timeline + Evidence Explorer */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <Card className="xl:col-span-5">
          <h3 className="text-[16px] font-semibold text-eri-text mb-4 flex items-center gap-2">
            <Clock className="w-4 h-4 text-eri-blue" />
            Incident Timeline
          </h3>
          <div className="space-y-3">
            {incident.timeline.map((ev) => {
              const meta = AGENT_META[ev.agent_name];
              const isSelected = selectedEvidenceId === ev.evidence_id;
              return (
                <button
                  key={ev.evidence_id}
                  onClick={() => {
                    setSelectedEvidenceId(ev.evidence_id);
                    setActiveTab("all");
                  }}
                  className={`w-full text-left p-3 rounded-[8px] border transition-colors ${
                    isSelected
                      ? "bg-eri-card-hover border-eri-blue"
                      : "bg-eri-surface border-eri-border hover:border-eri-muted"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="font-mono text-[11px] text-eri-secondary">
                      {formatUtcTimestamp(ev.event_time)}
                    </span>
                    <AgentBadge agentName={ev.agent_name} />
                  </div>
                  <div className="text-[13px] font-semibold text-eri-text">{ev.title}</div>
                  <div className="text-[12px] text-eri-secondary mt-1">
                    <span className="font-mono text-eri-text">{ev.finding_id}</span> ·{" "}
                    {ev.subtitle}
                  </div>
                  <div
                    className="h-0.5 w-10 mt-2 rounded"
                    style={{ backgroundColor: meta?.color || "#3B82F6" }}
                  />
                </button>
              );
            })}
          </div>
        </Card>

        <Card className="xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
            <h3 className="text-[16px] font-semibold text-eri-text">Evidence Explorer</h3>
            <div className="flex flex-wrap gap-1">
              {[
                { key: "all", label: "All Evidence" },
                { key: "email_security", label: "Email" },
                { key: "file_security", label: "File" },
                { key: "network_security", label: "Network" },
                { key: "log_analysis", label: "Log" },
              ].map((t) => (
                <button
                  key={t.key}
                  onClick={() => setActiveTab(t.key)}
                  className={`px-2.5 py-1 rounded text-[12px] font-medium ${
                    activeTab === t.key
                      ? "bg-eri-blue text-white"
                      : "bg-eri-surface text-eri-secondary hover:text-eri-text"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </div>

          {filteredEvidence.length === 0 ? (
            <div className="py-10 text-center text-[13px] text-eri-secondary">
              No supporting evidence available for this filter.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredEvidence.map((ev) => (
                <div
                  key={ev.evidence_id}
                  className={`p-4 rounded-[8px] border ${
                    selectedEvidenceId === ev.evidence_id
                      ? "bg-eri-card-hover border-eri-blue"
                      : "bg-eri-surface border-eri-border"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[12px] font-semibold text-eri-blue-light">
                        {ev.evidence_id}
                      </span>
                      <span className="font-mono text-[12px] text-eri-muted">
                        ({ev.finding_id})
                      </span>
                      <AgentBadge agentName={ev.agent_name} />
                    </div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={ev.severity} />
                      <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-eri-card border border-eri-border text-eri-secondary">
                        Confidence: {ev.confidence}
                      </span>
                    </div>
                  </div>
                  <div className="text-[14px] font-semibold text-eri-text">{ev.title}</div>
                  <p className="text-[13px] text-eri-secondary mt-1">{ev.summary}</p>
                  {ev.raw_excerpt && (
                    <pre className="mt-2.5 p-2.5 rounded bg-eri-input border border-eri-border font-mono text-[12px] text-eri-text overflow-x-auto whitespace-pre-wrap">
                      {ev.raw_excerpt}
                    </pre>
                  )}
                  <div className="mt-2.5 flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-eri-muted">
                    <span>Method: <code className="text-eri-secondary">{ev.method}</code></span>
                    <span>Observed: {formatUtcTimestamp(ev.observed_at)}</span>
                    {ev.hash_ref && (
                      <span>SHA-256: <code className="text-eri-secondary">{ev.hash_ref.slice(0, 24)}...</code></span>
                    )}
                  </div>
                  {ev.limitations.length > 0 && (
                    <div className="mt-2 flex items-start gap-1.5 text-[11px] text-[#FCD34D]">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                      <span>Limitations: {ev.limitations.join("; ")}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Section E: Recommended Actions */}
      <Card>
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-[16px] font-semibold text-eri-text flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#22C55E]" />
            Recommended Actions (Human-in-the-Loop)
          </h3>
        </div>
        <div className="space-y-3">
          {incident.recommended_actions.map((act) => (
            <div
              key={act.id}
              className="p-4 rounded-[8px] bg-eri-surface border border-eri-border flex flex-wrap items-center justify-between gap-4"
            >
              <div className="space-y-1 max-w-3xl">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={act.priority.toLowerCase()} />
                  <span className="text-[14px] font-semibold text-eri-text">{act.title}</span>
                  {act.approval_required && (
                    <span className="text-[11px] px-2 py-0.5 rounded bg-eri-card border border-eri-border text-eri-secondary">
                      Approval required
                    </span>
                  )}
                </div>
                <p className="text-[12px] text-eri-secondary">
                  <strong>Reason:</strong> {act.reason} · <strong>Expected outcome:</strong>{" "}
                  {act.expected_outcome}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge status={act.execution_status} />
                {act.execution_status !== "completed" && (
                  <Button
                    variant="primary"
                    className="h-[34px] text-[12px]"
                    onClick={() =>
                      updateMutation.mutate({ action_id: act.id, action_status: "completed" })
                    }
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Approve &amp; Mark Done
                  </Button>
                )}
              </div>
            </div>
          ))}
        </div>
      </Card>
    </MainLayout>
  );
};
