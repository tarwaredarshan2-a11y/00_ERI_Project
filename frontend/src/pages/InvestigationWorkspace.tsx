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
  const [relFilter, setRelFilter] = useState<string>("ALL");
  const [scenarioId, setScenarioId] = useState<string>("S01");
  const [faultType, setFaultType] = useState<string>("none");
  const [optRecs, setOptRecs] = useState<{ agent_name: string; action: string; score: number; reason: string }[]>([]);
  const [optStatus, setOptStatus] = useState<string>("recommended_only");
  const [executedTasks, setExecutedTasks] = useState<{ target_agent: string; status: string; task_id?: string; duration_ms?: number; reason?: string }[]>([]);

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

  const { data: relationships = [] } = useQuery({
    queryKey: ["inv-relationships", activeId],
    queryFn: () =>
      apiFetch<
        {
          validation_id: string;
          source_evidence_id: string;
          target_evidence_id: string;
          relationship_type: string;
          validation_status: string;
          confidence: number;
          reason: string;
        }[]
      >(`/api/investigations/${activeId}/relationships`),
    enabled: Boolean(activeId),
  });

  const { data: confidenceData } = useQuery({
    queryKey: ["inv-confidence", activeId],
    queryFn: () =>
      apiFetch<{
        detector_confidence: number;
        evidence_reliability: number;
        relationship_confidence: number;
        telemetry_coverage: number;
        agent_participation?: number;
        source_availability?: number;
        conflict_count: number;
        conflicts: { conflict_id: string; conflict_type: string; source_finding_id: string; target_finding_id: string; explanation: string }[];
        evidence_assessments: { finding_id: string; agent_name: string; evidence_state: string; evidence_reliability: number }[];
      }>(`/api/investigations/${activeId}/confidence`),
    enabled: Boolean(activeId),
  });

  const { data: gaps = [] } = useQuery({
    queryKey: ["inv-gaps", activeId],
    queryFn: () =>
      apiFetch<
        {
          gap_id: string;
          required_evidence: string;
          responsible_agent: string;
          source_availability: string;
          reason_code: string;
          priority: string;
          resolution_status: string;
          explanation: string;
        }[]
      >(`/api/investigations/${activeId}/evidence-gaps`),
    enabled: Boolean(activeId),
  });

  const { data: hypotheses = [] } = useQuery({
    queryKey: ["inv-hypotheses", activeId],
    queryFn: () =>
      apiFetch<
        {
          hypothesis_id: string;
          title: string;
          description: string;
          supporting_evidence_ids: string[];
          contradicting_evidence_ids: string[];
          missing_evidence: string[];
          status: string;
          rank_score: number;
          explanation: string;
        }[]
      >(`/api/investigations/${activeId}/hypotheses`),
    enabled: Boolean(activeId),
  });

  const { data: researchMeta } = useQuery({
    queryKey: ["research-scenarios"],
    queryFn: () =>
      apiFetch<{
        scenarios: { scenario_id: string; title: string; expected_malicious: boolean }[];
        fault_types: string[];
      }>("/api/research/scenarios"),
  });

  const { data: evaluations = [] } = useQuery({
    queryKey: ["research-evaluations"],
    queryFn: () =>
      apiFetch<
        {
          eval_id: string;
          scenario_id: string;
          variant_name: string;
          investigation_id: string;
          metrics: Record<string, number | string>;
        }[]
      >("/api/research/evaluations"),
  });

  const optimizeMutation = useMutation({
    mutationFn: (execute: boolean = false) =>
      apiFetch<{
        execution_status?: string;
        recommendations: { agent_name: string; action: string; score: number; reason: string }[];
        executed_tasks?: { target_agent: string; status: string; task_id?: string; duration_ms?: number; reason?: string }[];
      }>(
        `/api/investigations/${activeId}/optimize-tasks`,
        {
          method: "POST",
          body: JSON.stringify({ execute, approved: execute }),
        }
      ),
    onSuccess: (res, execute) => {
      setOptRecs(res.recommendations || []);
      setOptStatus(res.execution_status || "recommended_only");
      setExecutedTasks(res.executed_tasks || []);
      if (execute) {
        queryClient.invalidateQueries({ queryKey: ["investigation-gaps", activeId] });
        queryClient.invalidateQueries({ queryKey: ["investigation-hypotheses", activeId] });
        queryClient.invalidateQueries({ queryKey: ["investigation-confidence", activeId] });
        queryClient.invalidateQueries({ queryKey: ["investigation-relationships", activeId] });
      }
    },
  });

  const replayMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ investigation_id: string }>(`/api/research/scenarios/${scenarioId}/replay`, {
        method: "POST",
        body: JSON.stringify({ fault_type: faultType }),
      }),
    onSuccess: (res) => {
      setSelectedId(res.investigation_id);
      queryClient.invalidateQueries({ queryKey: ["investigations"] });
      queryClient.invalidateQueries({ queryKey: ["research-evaluations"] });
    },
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

                {/* ERI-X Module 1: Relationship Validation */}
                <Card className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3 className="text-sm font-semibold text-white">Validated Evidence Relationships</h3>
                      <p className="text-xs text-[#94A3B8]">Temporal proximity alone never establishes causation</p>
                    </div>
                    <select
                      value={relFilter}
                      onChange={(e) => setRelFilter(e.target.value)}
                      className="h-8 px-2 rounded bg-[#0F172A] border border-[#1E293B] text-xs text-white"
                    >
                      <option value="ALL">All Statuses</option>
                      <option value="VALIDATED">VALIDATED</option>
                      <option value="WEAK">WEAK</option>
                      <option value="REJECTED">REJECTED</option>
                      <option value="UNAVAILABLE">UNAVAILABLE</option>
                    </select>
                  </div>
                  <div className="space-y-2">
                    {relationships
                      .filter((r) => relFilter === "ALL" || r.validation_status === relFilter)
                      .map((r) => (
                        <div key={r.validation_id} className="p-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-white">
                              {r.source_evidence_id} —[{r.relationship_type}]→ {r.target_evidence_id}
                            </span>
                            <span className="font-mono px-2 py-0.5 rounded bg-[#1E293B] text-[#93C5FD]">
                              {r.validation_status} ({Math.round(r.confidence * 100)}%)
                            </span>
                          </div>
                          <div className="text-[#94A3B8]">{r.reason}</div>
                        </div>
                      ))}
                    {relationships.length === 0 && (
                      <p className="text-xs text-[#94A3B8]">No cross-evidence relationships recorded yet.</p>
                    )}
                  </div>
                </Card>

                {/* ERI-X Module 2: Evidence Confidence & Contradictions */}
                {confidenceData && (
                  <Card className="space-y-3">
                    <h3 className="text-sm font-semibold text-white">Evidence Confidence &amp; Contradictions</h3>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                      <div className="p-2 rounded bg-[#0F172A] border border-[#1E293B]">
                        <div className="text-[#94A3B8]">Detector Conf</div>
                        <div className="font-mono text-white font-semibold">{Math.round(confidenceData.detector_confidence * 100)}%</div>
                      </div>
                      <div className="p-2 rounded bg-[#0F172A] border border-[#1E293B]">
                        <div className="text-[#94A3B8]">Reliability</div>
                        <div className="font-mono text-white font-semibold">{Math.round(confidenceData.evidence_reliability * 100)}%</div>
                      </div>
                      <div className="p-2 rounded bg-[#0F172A] border border-[#1E293B]">
                        <div className="text-[#94A3B8]">Rel Confidence</div>
                        <div className="font-mono text-white font-semibold">{Math.round(confidenceData.relationship_confidence * 100)}%</div>
                      </div>
                      <div className="p-2 rounded bg-[#0F172A] border border-[#1E293B]">
                        <div className="text-[#94A3B8]">Agent Participation</div>
                        <div className="font-mono text-white font-semibold">
                          {Math.round((confidenceData.agent_participation ?? confidenceData.telemetry_coverage) * 100)}%
                        </div>
                      </div>
                      <div className="p-2 rounded bg-[#0F172A] border border-[#1E293B]">
                        <div className="text-[#94A3B8]">Source Availability</div>
                        <div className="font-mono text-white font-semibold">
                          {Math.round((confidenceData.source_availability ?? confidenceData.telemetry_coverage) * 100)}%
                        </div>
                      </div>
                    </div>
                    {confidenceData.evidence_assessments.length > 0 && (
                      <div className="flex flex-wrap gap-2 text-xs">
                        {confidenceData.evidence_assessments.map((ea) => (
                          <span key={ea.finding_id} className="px-2 py-1 rounded bg-[#0F172A] border border-[#1E293B] font-mono text-[#CBD5E1]">
                            {ea.finding_id}: {ea.evidence_state}
                          </span>
                        ))}
                      </div>
                    )}
                    {confidenceData.conflicts.length > 0 && (
                      <div className="space-y-1.5">
                        {confidenceData.conflicts.map((c) => (
                          <div key={c.conflict_id} className="p-2 rounded bg-[#451A1A] border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
                            <span className="font-mono font-semibold uppercase mr-1.5">[{c.conflict_type}]</span>
                            {c.explanation}
                          </div>
                        ))}
                      </div>
                    )}
                  </Card>
                )}

                {/* ERI-X Module 3 & 5: Evidence Gaps & Task Optimizer */}
                <Card className="space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-white">Evidence Gaps &amp; Task Optimizer</h3>
                    <div className="flex items-center gap-2">
                      <Button className="h-8 px-3 text-xs" onClick={() => optimizeMutation.mutate(false)} disabled={optimizeMutation.isPending}>
                        {optimizeMutation.isPending ? "Optimizing..." : "Optimize Follow-Up Tasks"}
                      </Button>
                      <Button className="h-8 px-3 text-xs bg-emerald-600 hover:bg-emerald-500" onClick={() => optimizeMutation.mutate(true)} disabled={optimizeMutation.isPending}>
                        Approve &amp; Execute
                      </Button>
                    </div>
                  </div>
                  <div className="space-y-2">
                    {gaps.map((g) => (
                      <div key={g.gap_id} className="p-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="text-white font-medium">{g.required_evidence} ({g.responsible_agent})</div>
                          <div className="text-[#94A3B8]">{g.explanation}</div>
                        </div>
                        <span className="font-mono px-2 py-0.5 rounded bg-[#1E293B] text-[#FCD34D]">
                          {g.resolution_status} · {g.reason_code}
                        </span>
                      </div>
                    ))}
                  </div>
                  {optRecs.length > 0 && (
                    <div className="pt-2 border-t border-[#1E293B] space-y-1.5">
                      <div className="text-xs font-semibold text-[#93C5FD]">
                        Task Optimizer Recommendations ({optStatus === "executed" || optStatus === "idempotent_replay" ? optStatus : "Not Executed — Approval Required"})
                      </div>
                      {optRecs.map((rec, i) => (
                        <div key={i} className="text-xs text-[#CBD5E1] font-mono">
                          [{rec.action.toUpperCase()}] {rec.agent_name} (heuristic score={rec.score}) — {rec.reason}
                        </div>
                      ))}
                      {executedTasks.length > 0 && (
                        <div className="pt-1.5 border-t border-[#1E293B] space-y-1">
                          <div className="text-xs font-semibold text-emerald-400">Dispatch Outcomes ({optStatus})</div>
                          {executedTasks.map((t, i) => (
                            <div key={i} className="text-xs text-emerald-200 font-mono">
                              {t.target_agent} → {t.status} {t.task_id ? `(${t.task_id}, ${t.duration_ms ?? 0}ms)` : ""}{t.reason ? ` — ${t.reason}` : ""}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </Card>

                {/* ERI-X Module 4: Alternative Hypotheses */}
                <Card className="space-y-3">
                  <h3 className="text-sm font-semibold text-white">Competing Attack Hypotheses</h3>
                  <div className="space-y-2">
                    {hypotheses.map((h) => (
                      <div key={h.hypothesis_id} className="p-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-white">{h.title}</span>
                          <span className="font-mono text-[#93C5FD]">
                            {h.status.toUpperCase()} · Rank {Math.round(h.rank_score * 100)}%
                          </span>
                        </div>
                        <div className="text-[#94A3B8]">{h.explanation}</div>
                      </div>
                    ))}
                  </div>
                </Card>

                {/* ERI-X Module 6: Scenario Replay & Fault Injection */}
                <Card className="space-y-3">
                  <h3 className="text-sm font-semibold text-white">Scenario Replay &amp; Fault Injection (S01–S10)</h3>
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      value={scenarioId}
                      onChange={(e) => setScenarioId(e.target.value)}
                      className="h-9 px-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs text-white"
                    >
                      {(researchMeta?.scenarios || []).map((s) => (
                        <option key={s.scenario_id} value={s.scenario_id}>
                          {s.scenario_id}: {s.title}
                        </option>
                      ))}
                    </select>
                    <select
                      value={faultType}
                      onChange={(e) => setFaultType(e.target.value)}
                      className="h-9 px-2.5 rounded bg-[#0F172A] border border-[#1E293B] text-xs text-white"
                    >
                      {(researchMeta?.fault_types || ["none"]).map((ft) => (
                        <option key={ft} value={ft}>
                          Fault: {ft}
                        </option>
                      ))}
                    </select>
                    <Button className="h-9 px-3 text-xs" onClick={() => replayMutation.mutate()} disabled={replayMutation.isPending}>
                      {replayMutation.isPending ? "Replaying..." : "Run Scenario Replay"}
                    </Button>
                  </div>
                  {evaluations.length > 0 && (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs border-collapse">
                        <thead>
                          <tr className="border-b border-[#1E293B] text-[#94A3B8]">
                            <th className="py-1.5 px-2">Scenario</th>
                            <th className="py-1.5 px-2">Variant</th>
                            <th className="py-1.5 px-2">Completeness</th>
                            <th className="py-1.5 px-2">Rel Precision</th>
                            <th className="py-1.5 px-2">Rel Recall</th>
                            <th className="py-1.5 px-2">False Assoc</th>
                            <th className="py-1.5 px-2">Conflicts</th>
                            <th className="py-1.5 px-2">Latency</th>
                          </tr>
                        </thead>
                        <tbody>
                          {evaluations.slice(0, 6).map((ev) => (
                            <tr key={ev.eval_id} className="border-b border-[#1E293B] text-[#CBD5E1] font-mono">
                              <td className="py-1.5 px-2">{ev.scenario_id}</td>
                              <td className="py-1.5 px-2">{ev.variant_name}</td>
                              <td className="py-1.5 px-2">{String(ev.metrics.attack_chain_completeness ?? "—")}</td>
                              <td className="py-1.5 px-2">{ev.metrics.relationship_precision !== null && ev.metrics.relationship_precision !== undefined ? String(ev.metrics.relationship_precision) : "N/A"}</td>
                              <td className="py-1.5 px-2">{ev.metrics.relationship_recall !== null && ev.metrics.relationship_recall !== undefined ? String(ev.metrics.relationship_recall) : "N/A"}</td>
                              <td className="py-1.5 px-2">{ev.metrics.false_association_rate !== null && ev.metrics.false_association_rate !== undefined ? String(ev.metrics.false_association_rate) : "N/A"}</td>
                              <td className="py-1.5 px-2">{String(ev.metrics.conflicts_detected ?? 0)}</td>
                              <td className="py-1.5 px-2">{String(ev.metrics.latency_ms ?? 0)} ms</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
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
