export type Severity = "critical" | "high" | "medium" | "low" | "informational" | "unknown";

export type AgentName =
  | "email_security"
  | "file_security"
  | "network_security"
  | "log_analysis";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: string;
  organisation_id: string;
}

export interface Finding {
  finding_id: string;
  evidence_id: string;
  agent_name: AgentName | string;
  organisation_id: string;
  source_id: string;
  data_origin: "LIVE" | "MANUAL" | "RECORDED" | "SIMULATED" | string;
  finding_type: string;
  severity: Severity | string;
  confidence: string;
  confidence_method: string;
  event_time: string;
  observed_at: string;
  title: string;
  summary: string;
  raw_excerpt: string;
  entities: Record<string, unknown>;
  limitations: string[];
  method: string;
  hash_ref?: string | null;
  incident_id?: string | null;
  schema_version: string;
}

export interface RecommendedAction {
  id: string;
  title: string;
  priority: string;
  reason: string;
  expected_outcome: string;
  approval_required: boolean;
  execution_status: string;
}

export interface AuditEntry {
  timestamp: string;
  actor: string;
  action: string;
  details: string;
}

export interface TimelineEvent {
  event_time: string;
  title: string;
  agent_name: string;
  evidence_id: string;
  finding_id: string;
  subtitle: string;
  severity: string;
}

export interface CorrelationExplanation {
  source_finding: string;
  target_finding: string;
  source_agent: string;
  target_agent: string;
  shared_entity_type: string;
  shared_entity_value: string;
  link_kind: "observed" | "inferred" | string;
  reason: string;
}

export interface RiskBreakdown {
  severity_weight?: number;
  confidence_pct?: number;
  confidence_factor?: number;
  distinct_agents?: number;
  multi_agent_bonus?: number;
  formula?: string;
  explanation?: string;
}

export interface IncidentSummary {
  incident_id: string;
  organisation_id: string;
  title: string;
  category: string;
  severity: Severity | string;
  confidence?: number | null;
  confidence_method: string;
  risk_score?: number | null;
  risk_level?: string;
  risk_breakdown?: RiskBreakdown;
  status: string;
  affected_entity: string;
  assigned_analyst?: string | null;
  related_agents: string[];
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentSummary {
  summary_what: string;
  summary_why: string;
  summary_assets: string;
  summary_confirmed: string;
  summary_uncertain: string;
  timeline: TimelineEvent[];
  evidence: Finding[];
  correlation_explanations?: CorrelationExplanation[];
  recommended_actions: RecommendedAction[];
  audit_history: AuditEntry[];
  entities: Record<string, string[]>;
}

export interface AgentHealth {
  agent_name: string;
  display_name: string;
  status: string;
  last_heartbeat: string | null;
  tasks_completed: number;
  failed_tasks: number;
  avg_processing_ms: number | null;
  cpu_pct?: number;
  mem_mb?: number;
  findings_generated?: number;
  recent_errors?: { message: string; created_at: string }[];
}

export interface OverviewData {
  kpis: {
    open_incidents: number;
    high_priority_open: number;
    critical_findings: number;
    active_agents: number;
    total_agents: number;
    monitored_endpoints: number;
    online_endpoints: number;
  };
  activity_series: { label: string; incidents: number; findings: number }[];
  agent_health: AgentHealth[];
  recent_incidents: {
    incident_id: string;
    title: string;
    related_agents: string[];
    severity: string;
    status: string;
    created_at: string;
  }[];
}
