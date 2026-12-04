import React from "react";
import { AGENT_META } from "../../services/api";

const SEVERITY_STYLES: Record<string, { bg: string; text: string; label: string }> = {
  critical: { bg: "#451A1A", text: "#FCA5A5", label: "Critical" },
  high: { bg: "#431F12", text: "#FDBA74", label: "High" },
  medium: { bg: "#422E12", text: "#FCD34D", label: "Medium" },
  low: { bg: "#172E50", text: "#93C5FD", label: "Low" },
  informational: { bg: "#12343B", text: "#67E8F9", label: "Info" },
  success: { bg: "#123426", text: "#86EFAC", label: "Success" },
  unknown: { bg: "#29364A", text: "#CBD5E1", label: "Unknown" },
};

const STATUS_STYLES: Record<string, { bg: string; text: string; label: string }> = {
  new: { bg: "#172E50", text: "#93C5FD", label: "New" },
  under_investigation: { bg: "#422E12", text: "#FCD34D", label: "Under investigation" },
  awaiting_approval: { bg: "#431F12", text: "#FDBA74", label: "Awaiting approval" },
  confirmed: { bg: "#451A1A", text: "#FCA5A5", label: "Confirmed" },
  resolved: { bg: "#123426", text: "#86EFAC", label: "Resolved" },
  false_positive: { bg: "#29364A", text: "#CBD5E1", label: "False positive" },
  closed: { bg: "#29364A", text: "#CBD5E1", label: "Closed" },
  active: { bg: "#123426", text: "#86EFAC", label: "Active" },
  connected: { bg: "#123426", text: "#86EFAC", label: "Connected" },
  disconnected: { bg: "#29364A", text: "#CBD5E1", label: "Disconnected" },
  online: { bg: "#123426", text: "#86EFAC", label: "Online" },
  offline: { bg: "#451A1A", text: "#FCA5A5", label: "Offline" },
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const s = SEVERITY_STYLES[severity.toLowerCase()] || SEVERITY_STYLES.unknown;
  return (
    <span
      className="inline-flex items-center h-[22px] px-2 rounded text-[11px] font-semibold tracking-wide"
      style={{ backgroundColor: s.bg, color: s.text }}
    >
      {s.label}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const s = STATUS_STYLES[status.toLowerCase()] || {
    bg: "#29364A",
    text: "#CBD5E1",
    label: status.replace(/_/g, " "),
  };
  return (
    <span
      className="inline-flex items-center h-[22px] px-2 rounded text-[11px] font-semibold whitespace-nowrap"
      style={{ backgroundColor: s.bg, color: s.text }}
    >
      {s.label}
    </span>
  );
};

export const AgentBadge: React.FC<{ agentName: string }> = ({ agentName }) => {
  const meta = AGENT_META[agentName] || {
    label: agentName,
    short: agentName,
    color: "#94A3B8",
    bg: "rgba(148, 163, 184, 0.12)",
  };
  return (
    <span
      className="inline-flex items-center gap-1.5 h-[22px] px-2 rounded text-[11px] font-semibold whitespace-nowrap"
      style={{ backgroundColor: meta.bg, color: meta.color }}
    >
      <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: meta.color }} />
      {meta.short}
    </span>
  );
};
