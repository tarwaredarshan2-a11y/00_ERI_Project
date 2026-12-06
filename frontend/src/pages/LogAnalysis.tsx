import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Terminal } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { SeverityBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";
import type { Finding } from "../types/eri";

const SAMPLE_LOGS = JSON.stringify(
  [
    {
      user: "employee-07@acme-sme.local",
      device: "WS-ACME-07",
      source_ip: "185.220.101.44",
      event_type: "auth_fail",
      process: "lsass.exe",
      command_line: "Failed logon attempt",
    },
    {
      user: "employee-07@acme-sme.local",
      device: "WS-ACME-07",
      parent_process: "winword.exe",
      process: "powershell.exe",
      command_line: "powershell.exe -EncodedCommand SQBFAFgA",
    },
  ],
  null,
  2
);

export const LogAnalysis: React.FC = () => {
  const qc = useQueryClient();
  const [jsonInput, setJsonInput] = useState("");
  const [error, setError] = useState<string | null>(null);

  const { data: findings = [] } = useQuery({
    queryKey: ["evidence", "log_analysis"],
    queryFn: () => apiFetch<Finding[]>("/api/evidence?agent_name=log_analysis"),
  });

  const analyzeMutation = useMutation({
    mutationFn: async () => {
      const events = JSON.parse(jsonInput);
      return apiFetch("/api/agents/log/analyze", {
        method: "POST",
        body: JSON.stringify({ events }),
      });
    },
    onSuccess: () => {
      setError(null);
      qc.invalidateQueries({ queryKey: ["evidence", "log_analysis"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Invalid JSON"),
  });

  return (
    <MainLayout
      title="Log Analysis"
      subtitle="Investigate endpoint events, authentication activity and suspicious sequences."
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Log batches processed</div>
          <div className="text-[30px] font-bold">{findings.length}</div>
          <div className="text-[12px] text-eri-muted">Sysmon &amp; Linux auditd</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Suspicious sequences</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.severity !== "informational").length}
          </div>
          <div className="text-[12px] text-eri-muted">Sigma &amp; temporal rules</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Process lineage alerts</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.summary.toLowerCase().includes("process") || f.summary.toLowerCase().includes("powershell")).length}
          </div>
          <div className="text-[12px] text-eri-muted">Parent-child monitoring</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Rule engine</div>
          <div className="text-[18px] font-bold text-[#C4B5FD]">Sigma + Sequence</div>
          <div className="text-[12px] text-eri-muted">Deterministic matching</div>
        </Card>
      </div>

      <Card className="space-y-3">
        <h2 className="text-[16px] font-semibold flex items-center gap-2">
          <Terminal className="w-4 h-4 text-[#C4B5FD]" />
          Ingest &amp; Analyse Endpoint Log Events (JSON)
        </h2>
        <textarea
          rows={6}
          value={jsonInput}
          onChange={(e) => setJsonInput(e.target.value)}
          className="w-full p-3 rounded-[6px] bg-eri-input border border-eri-border font-mono text-[12px]"
        />
        {error && <div className="text-[13px] text-[#FCA5A5]">{error}</div>}
        <Button onClick={() => analyzeMutation.mutate()} disabled={analyzeMutation.isPending}>
          {analyzeMutation.isPending ? "Analysing logs..." : "Analyse Endpoint Logs"}
        </Button>
      </Card>

      <Card>
        <h2 className="text-[16px] font-semibold mb-3">Endpoint Log Findings</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Finding ID</th>
                <th className="py-2.5 px-3">Origin</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3">Host / User</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Observed</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.finding_id} className="h-[48px] border-b border-eri-border text-[13px]">
                  <td className="px-3 font-mono text-[12px] text-[#C4B5FD]">{f.finding_id}</td>
                  <td className="px-3">
                    <span className={`font-mono text-[11px] px-2 py-0.5 rounded border ${f.data_origin === "LIVE" ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300" : "bg-eri-surface border-eri-border text-eri-secondary"}`}>
                      {f.data_origin || "LIVE"}
                    </span>
                  </td>
                  <td className="px-3 text-eri-text">{f.summary}</td>
                  <td className="px-3 font-mono text-[12px] text-eri-secondary">
                    {String(f.entities.device || f.entities.user || "—")}
                  </td>
                  <td className="px-3">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="px-3 text-[12px] text-eri-secondary">
                    {formatUtcTimestamp(f.observed_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </MainLayout>
  );
};
