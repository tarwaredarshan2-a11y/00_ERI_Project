import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Globe } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { SeverityBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";
import type { Finding } from "../types/eri";

const SAMPLE_FLOW = JSON.stringify(
  [
    {
      src_ip: "10.20.4.17",
      dst_ip: "185.220.101.44",
      dst_port: 4444,
      domain: "login-verify-acme.xyz",
      bytes_out: 48210,
    },
  ],
  null,
  2
);

export const NetworkSecurity: React.FC = () => {
  const qc = useQueryClient();
  const [jsonInput, setJsonInput] = useState(SAMPLE_FLOW);
  const [error, setError] = useState<string | null>(null);

  const { data: findings = [] } = useQuery({
    queryKey: ["evidence", "network_security"],
    queryFn: () => apiFetch<Finding[]>("/api/evidence?agent_name=network_security"),
  });

  const analyzeMutation = useMutation({
    mutationFn: async () => {
      const events = JSON.parse(jsonInput);
      return apiFetch("/api/agents/network/analyze", {
        method: "POST",
        body: JSON.stringify({ events }),
      });
    },
    onSuccess: () => {
      setError(null);
      qc.invalidateQueries({ queryKey: ["evidence", "network_security"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Invalid JSON"),
  });

  return (
    <MainLayout
      title="Network Security"
      subtitle="Monitor communication patterns, DNS anomalies and suspicious network activity."
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Network batches analysed</div>
          <div className="text-[30px] font-bold">{findings.length}</div>
          <div className="text-[12px] text-eri-muted">Zeek &amp; DNS telemetry</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Traffic alerts</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.severity !== "informational").length}
          </div>
          <div className="text-[12px] text-eri-muted">Anomalous flows or DNS</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">High-severity connections</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => ["high", "critical"].includes(f.severity)).length}
          </div>
          <div className="text-[12px] text-eri-muted">Unusual ports / entropy</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Inspection mode</div>
          <div className="text-[18px] font-bold text-[#FBBF24]">Metadata</div>
          <div className="text-[12px] text-eri-muted">Encrypted payloads preserved</div>
        </Card>
      </div>

      <Card className="space-y-3">
        <h2 className="text-[16px] font-semibold flex items-center gap-2">
          <Globe className="w-4 h-4 text-[#FBBF24]" />
          Ingest &amp; Analyse Network / DNS Events (JSON)
        </h2>
        <textarea
          rows={6}
          value={jsonInput}
          onChange={(e) => setJsonInput(e.target.value)}
          className="w-full p-3 rounded-[6px] bg-eri-input border border-eri-border font-mono text-[12px]"
        />
        {error && <div className="text-[13px] text-[#FCA5A5]">{error}</div>}
        <Button onClick={() => analyzeMutation.mutate()} disabled={analyzeMutation.isPending}>
          {analyzeMutation.isPending ? "Analysing flows..." : "Analyse Network Events"}
        </Button>
      </Card>

      <Card>
        <h2 className="text-[16px] font-semibold mb-3">Network Findings</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Finding ID</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3">Entities</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Observed</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.finding_id} className="h-[48px] border-b border-eri-border text-[13px]">
                  <td className="px-3 font-mono text-[12px] text-[#FBBF24]">{f.finding_id}</td>
                  <td className="px-3 text-eri-text">{f.summary}</td>
                  <td className="px-3 font-mono text-[12px] text-eri-secondary">
                    {String(f.entities.domain || f.entities.ip || "—")}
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
