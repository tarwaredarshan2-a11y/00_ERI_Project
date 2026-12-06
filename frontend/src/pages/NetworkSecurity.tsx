import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Globe } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { SeverityBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";
import type { Finding } from "../types/eri";

type PresetKey = "c2" | "port_scan" | "normal" | "custom";

interface TraceStep {
  step: number;
  stage?: string;
  tool: string;
  args?: Record<string, unknown>;
  perception_text?: string;
  decision_reason?: string;
  observation: Record<string, unknown>;
  observation_text?: string;
  reassessment?: string;
}

interface SocReport {
  threat_type?: string;
  severity?: string;
  confidence?: number | string;
  summary?: string;
  affected_host?: string;
  suspicious_destination?: string;
  observed_facts?: string[];
  correlated_evidence?: string[];
  inference?: string;
  mitre_context?: string[];
  recommended_next_step?: string;
  remaining_uncertainty?: string[];
  investigation_mode?: string;
  steps_executed?: number;
  max_steps?: number;
}

const PRESETS: Record<
  Exclude<PresetKey, "custom">,
  {
    label: string;
    src_ip: string;
    dst_ip: string;
    domain: string;
    protocol: string;
    connections: string;
    interval_minutes: string;
    dst_port: string;
    bytes_out: string;
  }
> = {
  c2: {
    label: "C2 Beaconing",
    src_ip: "10.20.4.17",
    dst_ip: "185.220.101.44",
    domain: "beacon-c2.xyz",
    protocol: "TCP",
    connections: "18",
    interval_minutes: "1",
    dst_port: "4444",
    bytes_out: "48210",
  },
  port_scan: {
    label: "Port Scanning",
    src_ip: "10.20.4.25",
    dst_ip: "10.20.4.10",
    domain: "",
    protocol: "TCP",
    connections: "45",
    interval_minutes: "1",
    dst_port: "445",
    bytes_out: "6400",
  },
  normal: {
    label: "Normal Traffic",
    src_ip: "10.20.4.12",
    dst_ip: "142.250.183.14",
    domain: "docs.python.org",
    protocol: "TCP",
    connections: "2",
    interval_minutes: "15",
    dst_port: "443",
    bytes_out: "12400",
  },
};

export const NetworkSecurity: React.FC = () => {
  const qc = useQueryClient();
  const [preset, setPreset] = useState<PresetKey>("custom");
  const [srcIp, setSrcIp] = useState("");
  const [dstIp, setDstIp] = useState("");
  const [domain, setDomain] = useState("");
  const [protocol, setProtocol] = useState("TCP");
  const [connections, setConnections] = useState("");
  const [intervalMinutes, setIntervalMinutes] = useState("");
  const [dstPort, setDstPort] = useState("");
  const [bytesOut, setBytesOut] = useState("");
  const [jsonInput, setJsonInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<Record<string, unknown> | null>(null);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const { data: findings = [] } = useQuery({
    queryKey: ["evidence", "network_security"],
    queryFn: () => apiFetch<Finding[]>("/api/evidence?agent_name=network_security"),
  });

  const applyPreset = (key: PresetKey) => {
    setPreset(key);
    setError(null);
    if (key === "custom") return;
    const p = PRESETS[key];
    setSrcIp(p.src_ip);
    setDstIp(p.dst_ip);
    setDomain(p.domain);
    setProtocol(p.protocol);
    setConnections(p.connections);
    setIntervalMinutes(p.interval_minutes);
    setDstPort(p.dst_port);
    setBytesOut(p.bytes_out);
  };

  const analyzeMutation = useMutation({
    mutationFn: async () => {
      let events: Record<string, unknown>[];
      if (preset === "custom") {
        events = JSON.parse(jsonInput);
      } else {
        const intervalMinNum = intervalMinutes ? Number(intervalMinutes) : undefined;
        events = [
          {
            src_ip: srcIp.trim(),
            dst_ip: dstIp.trim(),
            domain: domain.trim(),
            protocol: protocol.trim() || "TCP",
            connections: connections ? Number(connections) : undefined,
            interval_minutes: intervalMinNum,
            interval_seconds: intervalMinNum !== undefined ? Math.round(intervalMinNum * 60) : undefined,
            dst_port: dstPort ? Number(dstPort) : 0,
            bytes_out: bytesOut ? Number(bytesOut) : 0,
          },
        ];
      }
      return apiFetch<Record<string, unknown>>("/api/agents/network/analyze", {
        method: "POST",
        body: JSON.stringify({ events }),
      });
    },
    onSuccess: (res) => {
      setError(null);
      setLastResult(res);
      qc.invalidateQueries({ queryKey: ["evidence", "network_security"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Invalid network input"),
  });

  const trace = (lastResult?.investigation_trace as TraceStep[]) || [];
  const socReport = (lastResult?.soc_report as SocReport | undefined) || undefined;

  const downloadSocReport = () => {
    if (!socReport) return;
    const blob = new Blob([JSON.stringify({ soc_report: socReport, investigation_trace: trace }, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `eri-network-soc-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <MainLayout
      title="Network Security"
      subtitle="Monitor communication patterns, DNS anomalies and suspicious network activity."
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Network batches analysed</div>
          <div className="text-[30px] font-bold">{findings.length}</div>
          <div className="text-[12px] text-eri-muted">Host, Zeek &amp; DNS telemetry</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Traffic alerts</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.severity !== "informational").length}
          </div>
          <div className="text-[12px] text-eri-muted">Anomalous flows, scans or DNS</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">High-severity connections</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => ["high", "critical"].includes(f.severity)).length}
          </div>
          <div className="text-[12px] text-eri-muted">Unusual ports / entropy / probing</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Inspection mode</div>
          <div className="text-[18px] font-bold text-[#FBBF24]">Metadata</div>
          <div className="text-[12px] text-eri-muted">Encrypted payloads preserved</div>
        </Card>
      </div>

      <Card className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-[16px] font-semibold flex items-center gap-2">
            <Globe className="w-4 h-4 text-[#FBBF24]" />
            Network Evidence &amp; Investigation Setup
          </h2>
          <div className="flex flex-wrap gap-2">
            {(["c2", "port_scan", "normal", "custom"] as PresetKey[]).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => applyPreset(key)}
                className={`px-3 py-1.5 rounded-[6px] text-[12px] font-medium border transition ${
                  preset === key
                    ? "bg-eri-blue text-white border-eri-blue"
                    : "bg-eri-surface text-eri-secondary border-eri-border hover:text-eri-text"
                }`}
              >
                {key === "custom" ? "Custom JSON" : PRESETS[key].label}
              </button>
            ))}
          </div>
        </div>

        {preset === "custom" ? (
          <textarea
            rows={5}
            value={jsonInput}
            onChange={(e) => setJsonInput(e.target.value)}
            placeholder='[{"src_ip": "10.0.0.5", "dst_ip": "198.51.100.10", "dst_port": 4444, "domain": "example.xyz", "bytes_out": 2048}]'
            className="w-full p-3 rounded-[6px] bg-eri-input border border-eri-border font-mono text-[12px]"
          />
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-[12px]">
            <label className="space-y-1">
              <span className="text-eri-secondary">Affected Host</span>
              <input
                value={srcIp}
                onChange={(e) => setSrcIp(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Destination IP</span>
              <input
                value={dstIp}
                onChange={(e) => setDstIp(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Domain</span>
              <input
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Protocol</span>
              <input
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Connections</span>
              <input
                value={connections}
                onChange={(e) => setConnections(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Interval (minutes)</span>
              <input
                value={intervalMinutes}
                onChange={(e) => setIntervalMinutes(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Destination Port</span>
              <input
                value={dstPort}
                onChange={(e) => setDstPort(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
            <label className="space-y-1">
              <span className="text-eri-secondary">Bytes Outbound</span>
              <input
                value={bytesOut}
                onChange={(e) => setBytesOut(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-eri-input border border-eri-border font-mono"
              />
            </label>
          </div>
        )}

        {error && <div className="text-[13px] text-[#FCA5A5]">{error}</div>}
        <Button onClick={() => analyzeMutation.mutate()} disabled={analyzeMutation.isPending}>
          {analyzeMutation.isPending ? "Running 7-Step Investigation..." : "Start Network Investigation"}
        </Button>
      </Card>

      {trace.length > 0 && (
        <Card className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[16px] font-semibold">Autonomous Investigation Trace (Steps 1–{trace.length})</h2>
            <span className="font-mono text-[11px] text-eri-muted">
              Mode: {socReport?.investigation_mode || "deterministic"}
            </span>
          </div>
          <div className="space-y-2.5 text-[12px]">
            {trace.map((t) => (
              <div key={t.step} className="p-3 rounded-[8px] bg-eri-surface border border-eri-border space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-eri-blue-light">
                    Step {t.step}: {t.tool}
                  </span>
                  {t.args && (
                    <span className="font-mono text-[11px] text-eri-muted">
                      args={JSON.stringify(t.args)}
                    </span>
                  )}
                </div>
                {t.perception_text && (
                  <div>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 mr-2">
                      PERCEPTION
                    </span>
                    <span className="text-eri-secondary">{t.perception_text}</span>
                  </div>
                )}
                {t.decision_reason && (
                  <div>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 mr-2">
                      DECISION
                    </span>
                    <span className="text-eri-secondary">{t.decision_reason}</span>
                  </div>
                )}
                <div>
                  <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 mr-2">
                    OBSERVATION
                  </span>
                  <span className="text-eri-text">{t.observation_text || JSON.stringify(t.observation)}</span>
                  <details className="mt-1">
                    <summary className="cursor-pointer text-[11px] text-eri-muted">Raw JSON observation</summary>
                    <pre className="mt-1 p-2 rounded bg-eri-input font-mono text-[11px] overflow-x-auto">
                      {JSON.stringify(t.observation, null, 2)}
                    </pre>
                  </details>
                </div>
                {t.reassessment && (
                  <div>
                    <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 mr-2">
                      REASSESSMENT
                    </span>
                    <span className="text-eri-secondary">{t.reassessment}</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        </Card>
      )}

      {socReport && (
        <Card className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-[16px] font-semibold">Final Security Assessment (SOC Report)</h2>
              <p className="text-[12px] text-eri-muted">
                {socReport.threat_type} · Severity: {socReport.severity} · Confidence: {socReport.confidence ?? "—"}%
              </p>
            </div>
            <Button variant="secondary" onClick={downloadSocReport}>
              <Download className="w-4 h-4 mr-1.5" />
              Download SOC Report (JSON)
            </Button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
            <div className="p-3 rounded bg-eri-surface border border-eri-border space-y-1">
              <div className="font-semibold text-eri-text">Executive Summary</div>
              <div className="text-eri-secondary">{socReport.summary}</div>
            </div>
            <div className="p-3 rounded bg-eri-surface border border-eri-border space-y-1">
              <div className="font-semibold text-eri-text">Analyst Assessment &amp; Next Step</div>
              <div className="text-eri-secondary">{socReport.inference}</div>
              <div className="text-eri-blue-light">{socReport.recommended_next_step}</div>
            </div>
            <div className="p-3 rounded bg-eri-surface border border-eri-border space-y-1">
              <div className="font-semibold text-eri-text">Correlated Evidence &amp; MITRE ATT&amp;CK</div>
              <div className="text-eri-secondary">
                Hosts: {(socReport.correlated_evidence || []).join(", ") || "—"}
              </div>
              <div className="text-eri-secondary">
                MITRE: {(socReport.mitre_context || []).join(" | ") || "None triggered"}
              </div>
            </div>
            <div className="p-3 rounded bg-eri-surface border border-eri-border space-y-1">
              <div className="font-semibold text-eri-text">Remaining Uncertainty</div>
              <ul className="list-disc list-inside text-eri-secondary">
                {(socReport.remaining_uncertainty || []).map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          </div>
        </Card>
      )}

      <Card className="space-y-3">
        <h2 className="text-[16px] font-semibold">Network Findings</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Finding ID</th>
                <th className="py-2.5 px-3">Origin</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3">Entities</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Observed</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr
                  key={f.finding_id}
                  onClick={() => setSelectedFinding(selectedFinding?.finding_id === f.finding_id ? null : f)}
                  className="h-[48px] border-b border-eri-border text-[13px] cursor-pointer hover:bg-eri-surface/60"
                >
                  <td className="px-3 font-mono text-[12px] text-[#FBBF24]">{f.finding_id}</td>
                  <td className="px-3">
                    <span
                      className={`font-mono text-[11px] px-2 py-0.5 rounded border ${
                        f.data_origin === "LIVE"
                          ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                          : "bg-eri-surface border-eri-border text-eri-secondary"
                      }`}
                    >
                      {f.data_origin || "LIVE"}
                    </span>
                  </td>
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
        {selectedFinding && (
          <div className="p-3 rounded-[8px] bg-eri-surface border border-eri-border text-[12px] space-y-1">
            <div className="font-mono font-semibold text-[#FBBF24]">
              {selectedFinding.finding_id} — {selectedFinding.method}
            </div>
            <div className="font-mono text-eri-secondary break-words">{selectedFinding.raw_excerpt}</div>
          </div>
        )}
      </Card>
    </MainLayout>
  );
};
