import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Mail, Upload } from "lucide-react";
import { Link } from "react-router-dom";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { SeverityBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";
import type { Finding } from "../types/eri";

export const EmailSecurity: React.FC = () => {
  const qc = useQueryClient();
  const [sender, setSender] = useState("");
  const [recipient, setRecipient] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [authHeader, setAuthHeader] = useState("");
  const [emlFile, setEmlFile] = useState<File | null>(null);
  const [lastResult, setLastResult] = useState<Record<string, unknown> | null>(null);

  const { data: findings = [] } = useQuery({
    queryKey: ["evidence", "email_security"],
    queryFn: () => apiFetch<Finding[]>("/api/evidence?agent_name=email_security"),
  });

  const analyzeMutation = useMutation({
    mutationFn: async () => {
      const fd = new FormData();
      if (emlFile) {
        fd.append("eml_file", emlFile);
      } else {
        fd.append("sender", sender);
        fd.append("recipient", recipient);
        fd.append("subject", subject);
        fd.append("body", body);
        fd.append("auth_results_header", authHeader);
      }
      return apiFetch<Record<string, unknown>>("/api/agents/email/analyze", {
        method: "POST",
        body: fd,
      });
    },
    onSuccess: (res) => {
      setLastResult(res);
      qc.invalidateQueries({ queryKey: ["evidence", "email_security"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const emailDetails = lastResult?.email_details as Record<string, unknown> | undefined;

  return (
    <MainLayout
      title="Email Security"
      subtitle="Analyse message authenticity, sender behaviour and email-borne threats."
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Emails analysed</div>
          <div className="text-[30px] font-bold">{findings.length}</div>
          <div className="text-[12px] text-eri-muted">Recorded in evidence store</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Suspicious messages</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.severity !== "informational").length}
          </div>
          <div className="text-[12px] text-eri-muted">Low to critical findings</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Authentication failures</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.summary.toLowerCase().includes("fail")).length}
          </div>
          <div className="text-[12px] text-eri-muted">SPF / DKIM / DMARC</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">BEC indicators</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.summary.toLowerCase().includes("bec")).length}
          </div>
          <div className="text-[12px] text-eri-muted">Urgency &amp; impersonation</div>
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <Card className="xl:col-span-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-[16px] font-semibold flex items-center gap-2">
              <Mail className="w-4 h-4 text-[#60A5FA]" />
              Analyse Email (.eml or Message Fields)
            </h2>
          </div>

          <div>
            <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
              Optional .eml file upload
            </label>
            <label className="flex items-center gap-2 px-3 h-[40px] rounded-[6px] bg-eri-input border border-dashed border-eri-border text-[13px] text-eri-secondary cursor-pointer hover:border-eri-blue">
              <Upload className="w-4 h-4" />
              <span>{emlFile ? emlFile.name : "Choose .eml file (or fill fields below)"}</span>
              <input
                type="file"
                accept=".eml"
                className="hidden"
                onChange={(e) => setEmlFile(e.target.files?.[0] || null)}
              />
            </label>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
                Sender
              </label>
              <input
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px]"
              />
            </div>
            <div>
              <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
                Recipient
              </label>
              <input
                value={recipient}
                onChange={(e) => setRecipient(e.target.value)}
                className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px]"
              />
            </div>
          </div>

          <div>
            <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
              Subject
            </label>
            <input
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px]"
            />
          </div>

          <div>
            <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
              Authentication-Results Header
            </label>
            <input
              value={authHeader}
              onChange={(e) => setAuthHeader(e.target.value)}
              className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border font-mono text-[12px]"
            />
          </div>

          <div>
            <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
              Message Body
            </label>
            <textarea
              rows={3}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              className="w-full p-3 rounded-[6px] bg-eri-input border border-eri-border text-[13px]"
            />
          </div>

          <Button onClick={() => analyzeMutation.mutate()} disabled={analyzeMutation.isPending}>
            {analyzeMutation.isPending ? "Analysing..." : "Analyse Email"}
          </Button>
        </Card>

        <Card className="xl:col-span-6 space-y-4">
          <h2 className="text-[16px] font-semibold">Latest Email Inspection Result</h2>
          {emailDetails ? (
            <div className="space-y-3 text-[13px]">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                {(["spf", "dkim", "dmarc", "arc"] as const).map((k) => (
                  <div
                    key={k}
                    className="p-3 rounded-[8px] bg-eri-surface border border-eri-border"
                  >
                    <div className="text-[11px] font-semibold uppercase text-eri-muted">{k}</div>
                    <div className="font-mono text-[13px] font-semibold mt-1">
                      {String(emailDetails[k])}
                    </div>
                  </div>
                ))}
              </div>
              <div className="p-3 rounded-[8px] bg-eri-surface border border-eri-border space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="text-eri-secondary">Weighted Risk Score:</span>{" "}
                    <span className="font-mono font-bold text-eri-blue-light">
                      {String(emailDetails.risk_score ?? "—")} / 100
                    </span>{" "}
                    <span className="font-mono text-[12px] text-eri-text">
                      ({String(emailDetails.classification ?? "—")})
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-eri-card border border-eri-border font-mono text-[11px]">
                    Action: {String(emailDetails.recommended_action ?? "ALLOW")}
                  </span>
                </div>
                {Boolean(emailDetails.component_scores) && (
                  <div className="grid grid-cols-4 gap-2 pt-1 text-[11px] font-mono">
                    {Object.entries(emailDetails.component_scores as Record<string, number>).map(([k, v]) => (
                      <div key={k} className="p-2 rounded bg-eri-card border border-eri-border">
                        <div className="uppercase text-eri-muted">{k}</div>
                        <div className="text-eri-text font-semibold">{v}/100</div>
                      </div>
                    ))}
                  </div>
                )}
                <div className="text-[11px] text-[#FCD34D]">
                  Header Auth (SPF/DKIM/DMARC) is reported by upstream MTA, not independently verified via live DNS.
                </div>
                <div>
                  <span className="text-eri-secondary">BEC indicators:</span>{" "}
                  <span className="font-semibold">{String(emailDetails.bec_indicators)}</span>
                </div>
                <div>
                  <span className="text-eri-secondary">Status:</span>{" "}
                  <span className="text-[#86EFAC] font-semibold">
                    {String(emailDetails.analysis_status)}
                  </span>
                </div>
                {Boolean(lastResult?.incident_id) && (
                  <div>
                    <span className="text-eri-secondary">Correlated Incident:</span>{" "}
                    <Link
                      to={`/incidents/${String(lastResult?.incident_id)}`}
                      className="font-mono text-eri-blue-light hover:underline"
                    >
                      {String(lastResult?.incident_id)}
                    </Link>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="py-12 text-center text-[13px] text-eri-secondary">
              Submit an email or .eml file to inspect SPF/DKIM/DMARC, BEC indicators, and URLs.
            </div>
          )}
        </Card>
      </div>

      <Card>
        <h2 className="text-[16px] font-semibold mb-3">Email Findings</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Finding ID</th>
                <th className="py-2.5 px-3">Origin</th>
                <th className="py-2.5 px-3">Title</th>
                <th className="py-2.5 px-3">Summary</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Observed</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.finding_id} className="h-[48px] border-b border-eri-border text-[13px]">
                  <td className="px-3 font-mono text-[12px] text-[#60A5FA]">{f.finding_id}</td>
                  <td className="px-3">
                    <span className={`font-mono text-[11px] px-2 py-0.5 rounded border ${f.data_origin === "LIVE" ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300" : "bg-eri-surface border-eri-border text-eri-secondary"}`}>
                      {f.data_origin || "LIVE"}
                    </span>
                  </td>
                  <td className="px-3 font-medium max-w-[200px]">{f.title}</td>
                  <td className="px-3 text-eri-secondary max-w-[340px] break-words">{f.summary}</td>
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
