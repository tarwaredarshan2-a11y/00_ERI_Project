import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch, UploadCloud } from "lucide-react";
import { Link } from "react-router-dom";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { SeverityBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";
import type { Finding } from "../types/eri";

export const FileSecurity: React.FC = () => {
  const qc = useQueryClient();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [lastResult, setLastResult] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  const { data: findings = [] } = useQuery({
    queryKey: ["evidence", "file_security"],
    queryFn: () => apiFetch<Finding[]>("/api/evidence?agent_name=file_security"),
  });

  const uploadMutation = useMutation({
    mutationFn: async () => {
      if (!selectedFile) throw new Error("Select a file first");
      const fd = new FormData();
      fd.append("file", selectedFile);
      return apiFetch<Record<string, unknown>>("/api/agents/file/analyze", {
        method: "POST",
        body: fd,
      });
    },
    onSuccess: (res) => {
      setError(null);
      setLastResult(res);
      qc.invalidateQueries({ queryKey: ["evidence", "file_security"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : "Upload failed"),
  });

  const fileDetails = lastResult?.file_details as Record<string, unknown> | undefined;

  return (
    <MainLayout
      title="File Security"
      subtitle="Inspect files, document structures and embedded threats safely in quarantine."
    >
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5">
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Files analysed</div>
          <div className="text-[30px] font-bold">{findings.length}</div>
          <div className="text-[12px] text-eri-muted">Static quarantine pipeline</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Suspicious files</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => f.severity !== "informational").length}
          </div>
          <div className="text-[12px] text-eri-muted">Rules or URLs triggered</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">High / Critical detections</div>
          <div className="text-[30px] font-bold">
            {findings.filter((f) => ["high", "critical"].includes(f.severity)).length}
          </div>
          <div className="text-[12px] text-eri-muted">YARA / macro / mismatch</div>
        </Card>
        <Card className="h-[116px] flex flex-col justify-between">
          <div className="text-[13px] text-eri-secondary">Execution policy</div>
          <div className="text-[18px] font-bold text-[#34D399]">Static Only</div>
          <div className="text-[12px] text-eri-muted">Uploaded files never executed</div>
        </Card>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <Card className="xl:col-span-6 space-y-4">
          <h2 className="text-[16px] font-semibold flex items-center gap-2">
            <FileSearch className="w-4 h-4 text-[#34D399]" />
            Upload file for analysis
          </h2>
          <label className="flex flex-col items-center justify-center p-8 rounded-[10px] bg-eri-input border border-dashed border-eri-border cursor-pointer hover:border-eri-blue text-center">
            <UploadCloud className="w-8 h-8 text-eri-blue mb-2" />
            <div className="text-[14px] font-medium text-eri-text">
              {selectedFile ? selectedFile.name : "Select a supported file or drag and drop here."}
            </div>
            <div className="text-[12px] text-eri-muted mt-1">
              File-size limit: 25 MB · Stored in isolated quarantine
            </div>
            <input
              type="file"
              className="hidden"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
            />
          </label>
          {error && (
            <div className="p-3 rounded bg-[#451A1A] text-[#FCA5A5] text-[13px]">{error}</div>
          )}
          <Button
            onClick={() => uploadMutation.mutate()}
            disabled={!selectedFile || uploadMutation.isPending}
          >
            {uploadMutation.isPending
              ? "Calculating SHA-256 & Running YARA..."
              : "Browse / Analyse File"}
          </Button>
        </Card>

        <Card className="xl:col-span-6 space-y-3">
          <h2 className="text-[16px] font-semibold">Static Inspection Output</h2>
          {fileDetails ? (
            <div className="space-y-2.5 text-[13px]">
              <div className="p-3 rounded bg-eri-surface border border-eri-border space-y-1">
                <div>
                  <span className="text-eri-secondary">Filename:</span>{" "}
                  <span className="font-semibold">{String(fileDetails.filename)}</span>
                </div>
                <div>
                  <span className="text-eri-secondary">Detected MIME:</span>{" "}
                  <code className="text-[12px]">{String(fileDetails.detected_mime)}</code>
                </div>
                <div>
                  <span className="text-eri-secondary">SHA-256:</span>{" "}
                  <code className="text-[12px] break-all">{String(fileDetails.sha256)}</code>
                </div>
                <div>
                  <span className="text-eri-secondary">Extension mismatch:</span>{" "}
                  <span className="font-semibold">
                    {fileDetails.extension_mismatch ? "Yes" : "No"}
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
              Upload a file to compute SHA-256, validate magic bytes, run YARA rules, and extract
              embedded URLs.
            </div>
          )}
        </Card>
      </div>

      <Card>
        <h2 className="text-[16px] font-semibold mb-3">File Findings</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-eri-surface border-b border-eri-border text-[12px] text-eri-secondary">
                <th className="py-2.5 px-3">Finding ID</th>
                <th className="py-2.5 px-3">Origin</th>
                <th className="py-2.5 px-3">File</th>
                <th className="py-2.5 px-3">SHA-256</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Observed</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.finding_id} className="h-[48px] border-b border-eri-border text-[13px]">
                  <td className="px-3 font-mono text-[12px] text-[#34D399]">{f.finding_id}</td>
                  <td className="px-3">
                    <span className={`font-mono text-[11px] px-2 py-0.5 rounded border ${f.data_origin === "LIVE" ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300" : "bg-eri-surface border-eri-border text-eri-secondary"}`}>
                      {f.data_origin || "LIVE"}
                    </span>
                  </td>
                  <td className="px-3 font-medium">{f.title}</td>
                  <td className="px-3 font-mono text-[12px] text-eri-secondary">
                    {f.hash_ref ? `${f.hash_ref.slice(0, 20)}...` : "N/A"}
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
