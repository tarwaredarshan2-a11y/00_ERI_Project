import React, { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { apiFetch } from "../services/api";

interface SettingsData {
  organisation_id: string;
  organisation_name: string;
  domain: string;
  retention_days: number;
  require_human_approval: boolean;
  max_upload_size_mb: number;
  notify_critical_email: boolean;
}

export const Settings: React.FC = () => {
  const { data } = useQuery({
    queryKey: ["settings"],
    queryFn: () => apiFetch<SettingsData>("/api/settings"),
  });

  const [orgName, setOrgName] = useState("");
  const [domain, setDomain] = useState("");
  const [retention, setRetention] = useState(90);
  const [requireApproval, setRequireApproval] = useState(true);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (data) {
      setOrgName(data.organisation_name);
      setDomain(data.domain);
      setRetention(data.retention_days ?? 90);
      setRequireApproval(data.require_human_approval ?? true);
    }
  }, [data]);

  const saveMutation = useMutation({
    mutationFn: () =>
      apiFetch("/api/settings", {
        method: "PATCH",
        body: JSON.stringify({
          organisation_name: orgName,
          domain,
          retention_days: retention,
          require_human_approval: requireApproval,
        }),
      }),
    onSuccess: () => {
      setSaved(true);
      setTimeout(() => setSaved(false), 3000);
    },
  });

  return (
    <MainLayout
      title="Settings"
      subtitle="Manage organisation profile, retention policies and human-in-the-loop controls."
    >
      <Card className="max-w-2xl space-y-4">
        <h2 className="text-[16px] font-semibold">Organisation &amp; Policy Configuration</h2>
        <div>
          <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
            Organisation Name
          </label>
          <input
            value={orgName}
            onChange={(e) => setOrgName(e.target.value)}
            className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px]"
          />
        </div>
        <div>
          <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
            Primary Domain
          </label>
          <input
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border font-mono text-[13px]"
          />
        </div>
        <div>
          <label className="block text-[12px] font-semibold text-eri-secondary mb-1">
            Evidence Retention (days)
          </label>
          <input
            type="number"
            value={retention}
            onChange={(e) => setRetention(Number(e.target.value))}
            className="w-full h-[40px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px]"
          />
        </div>
        <label className="flex items-center gap-2.5 text-[13px] cursor-pointer">
          <input
            type="checkbox"
            checked={requireApproval}
            onChange={(e) => setRequireApproval(e.target.checked)}
            className="w-4 h-4 accent-eri-blue"
          />
          <span>Require explicit human approval for containment &amp; destructive actions</span>
        </label>

        <div className="flex items-center gap-3 pt-2">
          <Button onClick={() => saveMutation.mutate()} disabled={saveMutation.isPending}>
            {saveMutation.isPending ? "Saving..." : "Save Settings"}
          </Button>
          {saved && <span className="text-[13px] text-[#86EFAC]">Settings saved.</span>}
        </div>
      </Card>
    </MainLayout>
  );
};
