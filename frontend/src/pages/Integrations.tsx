import React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plug } from "lucide-react";
import { MainLayout } from "../components/layout/MainLayout";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { StatusBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";

interface IntegrationItem {
  id: string;
  name: string;
  category: string;
  status: string;
  last_sync: string | null;
  permissions: string[];
}

interface SourceHealthItem {
  id: string;
  name: string;
  status: string;
  mode: string;
  details: string;
}

export const Integrations: React.FC = () => {
  const qc = useQueryClient();
  const { data: integrations = [] } = useQuery({
    queryKey: ["integrations"],
    queryFn: () => apiFetch<IntegrationItem[]>("/api/integrations"),
  });
  const { data: sourcesHealth = [] } = useQuery({
    queryKey: ["sources-health"],
    queryFn: () => apiFetch<SourceHealthItem[]>("/api/sources/health"),
  });

  const toggleMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/integrations/${id}/toggle`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["integrations"] }),
  });

  return (
    <MainLayout
      title="Integrations & Data Source Health"
      subtitle="Live telemetry source health checks and configured integration connectors."
    >
      <div className="space-y-6">
        <Card className="space-y-3">
          <div>
            <h2 className="text-[16px] font-semibold text-eri-text">Live Data Source Health</h2>
            <p className="text-[12px] text-eri-muted">Actual runtime ingestion & telemetry readiness</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {sourcesHealth.map((s) => (
              <div key={s.id} className="p-3 rounded-[8px] bg-eri-surface border border-eri-border space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-eri-text">{s.name}</span>
                  <StatusBadge status={s.status} />
                </div>
                <div className="text-[11px] font-mono text-eri-muted">{s.mode}</div>
                <div className="text-[12px] text-eri-secondary">{s.details}</div>
              </div>
            ))}
          </div>
        </Card>

        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#FCD34D] mb-2">
            DEMO DATA — Simulated Enterprise Connector Toggles
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        {integrations.map((item) => (
          <Card key={item.id} className="flex flex-col justify-between space-y-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Plug className="w-4 h-4 text-eri-blue" />
                  <h2 className="text-[16px] font-semibold">{item.name}</h2>
                </div>
                <StatusBadge status={item.status} />
              </div>
              <div className="text-[12px] text-eri-muted uppercase">{item.category}</div>
              <div className="text-[12px] text-eri-secondary">
                Last sync: {item.last_sync ? formatUtcTimestamp(item.last_sync) : "Never"}
              </div>
              <div className="flex flex-wrap gap-1 pt-1">
                {item.permissions.map((p) => (
                  <span
                    key={p}
                    className="font-mono text-[11px] px-2 py-0.5 rounded bg-eri-surface border border-eri-border text-eri-secondary"
                  >
                    {p}
                  </span>
                ))}
              </div>
            </div>

            <Button
              variant={item.status === "connected" ? "secondary" : "primary"}
              onClick={() => toggleMutation.mutate(item.id)}
            >
              {item.status === "connected" ? "Disconnect" : "Configure & Connect"}
            </Button>
          </Card>
        ))}
          </div>
        </div>
      </div>
    </MainLayout>
  );
};
