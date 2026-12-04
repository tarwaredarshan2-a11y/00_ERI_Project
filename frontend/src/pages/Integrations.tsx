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

export const Integrations: React.FC = () => {
  const qc = useQueryClient();
  const { data: integrations = [] } = useQuery({
    queryKey: ["integrations"],
    queryFn: () => apiFetch<IntegrationItem[]>("/api/integrations"),
  });

  const toggleMutation = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/api/integrations/${id}/toggle`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["integrations"] }),
  });

  return (
    <MainLayout
      title="Integrations"
      subtitle="Configure connected email, network, endpoint and threat intelligence sources."
    >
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
    </MainLayout>
  );
};
