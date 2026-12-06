import React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Mail, Plug, RefreshCw } from "lucide-react";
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

interface GmailAccount {
  account_id: string;
  email: string;
  status: string;
  last_polled_at: string | null;
  last_error: string;
  permission_status: string;
  messages_processed_total: number;
}

interface GmailStatus {
  configured: boolean;
  redirect_uri: string;
  poll_interval_seconds: number;
  accounts: GmailAccount[];
}

export const Integrations: React.FC = () => {
  const queryClient = useQueryClient();
  const { data: integrations = [] } = useQuery({
    queryKey: ["integrations"],
    queryFn: () => apiFetch<IntegrationItem[]>("/api/integrations"),
  });
  const { data: sourcesHealth = [] } = useQuery({
    queryKey: ["sources-health"],
    queryFn: () => apiFetch<SourceHealthItem[]>("/api/sources/health"),
  });
  const gmail = useQuery({
    queryKey: ["gmail-status"],
    queryFn: () => apiFetch<GmailStatus>("/api/integrations/gmail/status"),
    retry: false,
  });

  const connectGmail = useMutation({
    mutationFn: () =>
      apiFetch<{ authorization_url: string }>("/api/integrations/gmail/oauth/start", {
        method: "POST",
      }),
    onSuccess: (data) => {
      window.location.assign(data.authorization_url);
    },
  });
  const pollGmail = useMutation({
    mutationFn: () => apiFetch("/api/integrations/gmail/poll", { method: "POST" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["gmail-status"] });
      queryClient.invalidateQueries({ queryKey: ["sources-health"] });
    },
  });
  const disconnectGmail = useMutation({
    mutationFn: (accountId: string) =>
      apiFetch(`/api/integrations/gmail/${accountId}/disconnect`, { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["gmail-status"] }),
  });

  return (
    <MainLayout
      title="Integrations & Data Source Health"
      subtitle="Collector health is separate from recorded samples and unconfigured provider integrations."
    >
      <div className="space-y-6">
        <Card className="space-y-3">
          <div>
            <h2 className="text-[16px] font-semibold text-eri-text">Live Data Source Health</h2>
            <p className="text-[12px] text-eri-muted">Runtime source state and collection scope</p>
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

        <Card className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Mail className="w-4 h-4 text-eri-blue" />
              <div>
                <h2 className="text-[16px] font-semibold text-eri-text">Read-Only Gmail OAuth Monitoring</h2>
                <p className="text-[12px] text-eri-muted">
                  Connect your own authorised Gmail mailbox (isolated to your account and organisation).
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                disabled={!gmail.data?.accounts.some((a) => a.status === "connected") || pollGmail.isPending}
                onClick={() => pollGmail.mutate()}
              >
                <RefreshCw className="w-4 h-4 mr-1.5" />
                Poll Now
              </Button>
              <Button
                disabled={!gmail.data?.configured || connectGmail.isPending}
                onClick={() => connectGmail.mutate()}
              >
                Connect Gmail
              </Button>
            </div>
          </div>
          {!gmail.data?.configured && (
            <p className="text-xs text-amber-300">
              Google OAuth is not configured on this server yet. Set <code>GOOGLE_CLIENT_ID</code>,{" "}
              <code>GOOGLE_CLIENT_SECRET</code>, and <code>GMAIL_TOKEN_ENCRYPTION_KEY</code> in <code>.env</code>.
            </p>
          )}
          {gmail.data?.accounts.length ? (
            <div className="space-y-2">
              {gmail.data.accounts.map((account) => (
                <div
                  key={account.account_id}
                  className="p-3 rounded-[8px] bg-eri-surface border border-eri-border flex flex-wrap items-center justify-between gap-3"
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-eri-text">{account.email}</span>
                      <StatusBadge status={account.status} />
                    </div>
                    <div className="text-xs text-eri-muted">
                      Processed: {account.messages_processed_total} · Last polled:{" "}
                      {account.last_polled_at ? formatUtcTimestamp(account.last_polled_at) : "Never"}
                    </div>
                    {account.last_error && <div className="text-xs text-red-300">{account.last_error}</div>}
                  </div>
                  {account.status === "connected" && (
                    <Button
                      variant="secondary"
                      disabled={disconnectGmail.isPending}
                      onClick={() => disconnectGmail.mutate(account.account_id)}
                    >
                      Disconnect
                    </Button>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-eri-muted">No Gmail mailbox connected for your user in this organisation.</p>
          )}
        </Card>

        <div>
          <div className="text-[11px] font-semibold uppercase tracking-wider text-[#FCD34D] mb-2">
            Provider integration records
          </div>
          <p className="text-xs text-eri-muted mb-3">
            These records do not connect a provider. Status changes require an implemented provider adapter.
          </p>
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

            {item.status === "recorded_demo" && (
              <div className="text-xs text-amber-300">
                Recorded demonstration metadata only; no live data is ingested by this connector.
              </div>
            )}
          </Card>
        ))}
          </div>
        </div>
      </div>
    </MainLayout>
  );
};
