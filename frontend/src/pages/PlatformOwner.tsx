import React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, MailCheck, RefreshCw, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { MainLayout } from "../components/layout/MainLayout";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { StatusBadge } from "../components/ui/Badge";
import { apiFetch, formatUtcTimestamp } from "../services/api";

interface OrganisationItem {
  id: string;
  name: string;
  domain: string;
  member_count: number;
  created_at: string;
}

interface OrganisationRequest {
  id: string;
  full_name: string;
  email: string;
  requested_org_name: string | null;
  requested_org_domain: string | null;
  requested_org_description: string;
  intended_use: string;
  team_size: number | null;
  department: string;
  justification: string;
  status: string;
  email_verified: boolean;
  owner_notification_status: string;
  owner_notification_error: string;
  applicant_notification_status: string;
  applicant_notification_error: string;
  review_reason: string;
  created_at: string;
}

interface OwnerAuditEntry {
  audit_id: string;
  actor: string;
  event_type: string;
  details: string;
  timestamp: string;
}

interface GmailAccount {
  account_id: string;
  email: string;
  status: string;
  last_polled_at: string | null;
  last_error: string;
  permission_status: string;
  last_message_id: string;
  messages_processed_total: number;
  created_at: string;
}

interface GmailStatus {
  configured: boolean;
  redirect_uri: string;
  poll_interval_seconds: number;
  accounts: GmailAccount[];
}

export const PlatformOwner: React.FC = () => {
  const queryClient = useQueryClient();
  const requests = useQuery({
    queryKey: ["platform-owner-requests"],
    queryFn: () => apiFetch<OrganisationRequest[]>("/api/auth/access-requests"),
    refetchInterval: 30_000,
  });
  const organisations = useQuery({
    queryKey: ["platform-organisations"],
    queryFn: () => apiFetch<OrganisationItem[]>("/api/auth/platform/organisations"),
  });
  const auditLogs = useQuery({
    queryKey: ["platform-owner-audit"],
    queryFn: () => apiFetch<OwnerAuditEntry[]>("/api/auth/platform/audit-logs"),
  });
  const gmail = useQuery({
    queryKey: ["gmail-status"],
    queryFn: () => apiFetch<GmailStatus>("/api/integrations/gmail/status"),
    refetchInterval: 30_000,
  });

  const decision = useMutation({
    mutationFn: ({ requestId, approve, reason }: { requestId: string; approve: boolean; reason?: string }) =>
      apiFetch(`/api/auth/access-requests/${requestId}/decision`, {
        method: "POST",
        body: JSON.stringify({ decision: approve ? "approve" : "reject", role: "admin", reason: reason || "" }),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["platform-owner-requests"] });
      queryClient.invalidateQueries({ queryKey: ["platform-organisations"] });
    },
  });
  const connectGmail = useMutation({
    mutationFn: () =>
      apiFetch<{ authorization_url: string }>("/api/integrations/gmail/oauth/start", {
        method: "POST",
      }),
    onSuccess: ({ authorization_url }) => window.location.assign(authorization_url),
  });
  const pollGmail = useMutation({
    mutationFn: () => apiFetch("/api/integrations/gmail/poll", { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["gmail-status"] }),
  });
  const disconnectGmail = useMutation({
    mutationFn: (accountId: string) =>
      apiFetch(`/api/integrations/gmail/${accountId}/disconnect`, { method: "POST" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["gmail-status"] }),
  });

  return (
    <MainLayout
      title="Platform Owner"
      subtitle="Approve tenant onboarding and manage the isolated owner Gmail source."
    >
      <div className="space-y-5">
        <Card className="space-y-3">
          <div className="flex items-start gap-3">
            <ShieldCheck className="w-5 h-5 text-eri-blue-light mt-0.5" />
            <div>
              <h2 className="text-[16px] font-semibold">Owner boundary</h2>
              <p className="text-[12px] text-eri-secondary">
                Platform administration is isolated from tenant investigation data. A connected
                owner mailbox is stored only in the platform-owner workspace.
              </p>
            </div>
          </div>
          {requests.isError && <p className="text-sm text-red-300">Could not load organisation requests.</p>}
        </Card>

        <Card className="space-y-4">
          <div className="flex items-center gap-2">
            <Building2 className="w-4 h-4 text-eri-blue-light" />
            <h2 className="text-[16px] font-semibold">New organisation requests</h2>
          </div>
          {requests.isLoading ? (
            <p className="text-sm text-eri-muted">Loading requests…</p>
          ) : requests.data?.length ? (
            <div className="space-y-3">
              {requests.data.map((request) => (
                <div key={request.id} className="rounded-lg border border-eri-border bg-eri-surface p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold">{request.requested_org_name || "Organisation request"}</div>
                      <div className="text-xs text-eri-muted">
                        {request.full_name} · {request.email} · {request.requested_org_domain}
                      </div>
                    </div>
                    <StatusBadge status={request.status} />
                  </div>
                  <div className="text-xs text-eri-secondary space-y-1">
                    <p>{request.requested_org_description || request.justification || "No description supplied."}</p>
                    <p>Purpose: {request.intended_use || "Not supplied"} · Team size: {request.team_size ?? "Not supplied"}</p>
                    <p>Department: {request.department} · Email verified: {request.email_verified ? "Yes" : "No"}</p>
                    <p>Owner email notification: {request.owner_notification_status}</p>
                    {request.owner_notification_error && <p className="text-amber-300">{request.owner_notification_error}</p>}
                    <p>Applicant decision notification: {request.applicant_notification_status}</p>
                    {request.applicant_notification_error && <p className="text-amber-300">{request.applicant_notification_error}</p>}
                    {request.review_reason && <p>Review reason: {request.review_reason}</p>}
                    <p>Submitted: {formatUtcTimestamp(request.created_at)}</p>
                  </div>
                  {request.status === "pending_approval" || request.status === "pending" ? (
                    <div className="flex gap-2">
                      <Button
                        disabled={!request.email_verified || decision.isPending}
                        onClick={() => decision.mutate({ requestId: request.id, approve: true })}
                      >
                        Approve as tenant admin
                      </Button>
                      <Button
                        variant="secondary"
                        disabled={decision.isPending}
                        onClick={() => {
                          const reason = window.prompt("Why is this organisation request being rejected?");
                          if (reason?.trim()) decision.mutate({ requestId: request.id, approve: false, reason });
                        }}
                      >
                        Reject
                      </Button>
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-eri-muted">No organisation requests are waiting for review.</p>
          )}
          {decision.isError && <p className="text-sm text-red-300">Could not update the request. Refresh and retry.</p>}
        </Card>

        <Card className="space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <MailCheck className="w-4 h-4 text-eri-blue-light" />
              <h2 className="text-[16px] font-semibold">Read-only Gmail</h2>
            </div>
            <div className="flex gap-2">
              <Button
                variant="secondary"
                disabled={!gmail.data?.accounts.some((account) => account.status === "connected") || pollGmail.isPending}
                onClick={() => pollGmail.mutate()}
              >
                <RefreshCw className="w-4 h-4 mr-1" /> Poll now
              </Button>
              <Button disabled={!gmail.data?.configured || connectGmail.isPending} onClick={() => connectGmail.mutate()}>
                Connect Gmail
              </Button>
            </div>
          </div>
          <p className="text-xs text-eri-secondary">
            OAuth requests only <code>gmail.readonly</code>. ERI stores tokens encrypted at rest,
            records a Gmail history cursor at consent, and processes newly added messages without
            marking them read, deleting, or moving them. Mail is not shared with tenant workspaces.
          </p>
          {gmail.isError && <p className="text-sm text-red-300">Could not load Gmail integration status.</p>}
          {!gmail.data?.configured && (
            <p className="text-xs text-amber-300">
              Configure Google OAuth client credentials, the exact redirect URI, and a Fernet
              encryption key before connecting. See the Gmail setup guide in the README.
            </p>
          )}
          {gmail.data?.accounts.length ? (
            <div className="space-y-2">
              {gmail.data.accounts.map((account) => (
                <div key={account.account_id} className="rounded-lg border border-eri-border bg-eri-surface p-3">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="text-sm font-semibold">{account.email}</div>
                      <div className="text-xs text-eri-muted">
                        Last poll: {account.last_polled_at ? formatUtcTimestamp(account.last_polled_at) : "Not polled"}
                      </div>
                      <div className="text-xs text-eri-muted">
                        Permission: {account.permission_status} · Processed: {account.messages_processed_total}
                        {account.last_message_id ? ` · Last message: ${account.last_message_id}` : ""}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={account.status} />
                      <Button
                        variant="secondary"
                        disabled={disconnectGmail.isPending}
                        onClick={() => disconnectGmail.mutate(account.account_id)}
                      >
                        Revoke &amp; disconnect
                      </Button>
                    </div>
                  </div>
                  {account.last_error && <p className="mt-2 text-xs text-amber-300">{account.last_error}</p>}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-eri-muted">No Gmail mailbox is connected.</p>
          )}
          {connectGmail.isError && <p className="text-sm text-red-300">Could not start Google OAuth.</p>}
          {pollGmail.isError && <p className="text-sm text-red-300">Gmail polling failed; check the account error status.</p>}
          {disconnectGmail.isError && <p className="text-sm text-red-300">Google revocation failed. The account remains connected.</p>}
        </Card>

        <Card className="space-y-3">
          <div className="flex items-center gap-2">
            <Building2 className="w-4 h-4 text-eri-blue-light" />
            <h2 className="text-[16px] font-semibold">Tenant workspaces</h2>
          </div>
          {organisations.isError && <p className="text-sm text-red-300">Could not load workspace inventory.</p>}
          {organisations.data?.length ? (
            <div className="grid gap-2 md:grid-cols-2">
              {organisations.data.map((org) => (
                <div key={org.id} className="rounded-lg border border-eri-border bg-eri-surface p-3">
                  <div className="font-semibold">{org.name}</div>
                  <div className="text-xs text-eri-muted">{org.domain} · {org.member_count} member(s)</div>
                  <div className="text-[11px] font-mono text-eri-muted">{org.id}</div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-eri-muted">No tenant workspaces have been approved.</p>
          )}
        </Card>

        <Card className="space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-eri-blue-light" />
            <h2 className="text-[16px] font-semibold">Owner audit log</h2>
          </div>
          {auditLogs.isError && <p className="text-sm text-red-300">Could not load owner audit history.</p>}
          {auditLogs.data?.length ? (
            <div className="space-y-2">
              {auditLogs.data.map((entry) => (
                <div key={entry.audit_id} className="rounded border border-eri-border bg-eri-surface p-3">
                  <div className="flex flex-wrap justify-between gap-2 text-xs">
                    <span className="font-semibold">{entry.event_type} · {entry.actor}</span>
                    <span className="text-eri-muted">{formatUtcTimestamp(entry.timestamp)}</span>
                  </div>
                  <p className="mt-1 text-xs text-eri-secondary">{entry.details}</p>
                </div>
              ))}
            </div>
          ) : !auditLogs.isLoading ? (
            <p className="text-sm text-eri-muted">No owner audit events have been recorded.</p>
          ) : null}
        </Card>

        <p className="text-xs text-eri-muted">
          <Link to="/integrations" className="text-eri-blue-light hover:underline">View tenant data-source health</Link>
        </p>
      </div>
    </MainLayout>
  );
};
