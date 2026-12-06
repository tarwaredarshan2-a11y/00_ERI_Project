import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowLeft, Building2, CheckCircle2, Eye, EyeOff, ShieldCheck, UserPlus } from "lucide-react";
import { Button } from "../components/ui/Button";

interface PublicOrg {
  id: string;
  name: string;
  domain: string;
}

const EMAIL_REGEX = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

export const RequestAccess: React.FC = () => {
  const [requestType, setRequestType] = useState<"join_org" | "create_org">("join_org");
  const [orgs, setOrgs] = useState<PublicOrg[]>([]);
  const [organisationId, setOrganisationId] = useState("ORG-001");
  const [requestedOrgName, setRequestedOrgName] = useState("");
  const [requestedOrgDomain, setRequestedOrgDomain] = useState("");
  const [requestedOrgDescription, setRequestedOrgDescription] = useState("");
  const [intendedUse, setIntendedUse] = useState("");
  const [teamSize, setTeamSize] = useState("");
  const [department, setDepartment] = useState("Security Operations");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [justification, setJustification] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submittedReq, setSubmittedReq] = useState<{
    id: string;
    delivery_mode: string;
    dev_otp_preview?: string | null;
  } | null>(null);
  const [otpCode, setOtpCode] = useState("");
  const [otpVerifiedMsg, setOtpVerifiedMsg] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/auth/organisations")
      .then((res) => (res.ok ? res.json() : []))
      .then((data: PublicOrg[]) => {
        setOrgs(data);
        if (data.length > 0) {
          setOrganisationId(data[0].id);
        }
      })
      .catch(() => {});
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim().toLowerCase();
    if (!EMAIL_REGEX.test(trimmedEmail)) {
      setError("Please enter a valid work email address.");
      return;
    }
    if (fullName.trim().length < 2) {
      setError("Please enter your full name.");
      return;
    }
    if (password.length < 12) {
      setError("Password must be at least 12 characters.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/auth/request-access", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          request_type: requestType,
          organisation_id: requestType === "join_org" ? organisationId : null,
          requested_org_name: requestType === "create_org" ? requestedOrgName : null,
          requested_org_domain: requestType === "create_org" ? requestedOrgDomain : null,
          requested_org_description: requestType === "create_org" ? requestedOrgDescription : "",
          intended_use: requestType === "create_org" ? intendedUse : "",
          team_size: requestType === "create_org" && teamSize ? Number(teamSize) : null,
          department,
          full_name: fullName.trim(),
          email: trimmedEmail,
          password,
          justification,
        }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        const detail = Array.isArray(body.detail)
          ? body.detail[0]?.msg || "Request failed"
          : body.detail || "Request failed";
        throw new Error(detail);
      }
      const created = await res.json();
      setSubmittedReq({
        id: created.id,
        delivery_mode: created.delivery_mode,
        dev_otp_preview: created.dev_otp_preview,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit access request");
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!submittedReq) return;
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/auth/verify-otp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ request_id: submittedReq.id, otp_code: otpCode }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || "OTP verification failed");
      }
      const data = await res.json();
      setOtpVerifiedMsg(data.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "OTP verification failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-eri-bg text-eri-text">
      <div className="lg:w-[45%] bg-[#0B1220] border-b lg:border-b-0 lg:border-r border-eri-border p-8 lg:p-14 flex flex-col justify-between">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-[8px] bg-eri-blue flex items-center justify-center">
            <ShieldCheck className="w-6 h-6 text-white" />
          </div>
          <div>
            <div className="text-[18px] font-bold tracking-tight">ERI</div>
            <div className="text-[11px] font-semibold tracking-wider text-eri-muted uppercase">
              Evidence-Based Risk Intelligence
            </div>
          </div>
        </div>

        <div className="my-10 lg:my-0 space-y-5 max-w-md">
          <h2 className="text-[28px] font-bold leading-tight">
            Organisation &amp; Department Access Control
          </h2>
          <p className="text-[14px] text-eri-secondary leading-relaxed">
            ERI enforces strict organisation isolation. Request access to join an existing
            security department, or submit a request to provision a new organisation workspace.
          </p>
          <div className="p-4 rounded-[10px] bg-eri-card border border-eri-border text-[13px] text-eri-secondary space-y-2">
            <div className="font-semibold text-eri-text">How approval works</div>
            <ul className="list-disc pl-4 space-y-1">
              <li>Join requests are reviewed by your organisation&apos;s administrator.</li>
              <li>New organisation requests are reviewed by the platform owner after email verification.</li>
              <li>You can sign in as soon as your request is approved.</li>
            </ul>
          </div>
        </div>

        <Link
          to="/login"
          className="inline-flex items-center gap-2 text-[13px] font-semibold text-eri-blue-light hover:underline"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Sign in
        </Link>
      </div>

      <div className="lg:w-[55%] bg-eri-surface p-8 lg:p-14 flex items-center justify-center">
        <div className="w-full max-w-[460px] space-y-6">
          {otpVerifiedMsg ? (
            <div className="p-6 rounded-[10px] bg-eri-card border border-eri-border space-y-4">
              <div className="flex items-center gap-2.5 text-[#86EFAC]">
                <CheckCircle2 className="w-6 h-6" />
                <h1 className="text-[20px] font-bold text-eri-text">Email Verified</h1>
              </div>
              <p className="text-[14px] text-eri-secondary leading-relaxed">{otpVerifiedMsg}</p>
              <Link to="/login">
                <Button className="w-full h-[42px]">Return to Sign in</Button>
              </Link>
            </div>
          ) : submittedReq ? (
            <div className="p-6 rounded-[10px] bg-eri-card border border-eri-border space-y-4">
              <div className="flex items-center gap-2.5 text-eri-blue-light">
                <CheckCircle2 className="w-6 h-6" />
                <h1 className="text-[20px] font-bold text-eri-text">Verify Your Email (OTP)</h1>
              </div>
              <p className="text-[13px] text-eri-secondary leading-relaxed">
                Request <span className="font-mono text-eri-blue-light">{submittedReq.id}</span> created.
                {submittedReq.delivery_mode === "smtp"
                  ? " Enter the 6-digit verification code sent to your email."
                  : " SMTP is not configured in local dev mode — use the local preview code below to verify email ownership."}
              </p>
              {submittedReq.dev_otp_preview && (
                <div className="p-3 rounded bg-eri-surface border border-eri-border text-[12px] font-mono text-[#FCD34D]">
                  Local Dev OTP Preview: <span className="font-bold">{submittedReq.dev_otp_preview}</span>
                </div>
              )}
              <form onSubmit={handleVerifyOtp} className="space-y-3">
                <input
                  type="text"
                  required
                  maxLength={6}
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="Enter 6-digit code"
                  className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border font-mono text-[16px] tracking-widest text-eri-text"
                />
                {error && (
                  <div className="p-3 rounded-[6px] bg-[#451A1A] border border-[#EF4444]/40 text-[13px] text-[#FCA5A5]">
                    {error}
                  </div>
                )}
                <Button type="submit" disabled={loading} className="w-full h-[42px]">
                  {loading ? "Verifying..." : "Verify Email Code"}
                </Button>
              </form>
            </div>
          ) : (
            <>
              <div>
                <h1 className="text-[26px] font-bold text-eri-text">Request Workspace Access</h1>
                <p className="text-[14px] text-eri-secondary mt-1">
                  Join an existing organisation or register a new department workspace.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2 p-1 rounded-[8px] bg-eri-card border border-eri-border">
                <button
                  type="button"
                  onClick={() => setRequestType("join_org")}
                  className={`py-2 px-3 rounded-[6px] text-[13px] font-semibold flex items-center justify-center gap-1.5 transition ${
                    requestType === "join_org"
                      ? "bg-eri-blue text-white"
                      : "text-eri-secondary hover:text-eri-text"
                  }`}
                >
                  <UserPlus className="w-4 h-4" />
                  Join Organisation
                </button>
                <button
                  type="button"
                  onClick={() => setRequestType("create_org")}
                  className={`py-2 px-3 rounded-[6px] text-[13px] font-semibold flex items-center justify-center gap-1.5 transition ${
                    requestType === "create_org"
                      ? "bg-eri-blue text-white"
                      : "text-eri-secondary hover:text-eri-text"
                  }`}
                >
                  <Building2 className="w-4 h-4" />
                  New Organisation
                </button>
              </div>

              <form onSubmit={handleSubmit} className="space-y-4">
                {requestType === "join_org" ? (
                  <div>
                    <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                      Organisation
                    </label>
                    <select
                      value={organisationId}
                      onChange={(e) => setOrganisationId(e.target.value)}
                      disabled={orgs.length === 0}
                      className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                    >
                      {orgs.map((o) => (
                        <option key={o.id} value={o.id}>
                          {o.name} ({o.domain})
                        </option>
                      ))}
                    </select>
                    {orgs.length === 0 && (
                      <p className="mt-1 text-xs text-eri-muted">
                        No approved workspaces are available yet. Submit a new-organisation request instead.
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                        Organisation Name
                      </label>
                      <input
                        type="text"
                        required
                        value={requestedOrgName}
                        onChange={(e) => setRequestedOrgName(e.target.value)}
                        placeholder="e.g. FinServe Corp"
                        className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                      />
                    </div>
                    <div>
                      <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                        Organisation Domain
                      </label>
                      <input
                        type="text"
                        required
                        value={requestedOrgDomain}
                        onChange={(e) => setRequestedOrgDomain(e.target.value)}
                        placeholder="e.g. finserve.com"
                        className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                      />
                    </div>
                    </div>
                    <div>
                      <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                        Organisation description
                      </label>
                      <textarea
                        rows={2}
                        value={requestedOrgDescription}
                        onChange={(e) => setRequestedOrgDescription(e.target.value)}
                        placeholder="What organisation or team is requesting a workspace?"
                        className="w-full p-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                          Intended use
                        </label>
                        <input
                          type="text"
                          value={intendedUse}
                          onChange={(e) => setIntendedUse(e.target.value)}
                          placeholder="e.g. supervised internal security monitoring"
                          className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                        />
                      </div>
                      <div>
                        <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                          Team size
                        </label>
                        <input
                          type="number"
                          min={1}
                          max={10000}
                          value={teamSize}
                          onChange={(e) => setTeamSize(e.target.value)}
                          placeholder="Approximate number of users"
                          className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                        />
                      </div>
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                      Department
                    </label>
                    <input
                      type="text"
                      required
                      value={department}
                      onChange={(e) => setDepartment(e.target.value)}
                      placeholder="e.g. Security Operations"
                      className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                    />
                  </div>
                  <div>
                    <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                      Full Name
                    </label>
                    <input
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Your full name"
                      className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                    Work Email Address
                  </label>
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="name@company.com"
                    className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                  />
                </div>

                <div>
                  <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                    Password (min 12 characters)
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? "text" : "password"}
                      required
                      minLength={12}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Create a strong password"
                      className="w-full h-[42px] pl-3 pr-11 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1.5 rounded text-eri-secondary hover:text-eri-text focus:outline-none"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div>
                  <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                    Justification (optional)
                  </label>
                  <input
                    type="text"
                    value={justification}
                    onChange={(e) => setJustification(e.target.value)}
                    placeholder="Role or reason for workspace access"
                    className="w-full h-[42px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text focus:outline-none focus:border-eri-blue"
                  />
                </div>

                {error && (
                  <div className="p-3 rounded-[6px] bg-[#451A1A] border border-[#EF4444]/40 text-[13px] text-[#FCA5A5]">
                    {error}
                  </div>
                )}

                <Button
                  type="submit"
                  disabled={loading || (requestType === "join_org" && orgs.length === 0)}
                  className="w-full h-[44px]"
                >
                  {loading ? "Submitting Request..." : "Submit Access Request"}
                </Button>
              </form>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
