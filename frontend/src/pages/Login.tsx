import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Eye, EyeOff, Lock, ShieldCheck, UserPlus } from "lucide-react";
import { setToken } from "../services/api";
import { Button } from "../components/ui/Button";

const EMAIL_REGEX = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

export const Login: React.FC = () => {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedEmail = email.trim().toLowerCase();
    if (!EMAIL_REGEX.test(trimmedEmail)) {
      setError("Please enter a valid work email address (e.g. analyst@company.com).");
      return;
    }
    if (!password) {
      setError("Please enter your password.");
      return;
    }

    setLoading(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: trimmedEmail, password }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        const detail = Array.isArray(body.detail)
          ? body.detail[0]?.msg || "Authentication failed"
          : body.detail || "Authentication failed";
        throw new Error(detail);
      }
      const data = await res.json();
      setToken(data.access_token);
      navigate("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-eri-bg text-eri-text">
      {/* Left 55% Navy Identity Panel */}
      <div className="lg:w-[55%] bg-[#0B1220] border-b lg:border-b-0 lg:border-r border-eri-border p-8 lg:p-14 flex flex-col justify-between">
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

        <div className="my-10 lg:my-0 max-w-xl space-y-6">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded bg-eri-card border border-eri-border text-[11px] font-semibold uppercase tracking-wider text-[#86EFAC]">
            <span className="w-2 h-2 rounded-full bg-[#22C55E]" />
            System Active · Four Specialist Agents
          </div>
          <h2 className="text-[28px] lg:text-[32px] font-bold leading-tight text-eri-text">
            Unified security visibility. Evidence-based decisions.
          </h2>
          <p className="text-[14px] text-eri-secondary leading-relaxed">
            ERI connects findings across Email Security, File Security, Network Security, and
            Endpoint Log Analysis into correlated, traceable incident investigations.
          </p>

          <div className="grid grid-cols-2 gap-4 pt-2">
            <div className="p-4 rounded-[10px] bg-eri-card border border-eri-border">
              <div className="text-[12px] text-eri-secondary">Specialist Coverage</div>
              <div className="text-[22px] font-bold mt-1">4 Domains</div>
              <div className="text-[12px] text-eri-muted mt-1">Email · File · Network · Log</div>
            </div>
            <div className="p-4 rounded-[10px] bg-eri-card border border-eri-border">
              <div className="text-[12px] text-eri-secondary">Investigation Model</div>
              <div className="text-[22px] font-bold mt-1">Evidence-First</div>
              <div className="text-[12px] text-eri-muted mt-1">Human-in-the-loop approval</div>
            </div>
          </div>
        </div>

        <div className="text-[12px] text-eri-muted">
          Secure access to your organisation&apos;s intelligence workspace.
        </div>
      </div>

      {/* Right 45% Login Form Panel */}
      <div className="lg:w-[45%] bg-eri-surface p-8 lg:p-14 flex items-center justify-center">
        <div className="w-full max-w-[380px] space-y-6">
          <div>
            <h1 className="text-[28px] font-bold leading-[36px] text-eri-text">Welcome back</h1>
            <p className="text-[14px] text-eri-secondary mt-1">
              Sign in to your ERI security workspace.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                Email address
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Enter your work email"
                className="w-full h-[44px] px-3 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text placeholder:text-eri-muted focus:outline-none focus:border-eri-blue"
              />
            </div>

            <div>
              <label className="block text-[12px] font-semibold text-eri-secondary mb-1.5">
                Password
              </label>
              <div className="relative">
                <input
                  type={showPassword ? "text" : "password"}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full h-[44px] pl-3 pr-11 rounded-[6px] bg-eri-input border border-eri-border text-[14px] text-eri-text placeholder:text-eri-muted focus:outline-none focus:border-eri-blue"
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

            {error && (
              <div className="p-3 rounded-[6px] bg-[#451A1A] border border-[#EF4444]/40 text-[13px] text-[#FCA5A5]">
                {error}
              </div>
            )}

            <Button type="submit" disabled={loading} className="w-full h-[44px]">
              <Lock className="w-4 h-4" />
              {loading ? "Signing in..." : "Sign in"}
            </Button>
          </form>

          <div className="pt-2 border-t border-eri-border flex items-center justify-between text-[13px]">
            <span className="text-eri-secondary">New department or analyst?</span>
            <Link
              to="/request-access"
              className="inline-flex items-center gap-1.5 font-semibold text-eri-blue-light hover:underline"
            >
              <UserPlus className="w-4 h-4" />
              Request Access
            </Link>
          </div>

          <div className="p-3.5 rounded-[8px] bg-eri-card border border-eri-border text-[12px] text-eri-secondary space-y-1">
            <div className="font-semibold text-eri-text">No default login</div>
            <div>
              Use the platform-owner email and password configured in the project&apos;s root .env file.
              Restart the backend after changing them.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
