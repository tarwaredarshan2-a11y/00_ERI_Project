const TOKEN_KEY = "eri_access_token";

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(init.body instanceof FormData) && !headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(path, { ...init, headers });
  if (res.status === 401) {
    clearToken();
    if (!window.location.pathname.startsWith("/login")) {
      window.location.href = "/login";
    }
    throw new Error("Unauthorized");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  return res.json() as Promise<T>;
}

export const AGENT_META: Record<
  string,
  { label: string; short: string; color: string; bg: string }
> = {
  email_security: {
    label: "Email Security",
    short: "Email",
    color: "#60A5FA",
    bg: "rgba(96, 165, 250, 0.12)",
  },
  file_security: {
    label: "File Security",
    short: "File",
    color: "#34D399",
    bg: "rgba(52, 211, 153, 0.12)",
  },
  network_security: {
    label: "Network Security",
    short: "Network",
    color: "#FBBF24",
    bg: "rgba(251, 191, 36, 0.12)",
  },
  log_analysis: {
    label: "Log Analysis",
    short: "Log",
    color: "#C4B5FD",
    bg: "rgba(196, 181, 253, 0.12)",
  },
};

export function formatUtcTimestamp(iso: string): string {
  try {
    const trimmed = iso.trim();
    const hasZone = /([zZ]|[+-]\d{2}:\d{2})$/.test(trimmed);
    const normalized = hasZone ? trimmed : `${trimmed.replace(" ", "T")}Z`;
    const d = new Date(normalized);
    if (Number.isNaN(d.getTime())) {
      return iso;
    }
    return `${d.toLocaleString("en-IN", {
      timeZone: "Asia/Kolkata",
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: true,
    })} IST`;
  } catch {
    return iso;
  }
}
