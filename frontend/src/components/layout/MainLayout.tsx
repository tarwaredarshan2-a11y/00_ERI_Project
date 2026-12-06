import React, { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../../services/api";
import type { OverviewData, User } from "../../types/eri";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";

interface MainLayoutProps {
  title: string;
  subtitle: string;
  children: React.ReactNode;
}

export const MainLayout: React.FC<MainLayoutProps> = ({ title, subtitle, children }) => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">(() =>
    document.documentElement.classList.contains("light") ? "light" : "dark"
  );

  useEffect(() => {
    document.documentElement.classList.remove("dark", "light");
    document.documentElement.classList.add(theme);
  }, [theme]);

  const { data: user } = useQuery({
    queryKey: ["me"],
    queryFn: () => apiFetch<User>("/api/auth/me"),
    retry: false,
  });

  const { data: overview } = useQuery({
    queryKey: ["overview", "7d"],
    queryFn: () => apiFetch<OverviewData>("/api/overview?window=7d"),
    refetchInterval: 30_000,
  });

  return (
    <div className="min-h-screen flex bg-eri-bg text-eri-text">
      <Sidebar
        collapsed={collapsed}
        onToggle={() => setCollapsed((c) => !c)}
        openIncidentsCount={overview?.kpis.open_incidents ?? 0}
        mobileOpen={mobileOpen}
        onMobileClose={() => setMobileOpen(false)}
        isPlatformOwner={user?.role === "platform_owner"}
      />
      <div className="flex-1 flex flex-col min-w-0">
        <Topbar
          title={title}
          subtitle={subtitle}
          user={user ?? null}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          onOpenMobileNav={() => setMobileOpen(true)}
        />
        <main className="flex-1 eri-main-backdrop p-5 lg:p-7 overflow-y-auto">
          <div className="max-w-[1440px] mx-auto space-y-5 eri-animate-in">{children}</div>
        </main>
      </div>
    </div>
  );
};
