import React from "react";
import { Building2, LogOut, Menu, Moon, Search, Sun } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { clearToken } from "../../services/api";
import type { User } from "../../types/eri";

interface TopbarProps {
  title: string;
  subtitle: string;
  user: User | null;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  onOpenMobileNav: () => void;
}

export const Topbar: React.FC<TopbarProps> = ({
  title,
  subtitle,
  user,
  theme,
  onToggleTheme,
  onOpenMobileNav,
}) => {
  const navigate = useNavigate();

  const handleLogout = () => {
    clearToken();
    navigate("/login");
  };

  return (
    <header className="h-[64px] px-5 lg:px-7 bg-eri-sidebar border-b border-eri-border flex items-center justify-between shrink-0">
      <div className="flex items-center gap-3 min-w-0">
        <button
          onClick={onOpenMobileNav}
          aria-label="Open navigation menu"
          className="lg:hidden p-2 rounded text-eri-secondary hover:bg-eri-card"
        >
          <Menu className="w-5 h-5" />
        </button>
        <div className="min-w-0">
          <h1 className="text-[18px] lg:text-[20px] font-bold text-eri-text leading-tight truncate">
            {title}
          </h1>
          <p className="text-[12px] text-eri-secondary truncate">{subtitle}</p>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <button
          onClick={() => navigate("/incidents")}
          aria-label="Search incidents"
          title="Search incidents"
          className="p-2 rounded-[6px] text-eri-secondary hover:text-eri-text hover:bg-eri-card border border-transparent hover:border-eri-border"
        >
          <Search className="w-4 h-4" />
        </button>

        <button
          onClick={onToggleTheme}
          aria-label="Toggle dark or light theme"
          title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
          className="p-2 rounded-[6px] text-eri-secondary hover:text-eri-text hover:bg-eri-card border border-transparent hover:border-eri-border"
        >
          {theme === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>

        <div className="hidden md:flex items-center gap-1.5 px-2.5 h-[34px] rounded-[6px] bg-eri-card border border-eri-border text-[12px] text-eri-secondary">
          <Building2 className="w-3.5 h-3.5 text-eri-blue" />
          <span>Acme SME Holdings</span>
        </div>

        <div className="flex items-center gap-2 pl-2 border-l border-eri-border">
          <div className="hidden sm:block text-right">
            <div className="text-[13px] font-semibold text-eri-text leading-tight">
              {user?.full_name || "Security Admin"}
            </div>
            <div className="text-[11px] text-eri-muted uppercase">{user?.role || "admin"}</div>
          </div>
          <button
            onClick={handleLogout}
            aria-label="Sign out"
            title="Sign out"
            className="p-2 rounded-[6px] text-eri-secondary hover:text-[#FCA5A5] hover:bg-[#451A1A]/40"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </header>
  );
};
