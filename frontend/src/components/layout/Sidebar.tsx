import React from "react";
import { NavLink } from "react-router-dom";
import {
  BarChart3,
  Building,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileSearch,
  Globe,
  LayoutDashboard,
  Mail,
  Network,
  Plug,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Users,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

interface SidebarProps {
  collapsed: boolean;
  onToggle: () => void;
  openIncidentsCount?: number;
  mobileOpen?: boolean;
  onMobileClose?: () => void;
  isPlatformOwner?: boolean;
}

const NAV_GROUPS: {
  label: string;
  platformOnly?: boolean;
  items: { to: string; label: string; icon: LucideIcon; color?: string; showBadge?: boolean }[];
}[] = [
  {
    label: "OVERVIEW",
    items: [
      { to: "/", label: "Dashboard", icon: LayoutDashboard, showBadge: false },
      { to: "/investigations", label: "Investigations", icon: ShieldCheck, showBadge: false },
      { to: "/incidents", label: "Incidents", icon: ShieldAlert, showBadge: true },
    ],
  },
  {
    label: "INTELLIGENCE",
    items: [
      { to: "/agents/email", label: "Email Agent", icon: Mail, color: "#38BDF8" },
      { to: "/agents/file", label: "File Agent", icon: FileSearch, color: "#22C55E" },
      { to: "/agents/network", label: "Network Agent", icon: Globe, color: "#EAB308" },
      { to: "/agents/log", label: "Log Agent", icon: Terminal, color: "#A78BFA" },
    ],
  },
  {
    label: "COORDINATION",
    items: [
      { to: "/agent-network", label: "Agent Network", icon: Cpu },
      { to: "/correlations", label: "Correlations", icon: Network },
    ],
  },
  {
    label: "MANAGEMENT",
    items: [
      { to: "/integrations", label: "Data Sources", icon: Plug },
      { to: "/users-devices", label: "Devices", icon: Users },
      { to: "/reports", label: "Audit Logs & Reports", icon: BarChart3 },
      { to: "/agents/manage", label: "Collectors & Agents", icon: Cpu },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
  {
    label: "PLATFORM",
    platformOnly: true,
    items: [{ to: "/platform-owner", label: "Owner Console", icon: Building }],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({
  collapsed,
  onToggle,
  openIncidentsCount = 0,
  mobileOpen = false,
  onMobileClose,
  isPlatformOwner = false,
}) => {
  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={onMobileClose}
        />
      )}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 flex flex-col bg-eri-sidebar border-r border-eri-border transition-all duration-150 shrink-0 ${
          collapsed ? "w-[72px]" : "w-[248px]"
        } ${mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
        <div className="h-[64px] px-4 flex items-center justify-between border-b border-eri-border">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="w-9 h-9 rounded-[8px] bg-eri-blue flex items-center justify-center shrink-0">
              <ShieldCheck className="w-5 h-5 text-white" />
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="text-[15px] font-bold tracking-tight text-eri-text leading-tight">
                  ERI
                </div>
                <div className="text-[10px] font-semibold tracking-wider text-eri-muted uppercase truncate">
                  Security Intelligence
                </div>
              </div>
            )}
          </div>
          <button
            onClick={onToggle}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="hidden lg:inline-flex p-1.5 rounded text-eri-secondary hover:text-eri-text hover:bg-eri-card"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.filter((group) => !group.platformOnly || isPlatformOwner).map((group) => (
            <div key={group.label}>
              {!collapsed && (
                <div className="px-2.5 mb-1.5 text-[11px] font-semibold tracking-wider text-eri-muted uppercase">
                  {group.label}
                </div>
              )}
              <div className="space-y-1">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === "/"}
                      onClick={onMobileClose}
                      className={({ isActive }) =>
                        `flex items-center justify-between h-[40px] px-2.5 rounded-[6px] text-[14px] font-medium transition-colors ${
                          isActive
                            ? "bg-eri-blue text-white"
                            : "text-eri-secondary hover:bg-eri-card hover:text-eri-text"
                        }`
                      }
                    >
                      {({ isActive }) => (
                        <>
                          <span className="flex items-center gap-2.5 min-w-0">
                            <Icon
                              className="w-4 h-4 shrink-0"
                              style={{
                                color: isActive ? "#FFFFFF" : item.color,
                              }}
                            />
                            {!collapsed && <span className="truncate">{item.label}</span>}
                          </span>
                          {!collapsed && item.showBadge && openIncidentsCount > 0 && (
                            <span
                              className={`px-1.5 py-0.5 text-[11px] font-semibold rounded ${
                                isActive
                                  ? "bg-white/20 text-white"
                                  : "bg-eri-card text-eri-text border border-eri-border"
                              }`}
                            >
                              {openIncidentsCount}
                            </span>
                          )}
                        </>
                      )}
                    </NavLink>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        {!collapsed && (
          <div className="p-3 border-t border-eri-border">
            <div className="flex items-center gap-2.5 px-2.5 py-2 rounded-[6px] bg-eri-surface border border-eri-border">
              <span className="w-2 h-2 rounded-full bg-[#22C55E] eri-live-dot shrink-0" />
              <span className="text-[11px] font-semibold tracking-wide text-eri-secondary uppercase">
                System Active
              </span>
            </div>
          </div>
        )}
      </aside>
    </>
  );
};
