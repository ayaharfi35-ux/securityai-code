import React from "react";
import { NavLink } from "react-router-dom";
import {
  ShieldCheck,
  LayoutDashboard,
  FolderGit2,
  ScanSearch,
  Bug,
  FileText,
  Settings,
  LogOut,
  X,
  FlaskConical,
} from "lucide-react";
import { useAuth } from "../contexts/AuthContext";

interface SidebarProps {
  mobileOpen: boolean;
  onClose: () => void;
}

const navGroups = [
  {
    label: "Workspace",
    items: [
      { to: "/dashboard", label: "Overview", icon: LayoutDashboard },
      { to: "/projects", label: "Projects", icon: FolderGit2 },
    ],
  },
  {
    label: "Security Analysis",
    items: [
      { to: "/analysis", label: "Code Scans", icon: ScanSearch },
      { to: "/lab", label: "Lab & Benchmark", icon: FlaskConical },
      { to: "/vulnerabilities", label: "Findings", icon: Bug },
    ],
  },
  {
    label: "Compliance & Account",
    items: [
      { to: "/reports", label: "PDF Reports", icon: FileText },
      { to: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

export const Sidebar: React.FC<SidebarProps> = ({ mobileOpen, onClose }) => {
  const { user, logout } = useAuth();

  const content = (
    <div className="flex h-full flex-col bg-[#0B0F1A] border-r border-[#1C2333] w-60 select-none">
      <div className="flex items-center justify-between px-4 h-14 border-b border-[#1C2333]">
        <NavLink to="/" className="flex items-center gap-2.5">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-blue-600 text-white">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="flex items-baseline gap-1">
            <span className="font-semibold tracking-tight text-slate-100 text-sm">SecureCode</span>
            <span className="font-mono text-xs font-medium text-blue-400">AI</span>
          </div>
        </NavLink>
        <button onClick={onClose} className="lg:hidden text-slate-400 hover:text-white p-1">
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-5 overflow-y-auto">
        {navGroups.map((group) => (
          <div key={group.label}>
            <p className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
              {group.label}
            </p>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={onClose}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 px-2.5 py-2 rounded-md text-[13px] font-medium transition-colors ${
                        isActive
                          ? "bg-[#161F33] text-white border-l-2 border-blue-500 rounded-l-none pl-[8px]"
                          : "text-slate-400 hover:text-slate-200 hover:bg-[#121827]"
                      }`
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0 opacity-85" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-3 border-t border-[#1C2333] bg-[#090D16]/60">
        {user && (
          <div className="mb-2.5 px-2 flex items-center gap-2.5">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[#161F33] border border-[#253047] text-xs font-semibold text-slate-200">
              {user.full_name.slice(0, 2).toUpperCase()}
            </div>
            <div className="min-w-0">
              <p className="text-xs font-medium text-slate-200 truncate">{user.full_name}</p>
              <p className="text-[11px] text-slate-500 truncate">{user.email}</p>
            </div>
          </div>
        )}
        <button
          onClick={() => logout()}
          className="flex w-full items-center gap-2 px-2.5 py-1.5 rounded-md text-xs font-medium text-slate-400 hover:text-red-300 hover:bg-red-500/10 transition-colors"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span>Sign Out</span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block shrink-0">{content}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={onClose} />
          <div className="relative z-50">{content}</div>
        </div>
      )}
    </>
  );
};
