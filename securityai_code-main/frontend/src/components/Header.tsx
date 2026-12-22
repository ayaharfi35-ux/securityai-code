import React from "react";
import { Menu } from "lucide-react";

interface HeaderProps {
  title: string;
  subtitle?: string;
  onMenuClick: () => void;
  actions?: React.ReactNode;
}

export const Header: React.FC<HeaderProps> = ({ title, subtitle, onMenuClick, actions }) => {
  return (
    <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-[#1C2333] bg-[#090D16]/95 px-6 h-14 backdrop-blur-sm">
      <div className="flex items-center gap-3 min-w-0">
        <button
          onClick={onMenuClick}
          className="lg:hidden rounded-md border border-[#1E2636] p-1.5 text-slate-300 hover:bg-[#131926]"
          aria-label="Open menu"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="min-w-0 flex items-baseline gap-3">
          <h1 className="text-sm font-semibold text-slate-100 truncate">{title}</h1>
          {subtitle && <span className="hidden md:inline text-xs text-slate-500 truncate">{subtitle}</span>}
        </div>
      </div>
      <div className="flex items-center gap-3 shrink-0">{actions}</div>
    </header>
  );
};
