import React from "react";
import { AlertTriangle, Loader2, FolderOpen } from "lucide-react";

export const LoadingState: React.FC<{ label?: string }> = ({ label = "Loading..." }) => (
  <div className="flex flex-col items-center justify-center py-14 text-slate-400">
    <Loader2 className="h-6 w-6 animate-spin text-blue-500 mb-2.5" />
    <p className="text-xs font-medium">{label}</p>
  </div>
);

export const ErrorState: React.FC<{ message: string; onRetry?: () => void }> = ({ message, onRetry }) => (
  <div className="rounded-lg border border-red-500/30 bg-red-950/15 p-5 text-center">
    <AlertTriangle className="mx-auto h-6 w-6 text-red-400 mb-2" />
    <p className="text-xs font-medium text-red-200">{message}</p>
    {onRetry && (
      <button
        onClick={onRetry}
        className="mt-3 rounded-md bg-red-500/15 border border-red-500/30 px-3 py-1.5 text-xs font-medium text-red-200 hover:bg-red-500/25"
      >
        Retry
      </button>
    )}
  </div>
);

export const EmptyState: React.FC<{ title: string; description: string; action?: React.ReactNode }> = ({
  title,
  description,
  action,
}) => (
  <div className="rounded-lg border border-dashed border-[#242E42] bg-[#0D121D] p-10 text-center">
    <FolderOpen className="mx-auto h-8 w-8 text-slate-600 mb-2.5" />
    <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
    <p className="mt-1 text-xs text-slate-400 max-w-md mx-auto leading-relaxed">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);
