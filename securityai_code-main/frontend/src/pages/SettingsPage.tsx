import React, { useState } from "react";
import { Save, KeyRound } from "lucide-react";
import { AppLayout } from "../layouts/AppLayout";
import { useAuth } from "../contexts/AuthContext";
import { useToast } from "../contexts/ToastContext";
import { authApi } from "../services/api";
import { extractErrorMessage, formatDate } from "../utils/formatters";

export const SettingsPage: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const { notify } = useToast();

  const [fullName, setFullName] = useState(user?.full_name || "");
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    try {
      await authApi.updateProfile({ full_name: fullName.trim() });
      await refreshUser();
      notify("Profile updated.", "success");
    } catch (err) {
      notify(extractErrorMessage(err, "Failed to update profile."), "error");
    } finally {
      setSavingProfile(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword.length < 8) {
      notify("New password must be at least 8 characters.", "error");
      return;
    }
    if (newPassword !== confirmPassword) {
      notify("New passwords do not match.", "error");
      return;
    }
    setSavingPassword(true);
    try {
      await authApi.changePassword({ current_password: currentPassword, new_password: newPassword });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      notify("Password updated.", "success");
    } catch (err) {
      notify(extractErrorMessage(err, "Failed to change password."), "error");
    } finally {
      setSavingPassword(false);
    }
  };

  return (
    <AppLayout title="Settings" subtitle="Manage profile details and credentials">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form onSubmit={handleProfileSave} className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300">Profile</h2>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Full Name
            </label>
            <input
              type="text"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              required
              minLength={2}
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Email Address
            </label>
            <input
              type="email"
              value={user?.email || ""}
              disabled
              className="w-full rounded-md border border-[#1E2636] bg-[#0D121D] px-3 py-2 text-xs text-slate-500"
            />
          </div>
          <div className="grid grid-cols-2 gap-3 text-xs pt-1">
            <div className="rounded border border-[#1E2636] bg-[#0D121D] p-3">
              <p className="text-[11px] text-slate-500">Role</p>
              <p className="font-mono font-semibold text-blue-400 uppercase mt-0.5">{user?.role}</p>
            </div>
            <div className="rounded border border-[#1E2636] bg-[#0D121D] p-3">
              <p className="text-[11px] text-slate-500">Created</p>
              <p className="font-medium text-slate-200 mt-0.5">{formatDate(user?.created_at)}</p>
            </div>
          </div>
          <button
            type="submit"
            disabled={savingProfile}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
          >
            <Save className="h-3.5 w-3.5" />
            {savingProfile ? "Saving..." : "Save Profile"}
          </button>
        </form>

        <form onSubmit={handlePasswordChange} className="rounded-lg border border-[#1E2636] bg-[#111622] p-5 space-y-4">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-2">
            <KeyRound className="h-3.5 w-3.5 text-slate-400" /> Password
          </h2>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Current Password
            </label>
            <input
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              New Password (min 8 chars)
            </label>
            <input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
              minLength={8}
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400 mb-1.5">
              Confirm New Password
            </label>
            <input
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
              minLength={8}
              className="w-full rounded-md border border-[#253047] bg-[#0B0F1A] px-3 py-2 text-xs text-slate-100 focus:border-blue-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={savingPassword}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-60"
          >
            {savingPassword ? "Updating..." : "Change Password"}
          </button>
        </form>
      </div>
    </AppLayout>
  );
};
