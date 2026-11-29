import React, { useState } from 'react';
import { KeyRound, Shield, X } from 'lucide-react';
import type { RbacRoleId } from '../types';

interface AvailableUserSummary {
  id: string;
  email: string;
  fullName: string;
  roleId: RbacRoleId;
  department: string;
  authSource: string;
}

interface AuthModalProps {
  open: boolean;
  adminClaimed: boolean;
  envPasscodeActive: boolean;
  ssoEnabled: boolean;
  ssoProtocol: 'SAML 2.0' | 'OIDC';
  ssoProviderName: string;
  availableUsers: AvailableUserSummary[];
  onClose: () => void;
  onClaimAdmin: (password: string) => Promise<void>;
  onLoginAdmin: (password: string) => Promise<void>;
  onSsoLogin: (email: string, protocol: 'SAML 2.0' | 'OIDC') => Promise<void>;
}

export const AuthModal: React.FC<AuthModalProps> = ({
  open,
  adminClaimed,
  envPasscodeActive,
  ssoEnabled,
  ssoProtocol,
  ssoProviderName,
  availableUsers,
  onClose,
  onClaimAdmin,
  onLoginAdmin,
  onSsoLogin,
}) => {
  const [mode, setMode] = useState<'sso' | 'admin'>(ssoEnabled ? 'sso' : 'admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [selectedEmail, setSelectedEmail] = useState(
    availableUsers.find((u) => u.authSource !== 'Local Admin')?.email || availableUsers[0]?.email || ''
  );
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!open) return null;

  const needsFirstRunClaim = !adminClaimed && !envPasscodeActive;

  const handleAdminSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (needsFirstRunClaim && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      if (needsFirstRunClaim) {
        await onClaimAdmin(password);
      } else {
        await onLoginAdmin(password);
      }
      setPassword('');
      setConfirmPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSsoSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await onSsoLogin(selectedEmail, ssoProtocol);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'SSO authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-xs p-4">
      <div className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Workspace Authentication
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Sign in via Enterprise SSO or local Administrator credentials
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close authentication modal"
            className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="px-6 pt-4">
          <div className="grid grid-cols-2 gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => {
                setMode('sso');
                setError(null);
              }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'sso'
                  ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Enterprise {ssoProtocol}
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('admin');
                setError(null);
              }}
              className={`py-1.5 text-xs font-medium rounded-md transition-colors ${
                mode === 'admin'
                  ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-slate-100'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              {needsFirstRunClaim ? 'Claim Local Admin' : 'Local Admin'}
            </button>
          </div>
        </div>

        {error && (
          <div className="mx-6 mt-4 px-3 py-2 text-xs text-red-600 dark:text-red-400 bg-red-500/10 border border-red-500/25 rounded-lg">
            {error}
          </div>
        )}

        {mode === 'sso' ? (
          <form onSubmit={handleSsoSubmit} className="p-6 space-y-4 text-sm">
            <div className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Identity Provider: <span className="font-medium text-slate-900 dark:text-slate-100">{ssoProviderName}</span>{' '}
              ({ssoProtocol})
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Select Federated Enterprise Account
              </label>
              <select
                value={selectedEmail}
                onChange={(e) => setSelectedEmail(e.target.value)}
                className="w-full px-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              >
                {availableUsers.map((u) => (
                  <option key={u.id} value={u.email}>
                    {u.fullName} — {u.roleId} ({u.department})
                  </option>
                ))}
              </select>
            </div>

            <button
              type="submit"
              disabled={busy || !ssoEnabled}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-50"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>{busy ? 'Verifying Assertion...' : `Authenticate via ${ssoProtocol}`}</span>
            </button>
          </form>
        ) : (
          <form onSubmit={handleAdminSubmit} className="p-6 space-y-4 text-sm">
            <div className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              {needsFirstRunClaim
                ? 'Set the initial Super Admin password for this workspace. Stored on the server using scrypt key derivation.'
                : 'Enter the workspace Super Admin password to issue an in-memory Bearer session.'}
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                {needsFirstRunClaim ? 'Create Admin Password (min 8 chars)' : 'Admin Password'}
              </label>
              <input
                type="password"
                required
                minLength={needsFirstRunClaim ? 8 : 1}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>

            {needsFirstRunClaim && (
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                  Confirm Password
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 disabled:opacity-50"
            >
              <Shield className="w-3.5 h-3.5" />
              <span>
                {busy
                  ? 'Verifying...'
                  : needsFirstRunClaim
                    ? 'Claim Super Admin Workspace'
                    : 'Sign In as Super Admin'}
              </span>
            </button>
          </form>
        )}
      </div>
    </div>
  );
};
