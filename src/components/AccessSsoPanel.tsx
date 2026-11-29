import React, { useState } from 'react';
import { KeyRound, Plus, Shield, UserCheck } from 'lucide-react';
import type {
  AuthSession,
  Department,
  EnterpriseUser,
  Permission,
  RbacRole,
  RbacRoleId,
  SsoConfig,
} from '../types';

interface AccessSsoPanelProps {
  roles: RbacRole[];
  users: EnterpriseUser[];
  ssoConfig: SsoConfig;
  session: AuthSession | null;
  onOpenAuthModal: () => void;
  onUpdateUser: (
    userId: string,
    patch: { roleId?: RbacRoleId; department?: Department; status?: 'active' | 'suspended'; mfaEnabled?: boolean }
  ) => Promise<void>;
  onCreateUser: (payload: {
    email: string;
    fullName: string;
    roleId: RbacRoleId;
    department: Department;
    authSource: 'SAML 2.0' | 'OIDC';
  }) => Promise<void>;
  onUpdateRolePermissions: (roleId: RbacRoleId, permissions: Permission[]) => Promise<void>;
  onUpdateSsoConfig: (patch: Partial<SsoConfig>) => Promise<void>;
  onTestSsoSignIn: (email: string, protocol: 'SAML 2.0' | 'OIDC') => Promise<void>;
}

const ALL_PERMISSIONS: Array<{ id: Permission; label: string }> = [
  { id: 'telemetry:read', label: 'Telemetry Read' },
  { id: 'devices:quarantine', label: 'Device Quarantine' },
  { id: 'alerts:manage', label: 'Alert Rules' },
  { id: 'logs:export', label: 'Log Export' },
  { id: 'integrations:manage', label: 'Cloud SIEM' },
  { id: 'vuln:scan', label: 'Vuln / Pen-Test' },
  { id: 'backups:manage', label: 'Encrypted Backups' },
  { id: 'audit:read', label: 'Audit Logs' },
  { id: 'sso:configure', label: 'SAML / OIDC' },
  { id: 'rbac:admin', label: 'RBAC Admin' },
];

const DEPARTMENTS: Department[] = [
  'Global HQ',
  'SecOps',
  'Network Engineering',
  'Cloud Infrastructure',
  'Compliance & Audit',
  'R&D Lab',
];

export const AccessSsoPanel: React.FC<AccessSsoPanelProps> = ({
  roles,
  users,
  ssoConfig,
  session,
  onOpenAuthModal,
  onUpdateUser,
  onCreateUser,
  onUpdateRolePermissions,
  onUpdateSsoConfig,
  onTestSsoSignIn,
}) => {
  const [ssoDraft, setSsoDraft] = useState<SsoConfig>(ssoConfig);
  const [showAddUser, setShowAddUser] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [newName, setNewName] = useState('');
  const [newRole, setNewRole] = useState<RbacRoleId>('security_analyst');
  const [newDept, setNewDept] = useState<Department>('SecOps');
  const [newAuthSrc, setNewAuthSrc] = useState<'SAML 2.0' | 'OIDC'>('SAML 2.0');

  const handleTogglePermission = async (role: RbacRole, perm: Permission) => {
    const exists = role.permissions.includes(perm);
    const next = exists
      ? role.permissions.filter((p) => p !== perm)
      : [...role.permissions, perm];
    await onUpdateRolePermissions(role.id, next);
  };

  const handleCreateUserSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEmail.trim() || !newName.trim()) return;
    await onCreateUser({
      email: newEmail.trim(),
      fullName: newName.trim(),
      roleId: newRole,
      department: newDept,
      authSource: newAuthSrc,
    });
    setNewEmail('');
    setNewName('');
    setShowAddUser(false);
  };

  return (
    <div className="space-y-8">
      {/* Active Identity & Session Banner */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3.5">
          <div className="w-10 h-10 rounded-lg bg-slate-100 dark:bg-slate-800 flex items-center justify-center text-blue-600 dark:text-blue-400">
            <UserCheck className="w-5 h-5" />
          </div>
          <div>
            {session ? (
              <>
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Signed in as {session.user.fullName} ({session.user.email})
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Role: {session.user.roleId} · Department: {session.user.department} · {session.permissions.length}{' '}
                  active permissions
                </div>
              </>
            ) : (
              <>
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Read-Only Console Preview
                </div>
                <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Sign in via Local Admin Claim or Enterprise SAML/OIDC SSO to apply RBAC or security mutations
                </div>
              </>
            )}
          </div>
        </div>

        <button
          type="button"
          onClick={onOpenAuthModal}
          className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white transition-colors whitespace-nowrap shrink-0"
        >
          {session ? 'Switch Account / SSO' : 'Sign In / Claim Admin'}
        </button>
      </div>

      {/* SAML 2.0 / OIDC Identity Provider Integration */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <KeyRound className="w-4 h-4 text-blue-500" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Enterprise Single Sign-On (SAML 2.0 & OIDC)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Federated identity authentication with automatic department and role attribute mapping
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
              {(['SAML 2.0', 'OIDC'] as const).map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setSsoDraft((prev) => ({ ...prev, protocol: proto }))}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    ssoDraft.protocol === proto
                      ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Identity Provider Name
            </label>
            <input
              type="text"
              value={ssoDraft.providerName}
              onChange={(e) => setSsoDraft((p) => ({ ...p, providerName: e.target.value }))}
              className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
              Default Mapped Role (JIT Provisioning)
            </label>
            <select
              value={ssoDraft.defaultMappedRole}
              onChange={(e) => setSsoDraft((p) => ({ ...p, defaultMappedRole: e.target.value as RbacRoleId }))}
              className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
            >
              {roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
          </div>

          {ssoDraft.protocol === 'SAML 2.0' ? (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  SAML 2.0 SP Entity ID
                </label>
                <input
                  type="text"
                  value={ssoDraft.samlEntityId}
                  onChange={(e) => setSsoDraft((p) => ({ ...p, samlEntityId: e.target.value }))}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  IdP Single Sign-On URL
                </label>
                <input
                  type="text"
                  value={ssoDraft.samlSsoUrl}
                  onChange={(e) => setSsoDraft((p) => ({ ...p, samlSsoUrl: e.target.value }))}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  X.509 Signing Certificate Fingerprint
                </label>
                <input
                  type="text"
                  value={ssoDraft.samlCertFingerprint}
                  onChange={(e) => setSsoDraft((p) => ({ ...p, samlCertFingerprint: e.target.value }))}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
            </>
          ) : (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  OIDC Discovery Issuer URL
                </label>
                <input
                  type="text"
                  value={ssoDraft.oidcIssuerUrl}
                  onChange={(e) => setSsoDraft((p) => ({ ...p, oidcIssuerUrl: e.target.value }))}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  OIDC Client Identifier
                </label>
                <input
                  type="text"
                  value={ssoDraft.oidcClientId}
                  onChange={(e) => setSsoDraft((p) => ({ ...p, oidcClientId: e.target.value }))}
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
            </>
          )}

          <div className="md:col-span-2 flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
            <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300">
              <input
                type="checkbox"
                checked={ssoDraft.enabled}
                onChange={(e) => setSsoDraft((p) => ({ ...p, enabled: e.target.checked }))}
              />
              <span>Enforce Enterprise SSO for configured departments</span>
            </label>

            <button
              type="button"
              onClick={() => onUpdateSsoConfig(ssoDraft)}
              className="px-4 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 transition-opacity whitespace-nowrap"
            >
              Save SSO Configuration
            </button>
          </div>
        </div>
      </div>

      {/* Enterprise Users & Organizational Hierarchy */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Enterprise Directory & Department Assignment
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Assign granular roles across departments or sign in as any federated user to test RBAC boundaries
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowAddUser((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{showAddUser ? 'Close' : 'Provision User'}</span>
          </button>
        </div>

        {showAddUser && (
          <form
            onSubmit={handleCreateUserSubmit}
            className="p-5 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
          >
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">Full Name</label>
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Alex Rivera"
                className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">Work Email</label>
              <input
                type="email"
                required
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="a.rivera@enterprise.example"
                className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">Role</label>
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as RbacRoleId)}
                className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              >
                {roles.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">Department</label>
              <select
                value={newDept}
                onChange={(e) => setNewDept(e.target.value as Department)}
                className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              >
                {DEPARTMENTS.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex items-center gap-2">
              <select
                value={newAuthSrc}
                onChange={(e) => setNewAuthSrc(e.target.value as 'SAML 2.0' | 'OIDC')}
                className="px-2.5 py-1.5 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              >
                <option value="SAML 2.0">SAML</option>
                <option value="OIDC">OIDC</option>
              </select>
              <button
                type="submit"
                className="px-4 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 whitespace-nowrap"
              >
                Create
              </button>
            </div>
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-6">User & Auth Source</th>
                <th className="py-2.5 px-3">Department</th>
                <th className="py-2.5 px-3">Assigned Role</th>
                <th className="py-2.5 px-3">MFA</th>
                <th className="py-2.5 px-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-6">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{u.fullName}</div>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {u.email} · {u.authSource}
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    <select
                      value={u.department}
                      onChange={(e) => onUpdateUser(u.id, { department: e.target.value as Department })}
                      className="px-2.5 py-1 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-800 dark:text-slate-200"
                    >
                      {DEPARTMENTS.map((d) => (
                        <option key={d} value={d}>
                          {d}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="py-3 px-3">
                    <select
                      value={u.roleId}
                      onChange={(e) => onUpdateUser(u.id, { roleId: e.target.value as RbacRoleId })}
                      className="px-2.5 py-1 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-800 dark:text-slate-200"
                    >
                      {roles.map((r) => (
                        <option key={r.id} value={r.id}>
                          {r.name}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="py-3 px-3 text-xs">
                    <span className={u.mfaEnabled ? 'text-emerald-600 dark:text-emerald-400' : 'text-amber-600 dark:text-amber-400'}>
                      {u.mfaEnabled ? 'Enforced' : 'Pending'}
                    </span>
                  </td>
                  <td className="py-3 px-6 text-right space-x-2 whitespace-nowrap">
                    {u.authSource !== 'Local Admin' && (
                      <button
                        type="button"
                        onClick={() => onTestSsoSignIn(u.email, u.authSource === 'OIDC' ? 'OIDC' : 'SAML 2.0')}
                        className="px-2.5 py-1 text-xs font-medium rounded-md border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        SSO Sign-In
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() =>
                        onUpdateUser(u.id, { status: u.status === 'active' ? 'suspended' : 'active' })
                      }
                      className={`px-2.5 py-1 text-xs font-medium rounded-md border ${
                        u.status === 'active'
                          ? 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300'
                          : 'border-red-500/40 text-red-600 dark:text-red-400'
                      }`}
                    >
                      {u.status === 'active' ? 'Active' : 'Suspended'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Granular RBAC Permission Matrix */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
          <Shield className="w-4 h-4 text-blue-500" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Granular RBAC Permission Matrix
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Toggle role capabilities enforced on every server API endpoint
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-3 px-5">Capability</th>
                {roles.map((r) => (
                  <th key={r.id} className="py-3 px-3 text-center whitespace-nowrap">
                    <div className="font-semibold text-slate-900 dark:text-slate-100">{r.name}</div>
                    <div className="font-mono text-[11px] text-slate-400">L{r.hierarchyLevel}</div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {ALL_PERMISSIONS.map((perm) => (
                <tr key={perm.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-5 font-medium text-slate-800 dark:text-slate-200">
                    {perm.label}{' '}
                    <span className="font-mono text-[11px] text-slate-400 ml-1">({perm.id})</span>
                  </td>
                  {roles.map((role) => {
                    const checked = role.permissions.includes(perm.id);
                    const locked = role.id === 'super_admin';
                    return (
                      <td key={role.id} className="py-2.5 px-3 text-center">
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={locked}
                          onChange={() => handleTogglePermission(role, perm.id)}
                          aria-label={`${role.name} ${perm.label}`}
                          className="w-4 h-4 accent-blue-600 cursor-pointer disabled:opacity-60"
                        />
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
