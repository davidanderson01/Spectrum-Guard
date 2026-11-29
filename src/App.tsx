import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Download,
  Laptop,
  Lock,
  Menu,
  Moon,
  Radio,
  ShieldCheck,
  Sun,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { AccessSsoPanel } from './components/AccessSsoPanel';
import { AlertsSiemPanel } from './components/AlertsSiemPanel';
import { AuthModal } from './components/AuthModal';
import { ComplianceAuditPanel } from './components/ComplianceAuditPanel';
import { DevicesPanel } from './components/DevicesPanel';
import { ExportModal } from './components/ExportModal';
import { SignalHistoryChart, SpectrumChannelChart } from './components/SignalCharts';
import type {
  AlertRule,
  AuditLogEntry,
  AuthSession,
  CloudIntegration,
  Department,
  EncryptedBackupSnapshot,
  EnterpriseUser,
  PenTestRun,
  Permission,
  RbacRole,
  RbacRoleId,
  SecurityAlert,
  Severity,
  Soc2Control,
  SsoConfig,
  TelemetrySnapshot,
  VulnerabilityFinding,
  WifiBand,
} from './types';

type NavSection = 'spectrum' | 'devices' | 'alerts' | 'access' | 'compliance';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'spectrum', label: 'RF Spectrum', icon: Radio },
  { id: 'devices', label: 'Connected Devices', icon: Laptop },
  { id: 'alerts', label: 'Alerts & SIEM', icon: Bell },
  { id: 'access', label: 'Access & SSO', icon: Users },
  { id: 'compliance', label: 'Compliance & Audit', icon: ShieldCheck },
];

const SEVERITY_TEXT: Record<Severity, string> = {
  nominal: 'text-emerald-600 dark:text-emerald-400',
  low: 'text-slate-600 dark:text-slate-300',
  medium: 'text-amber-600 dark:text-amber-400',
  high: 'text-amber-600 dark:text-amber-400',
  critical: 'text-red-600 dark:text-red-400',
};

export default function App() {
  const [darkMode, setDarkMode] = useState(true);
  const [activeSection, setActiveSection] = useState<NavSection>('spectrum');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [activeBand, setActiveBand] = useState<WifiBand>('5GHz');
  const [telemetry, setTelemetry] = useState<TelemetrySnapshot | null>(null);
  const [sseConnected, setSseConnected] = useState(false);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);

  const [alertRules, setAlertRules] = useState<AlertRule[]>([]);
  const [integrations, setIntegrations] = useState<CloudIntegration[]>([]);
  const [roles, setRoles] = useState<RbacRole[]>([]);
  const [users, setUsers] = useState<EnterpriseUser[]>([]);
  const [ssoConfig, setSsoConfig] = useState<SsoConfig | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  const [securityOverview, setSecurityOverview] = useState<{
    soc2Controls: Soc2Control[];
    encryptionPosture: {
      atRestCipher: string;
      inTransitProtocol: string;
      wirelessProtocol: string;
      sessionSigning: string;
      auditIntegrity: string;
      keyId: string;
      keyRotationDays: number;
    };
    vulnerabilityFindings: VulnerabilityFinding[];
    penTestHistory: PenTestRun[];
    backups: EncryptedBackupSnapshot[];
  } | null>(null);

  // Auth state held strictly in memory
  const [session, setSession] = useState<AuthSession | null>(null);
  const [authStatus, setAuthStatus] = useState<{
    adminClaimed: boolean;
    envPasscodeActive: boolean;
    ssoEnabled: boolean;
    ssoProtocol: 'SAML 2.0' | 'OIDC';
    ssoProviderName: string;
    availableUsers: Array<{
      id: string;
      email: string;
      fullName: string;
      roleId: RbacRoleId;
      department: string;
      authSource: string;
    }>;
  }>({
    adminClaimed: false,
    envPasscodeActive: false,
    ssoEnabled: true,
    ssoProtocol: 'SAML 2.0',
    ssoProviderName: 'Okta Enterprise Workforce',
    availableUsers: [],
  });

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportDeviceFilter, setExportDeviceFilter] = useState<string | null>(null);

  const [pushPermission, setPushPermission] = useState<NotificationPermission | 'unsupported'>(() =>
    typeof window !== 'undefined' && 'Notification' in window ? Notification.permission : 'unsupported'
  );
  const [toastAlert, setToastAlert] = useState<SecurityAlert | null>(null);
  const [feedbackBanner, setFeedbackBanner] = useState<{ kind: 'error' | 'success'; message: string } | null>(null);

  // Sync HTML .dark class cleanly
  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  const showBanner = useCallback((kind: 'error' | 'success', message: string) => {
    setFeedbackBanner({ kind, message });
  }, []);

  const authHeaders = useCallback((): Record<string, string> => {
    const h: Record<string, string> = { 'Content-Type': 'application/json' };
    if (session?.token) {
      h.Authorization = `Bearer ${session.token}`;
    }
    return h;
  }, [session]);

  const apiFetch = useCallback(
    async <T,>(url: string, init?: RequestInit): Promise<T> => {
      const res = await fetch(url, {
        ...init,
        headers: {
          ...authHeaders(),
          ...(init?.headers || {}),
        },
      });
      if (!res.ok) {
        let msg = `Request failed (${res.status})`;
        try {
          const data = (await res.json()) as { error?: string };
          if (data?.error) msg = data.error;
        } catch {
          // Ignore non-JSON error body
        }
        if (res.status === 401) {
          setAuthModalOpen(true);
        }
        throw new Error(msg);
      }
      return (await res.json()) as T;
    },
    [authHeaders]
  );

  const loadStaticCollections = useCallback(async () => {
    try {
      const [authRes, alertsRes, intRes, rbacRes, secRes, auditRes] = await Promise.all([
        fetch('/api/auth/status').then((r) => r.json()),
        fetch('/api/alerts').then((r) => r.json()),
        fetch('/api/integrations').then((r) => r.json()),
        fetch('/api/rbac').then((r) => r.json()),
        fetch('/api/security/overview').then((r) => r.json()),
        fetch('/api/audit').then((r) => r.json()),
      ]);
      setAuthStatus(authRes);
      setAlertRules(alertsRes.rules || []);
      setIntegrations(intRes || []);
      setRoles(rbacRes.roles || []);
      setUsers(rbacRes.users || []);
      setSsoConfig(rbacRes.ssoConfig || null);
      setSecurityOverview(secRes);
      setAuditLogs(auditRes.entries || []);
    } catch {
      showBanner('error', 'Unable to reach SpectrumGuard backend telemetry service.');
    }
  }, [showBanner]);

  useEffect(() => {
    loadStaticCollections();
  }, [loadStaticCollections]);

  // Real-time SSE stream per active band
  useEffect(() => {
    const source = new EventSource(`/api/telemetry/stream?band=${encodeURIComponent(activeBand)}`);

    source.onopen = () => {
      setSseConnected(true);
    };

    source.addEventListener('telemetry', (ev) => {
      try {
        const snap = JSON.parse((ev as MessageEvent).data) as TelemetrySnapshot;
        setTelemetry(snap);
        setSelectedDeviceId((prev) => prev || snap.devices[0]?.id || null);
      } catch {
        // Ignore malformed tick
      }
    });

    source.addEventListener('alert', (ev) => {
      try {
        const incoming = JSON.parse((ev as MessageEvent).data) as SecurityAlert;
        setToastAlert(incoming);
        setTelemetry((prev) =>
          prev
            ? {
                ...prev,
                alerts: [incoming, ...prev.alerts.filter((a) => a.id !== incoming.id)].slice(0, 60),
              }
            : prev
        );
        if (typeof window !== 'undefined' && 'Notification' in window && Notification.permission === 'granted') {
          new Notification(`SpectrumGuard: ${incoming.title}`, {
            body: incoming.description,
          });
        }
      } catch {
        // Ignore
      }
    });

    source.addEventListener('audit', (ev) => {
      try {
        const entry = JSON.parse((ev as MessageEvent).data) as AuditLogEntry;
        setAuditLogs((prev) => [entry, ...prev.filter((e) => e.id !== entry.id)].slice(0, 500));
      } catch {
        // Ignore
      }
    });

    source.onerror = () => {
      setSseConnected(false);
    };

    return () => {
      source.close();
      setSseConnected(false);
    };
  }, [activeBand]);

  // --- Handlers ---
  const handleRequestPush = async () => {
    if (typeof window === 'undefined' || !('Notification' in window)) {
      setPushPermission('unsupported');
      return;
    }
    const perm = await Notification.requestPermission();
    setPushPermission(perm);
    if (perm === 'granted') {
      showBanner('success', 'Real-time browser push notifications enabled for immediate threat detection.');
    }
  };

  const handleTestPush = async () => {
    try {
      await apiFetch('/api/alerts/test-push', { method: 'POST' });
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Failed to dispatch test alert.');
    }
  };

  const handleClaimAdmin = async (password: string) => {
    const res = await apiFetch<AuthSession>('/api/auth/claim-admin', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
    setSession(res);
    setAuthStatus((prev) => ({ ...prev, adminClaimed: true }));
    showBanner('success', `Workspace claimed. Signed in as ${res.user.fullName} (Super Admin).`);
  };

  const handleLoginAdmin = async (password: string) => {
    const res = await apiFetch<AuthSession>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
    setSession(res);
    showBanner('success', `Signed in as ${res.user.fullName} (${res.user.roleId}).`);
  };

  const handleSsoLogin = async (email: string, protocol: 'SAML 2.0' | 'OIDC') => {
    const res = await apiFetch<AuthSession>('/api/auth/sso-login', {
      method: 'POST',
      body: JSON.stringify({ email, protocol }),
    });
    setSession(res);
    showBanner('success', `Authenticated via ${protocol} as ${res.user.fullName} (${res.user.roleId}).`);
  };

  const handleMitigateInterference = async (id: string) => {
    try {
      await apiFetch(`/api/interference/${id}/mitigate`, { method: 'POST' });
      const snap = await apiFetch<TelemetrySnapshot>(`/api/telemetry/snapshot?band=${encodeURIComponent(activeBand)}`);
      setTelemetry(snap);
      showBanner('success', 'Updated RF interference mitigation posture.');
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Interference mitigation blocked.');
    }
  };

  const handleChangeDeviceStatus = async (deviceId: string, status: 'connected' | 'throttled' | 'quarantined') => {
    try {
      await apiFetch(`/api/devices/${deviceId}/status`, {
        method: 'POST',
        body: JSON.stringify({ status }),
      });
      const snap = await apiFetch<TelemetrySnapshot>(`/api/telemetry/snapshot?band=${encodeURIComponent(activeBand)}`);
      setTelemetry(snap);
      showBanner('success', `Device state transitioned to ${status}.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Device control failed.');
    }
  };

  const handleAcknowledgeAlert = async (id: string) => {
    try {
      await apiFetch(`/api/alerts/${id}/acknowledge`, { method: 'POST' });
      setTelemetry((prev) =>
        prev
          ? {
              ...prev,
              alerts: prev.alerts.map((a) => (a.id === id ? { ...a, acknowledged: true } : a)),
            }
          : prev
      );
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Could not acknowledge alert.');
    }
  };

  const handleCreateRule = async (rule: {
    name: string;
    metric: AlertRule['metric'];
    operator: AlertRule['operator'];
    threshold: number;
    unit: string;
    severity: Severity;
    pushNotify: boolean;
    forwardToSiem: boolean;
  }) => {
    try {
      const created = await apiFetch<AlertRule>('/api/alerts/rules', {
        method: 'POST',
        body: JSON.stringify(rule),
      });
      setAlertRules((prev) => [created, ...prev]);
      showBanner('success', `Created anomaly rule "${created.name}".`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Failed to create rule.');
    }
  };

  const handleToggleRule = async (id: string, patch: Partial<AlertRule>) => {
    try {
      const updated = await apiFetch<AlertRule>(`/api/alerts/rules/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setAlertRules((prev) => prev.map((r) => (r.id === id ? updated : r)));
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Failed to update rule.');
    }
  };

  const handleUpdateIntegration = async (
    id: string,
    patch: { endpointUrl?: string; enabled?: boolean; autoForwardSeverity?: 'medium' | 'high' | 'critical'; apiSecret?: string }
  ) => {
    try {
      const updated = await apiFetch<CloudIntegration>(`/api/integrations/${id}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setIntegrations((prev) => prev.map((i) => (i.id === id ? updated : i)));
      showBanner('success', `Updated ${updated.provider} connector.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Connector update failed.');
    }
  };

  const handleDispatchIntegration = async (id: string): Promise<string | null> => {
    try {
      const res = await apiFetch<{
        integration: CloudIntegration;
        dispatchReceipt: { dispatchedAt: string; destinationHost: string; hmacSignaturePreview: string; status: string };
      }>(`/api/integrations/${id}/dispatch`, { method: 'POST' });
      setIntegrations((prev) => prev.map((i) => (i.id === id ? res.integration : i)));
      return `${res.dispatchReceipt.status} · Host ${res.dispatchReceipt.destinationHost} · HMAC ${res.dispatchReceipt.hmacSignaturePreview}`;
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'SIEM dispatch failed.');
      return null;
    }
  };

  const handleUpdateUser = async (
    userId: string,
    patch: { roleId?: RbacRoleId; department?: Department; status?: 'active' | 'suspended'; mfaEnabled?: boolean }
  ) => {
    try {
      const updated = await apiFetch<EnterpriseUser>(`/api/rbac/users/${userId}`, {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
      showBanner('success', `Updated RBAC assignment for ${updated.fullName}.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'User update failed.');
    }
  };

  const handleCreateUser = async (payload: {
    email: string;
    fullName: string;
    roleId: RbacRoleId;
    department: Department;
    authSource: 'SAML 2.0' | 'OIDC';
  }) => {
    try {
      const created = await apiFetch<EnterpriseUser>('/api/rbac/users', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setUsers((prev) => [...prev, created]);
      showBanner('success', `Provisioned ${created.fullName} (${created.roleId}).`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'User provisioning failed.');
    }
  };

  const handleUpdateRolePermissions = async (roleId: RbacRoleId, permissions: Permission[]) => {
    try {
      const updated = await apiFetch<RbacRole>(`/api/rbac/roles/${roleId}`, {
        method: 'PATCH',
        body: JSON.stringify({ permissions }),
      });
      setRoles((prev) => prev.map((r) => (r.id === roleId ? updated : r)));
      showBanner('success', `Updated permissions for ${updated.name}.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Role update failed.');
    }
  };

  const handleUpdateSsoConfig = async (patch: Partial<SsoConfig>) => {
    try {
      const updated = await apiFetch<SsoConfig>('/api/sso', {
        method: 'PATCH',
        body: JSON.stringify(patch),
      });
      setSsoConfig(updated);
      showBanner('success', `Saved ${updated.protocol} configuration for ${updated.providerName}.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'SSO update failed.');
    }
  };

  const handleExportDownload = async (params: {
    scope: 'all' | 'devices' | 'interference' | 'alerts' | 'audit';
    format: 'csv' | 'json' | 'cef';
    deviceId?: string;
  }) => {
    const qs = new URLSearchParams({
      scope: params.scope,
      format: params.format,
    });
    if (params.deviceId) qs.set('deviceId', params.deviceId);

    const res = await fetch(`/api/logs/export?${qs.toString()}`, {
      headers: authHeaders(),
    });
    if (!res.ok) {
      let msg = `Export failed (${res.status})`;
      try {
        const d = (await res.json()) as { error?: string };
        if (d.error) msg = d.error;
      } catch {
        // Ignore
      }
      if (res.status === 401) setAuthModalOpen(true);
      showBanner('error', msg);
      return;
    }

    const digest = res.headers.get('X-Content-SHA256') || '';
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `spectrumguard-${params.scope}-${new Date().toISOString().slice(0, 10)}.${params.format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showBanner(
      'success',
      `Exported ${params.format.toUpperCase()} security logs${digest ? ` (SHA-256 ${digest.slice(0, 14)})` : ''}.`
    );
  };

  const handleRunPenTest = async () => {
    try {
      const res = await apiFetch<{ run: PenTestRun; findings: VulnerabilityFinding[] }>('/api/security/scan', {
        method: 'POST',
      });
      setSecurityOverview((prev) =>
        prev
          ? {
              ...prev,
              vulnerabilityFindings: res.findings,
              penTestHistory: [res.run, ...prev.penTestHistory].slice(0, 10),
            }
          : prev
      );
      showBanner('success', `Automated pen-test ${res.run.id} completed (${res.run.passed}/${res.run.checksRun} passed).`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Penetration scan failed.');
    }
  };

  const handleRemediateFinding = async (id: string) => {
    try {
      const updated = await apiFetch<VulnerabilityFinding>(`/api/security/findings/${id}/remediate`, {
        method: 'POST',
      });
      setSecurityOverview((prev) =>
        prev
          ? {
              ...prev,
              vulnerabilityFindings: prev.vulnerabilityFindings.map((f) => (f.id === id ? updated : f)),
            }
          : prev
      );
      showBanner('success', `Marked ${updated.id} as Remediated.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Remediation update failed.');
    }
  };

  const handleCreateBackup = async () => {
    try {
      const snap = await apiFetch<EncryptedBackupSnapshot>('/api/security/backups', { method: 'POST' });
      setSecurityOverview((prev) => (prev ? { ...prev, backups: [snap, ...prev.backups] } : prev));
      showBanner('success', `Created AES-256-GCM snapshot ${snap.id}.`);
    } catch (err) {
      showBanner('error', err instanceof Error ? err.message : 'Backup creation failed.');
    }
  };

  const handleDownloadBackup = async (id: string) => {
    const res = await fetch(`/api/security/backups/${id}/download`, { headers: authHeaders() });
    if (!res.ok) {
      let msg = `Download failed (${res.status})`;
      try {
        const d = (await res.json()) as { error?: string };
        if (d.error) msg = d.error;
      } catch {
        // Ignore
      }
      if (res.status === 401) setAuthModalOpen(true);
      showBanner('error', msg);
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${id}.aes256gcm.enc.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showBanner('success', `Downloaded encrypted backup bundle ${id}.`);
  };

  const handleVerifyAuditChain = async () => {
    try {
      return await apiFetch<{ verified: boolean; entriesChecked: number; headHash: string }>('/api/audit/verify');
    } catch {
      return null;
    }
  };

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === activeSection)?.label || 'RF Spectrum';
  const unackCount = telemetry?.alerts.filter((a) => !a.acknowledged).length || 0;

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B1120] text-slate-900 dark:text-slate-100">
      {/* Sidebar (Desktop & Mobile Slide-over) */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div>
          <div className="h-16 px-6 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
            <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              SpectrumGuard
            </span>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation"
              className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav className="p-3 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveSection(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center justify-between px-3.5 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-600/10 text-blue-600 dark:text-blue-400'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <span className="flex items-center gap-3">
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </span>
                  {item.id === 'alerts' && unackCount > 0 && (
                    <span className="font-mono tabular-nums text-xs text-red-600 dark:text-red-400 font-semibold">
                      {unackCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Workspace Controls: Theme & Auth Session */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-500 dark:text-slate-400">Appearance</span>
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              <span>{darkMode ? 'Light' : 'Dark'}</span>
            </button>
          </div>

          <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
            {session ? (
              <div className="space-y-2">
                <div className="text-xs">
                  <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                    {session.user.fullName}
                  </div>
                  <div className="text-slate-500 dark:text-slate-400 truncate">
                    {session.user.roleId} · {session.user.department}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setAuthModalOpen(true)}
                    className="flex-1 py-1.5 px-2.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Switch Role
                  </button>
                  <button
                    type="button"
                    onClick={() => setSession(null)}
                    className="py-1.5 px-2.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-red-500"
                  >
                    Sign Out
                  </button>
                </div>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setAuthModalOpen(true)}
                className="w-full inline-flex items-center justify-center gap-2 py-2 px-3 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 transition-opacity"
              >
                <UserCheck className="w-3.5 h-3.5" />
                <span>Sign In / Claim Admin</span>
              </button>
            )}
          </div>
        </div>
      </aside>

      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-950/50 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb — Live Telemetry — Primary CTA */}
        <header className="h-16 px-6 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-2 -ml-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-500 dark:text-slate-400">Console</span>
              <span className="text-slate-400">/</span>
              <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">{currentNavLabel}</span>
            </div>
          </div>

          <div className="hidden md:flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
            {sseConnected && <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />}
            <span>{sseConnected ? 'Live Telemetry Stream Active' : 'Connecting Telemetry...'}</span>
            {telemetry && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">{telemetry.hostname}</span>
              </>
            )}
          </div>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() => {
                setExportDeviceFilter(null);
                setExportModalOpen(true);
              }}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Logs</span>
            </button>
          </div>
        </header>

        {/* Feedback Banner */}
        {feedbackBanner && (
          <div
            className={`px-6 py-2.5 text-xs flex items-center justify-between gap-4 border-b ${
              feedbackBanner.kind === 'error'
                ? 'bg-red-500/10 border-red-500/20 text-red-700 dark:text-red-300'
                : 'bg-emerald-500/10 border-emerald-500/20 text-emerald-700 dark:text-emerald-300'
            }`}
          >
            <span>{feedbackBanner.message}</span>
            <button
              type="button"
              onClick={() => setFeedbackBanner(null)}
              className="underline font-medium shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Real-Time Push Threat Toast */}
        {toastAlert && (
          <div className="fixed bottom-5 right-5 z-40 max-w-sm bg-white dark:bg-slate-900 border border-red-500/40 rounded-xl shadow-xl p-4 space-y-1.5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-red-600 dark:text-red-400">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>Real-Time Alert · {toastAlert.severity.toUpperCase()}</span>
              </div>
              <button
                type="button"
                onClick={() => setToastAlert(null)}
                className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
            <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{toastAlert.title}</div>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{toastAlert.description}</p>
          </div>
        )}

        {/* Active Section Viewport */}
        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto space-y-6">
          {activeSection === 'spectrum' && telemetry && (
            <>
              {/* Workspace Toolbar: Frequency Band Switcher + Quick Alert CTA */}
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                    Real-Time Wi-Fi & RF Interference Analyzer
                  </h1>
                  <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                    Continuous signal strength, noise floor, and non-802.11 / rogue RF interference classification
                  </p>
                </div>

                <div className="flex items-center gap-3">
                  <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
                    {(['2.4GHz', '5GHz', '6GHz'] as const).map((band) => (
                      <button
                        key={band}
                        type="button"
                        onClick={() => setActiveBand(band)}
                        className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                          activeBand === band
                            ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                            : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                        }`}
                      >
                        {band}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* 4-Column KPI Strip */}
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
                  <div className="text-xs text-slate-500 dark:text-slate-400">Average Signal Strength</div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {telemetry.summary.avgRssiDbm} dBm
                    </span>
                    <span className="text-xs font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                      SNR {telemetry.summary.snrDb} dB
                    </span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    Noise floor {telemetry.summary.noiseFloorDbm} dBm
                  </div>
                </div>

                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
                  <div className="text-xs text-slate-500 dark:text-slate-400">RF Interference Index</div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {telemetry.summary.interferenceIndexPct}%
                    </span>
                    <span
                      className={`text-xs font-medium ${
                        telemetry.summary.interferenceIndexPct > 35
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {telemetry.summary.interferenceIndexPct > 35 ? 'Elevated' : 'Clean'}
                    </span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    Channel Util {telemetry.summary.channelUtilizationPct}% ({activeBand})
                  </div>
                </div>

                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
                  <div className="text-xs text-slate-500 dark:text-slate-400">Aggregate Wireless Throughput</div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {telemetry.summary.throughputMbps} Mbps
                    </span>
                    <span className="text-xs text-blue-600 dark:text-blue-400 font-medium">WPA3-192</span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    {telemetry.summary.activeDevicesCount} endpoints · {telemetry.summary.quarantinedCount} quarantined
                  </div>
                </div>

                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
                  <div className="text-xs text-slate-500 dark:text-slate-400">Security & Compliance Posture</div>
                  <div className="mt-2 flex items-baseline justify-between">
                    <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      SOC2 Type II
                    </span>
                    <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">Verified</span>
                  </div>
                  <div className="mt-1 text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                    {unackCount} open alerts · AES-256-GCM
                  </div>
                </div>
              </div>

              {/* Dual Responsive Charts */}
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6">
                  <div className="flex items-center justify-between mb-4">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                        Signal Strength & Interference Timeline ({activeBand})
                      </h2>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        Real-time RSSI, ambient noise floor, and RF interference duty cycle
                      </p>
                    </div>
                    <Activity className="w-4 h-4 text-blue-500" />
                  </div>
                  <SignalHistoryChart samples={telemetry.signalHistory} />
                </div>

                <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6">
                  <div className="flex items-center justify-between mb-4">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                        Channel Utilization & Interference Map ({activeBand})
                      </h2>
                      <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                        Per-channel congestion and detected non-802.11 or rogue RF energy
                      </p>
                    </div>
                    <Radio className="w-4 h-4 text-amber-500" />
                  </div>
                  <SpectrumChannelChart channels={telemetry.spectrumChannels} />
                </div>
              </div>

              {/* Interference Sources Table */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                      Identified Interference Sources
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Automated spectrum signature classification with channel attenuation impact
                    </p>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {telemetry.interferenceSources.filter((s) => !s.mitigated).length} active sources
                  </span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                        <th className="py-2.5 px-6">Source & Classification</th>
                        <th className="py-2.5 px-4">Band / Frequency</th>
                        <th className="py-2.5 px-4 text-right">Attenuation</th>
                        <th className="py-2.5 px-4">Severity</th>
                        <th className="py-2.5 px-4">Recommended Mitigation</th>
                        <th className="py-2.5 px-6 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {telemetry.interferenceSources.map((src) => (
                        <tr key={src.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                          <td className="py-3.5 px-6">
                            <div className="font-medium text-slate-900 dark:text-slate-100">{src.name}</div>
                            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                              {src.id} · {src.classification} · {src.confidencePct}% confidence
                            </div>
                          </td>
                          <td className="py-3.5 px-4 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                            {src.band} · Ch {src.channel} ({src.frequencyMhz} MHz)
                          </td>
                          <td className="py-3.5 px-4 text-right font-mono tabular-nums text-xs text-slate-900 dark:text-slate-100">
                            -{src.attenuationDb} dB
                          </td>
                          <td className={`py-3.5 px-4 text-xs font-medium capitalize ${SEVERITY_TEXT[src.severity]}`}>
                            {src.mitigated ? 'Mitigated' : src.severity}
                          </td>
                          <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-300 max-w-xs">
                            {src.mitigationNote}
                          </td>
                          <td className="py-3.5 px-6 text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => handleMitigateInterference(src.id)}
                              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                            >
                              {src.mitigated ? 'Re-open' : 'Apply Mitigation'}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Host OS Interfaces Strip */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5">
                <div className="flex items-center justify-between gap-4 mb-3">
                  <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Host Collector Network Interfaces ({telemetry.hostname})
                  </div>
                  <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                    <Lock className="w-3 h-3 inline mr-1" />
                    TLS 1.3 Telemetry Collector
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  {telemetry.hostInterfaces.map((iface, idx) => (
                    <div
                      key={`${iface.name}-${iface.address}-${idx}`}
                      className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 font-mono tabular-nums"
                    >
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {iface.name} · {iface.family}
                      </div>
                      <div className="text-slate-600 dark:text-slate-300 mt-0.5 truncate">{iface.address}</div>
                      <div className="text-slate-500 dark:text-slate-400 mt-0.5">MAC {iface.mac}</div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}

          {activeSection === 'devices' && telemetry && (
            <>
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  Connected Devices & Activity Forensics
                </h1>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                  Inspect every detected device identifier, live signal quality, and complete behavioral activity trace
                </p>
              </div>
              <DevicesPanel
                devices={telemetry.devices}
                selectedDeviceId={selectedDeviceId}
                onSelectDevice={setSelectedDeviceId}
                onChangeDeviceStatus={handleChangeDeviceStatus}
                onExportDeviceLogs={(deviceIdentifier) => {
                  setExportDeviceFilter(deviceIdentifier);
                  setExportModalOpen(true);
                }}
              />
            </>
          )}

          {activeSection === 'alerts' && telemetry && (
            <>
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  Anomaly Rules, Push Alerts & Cloud Security APIs
                </h1>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                  Configure traffic anomaly thresholds, immediate browser push notifications, and SIEM forwarding
                </p>
              </div>
              <AlertsSiemPanel
                alerts={telemetry.alerts}
                rules={alertRules}
                integrations={integrations}
                pushPermission={pushPermission}
                onRequestPushPermission={handleRequestPush}
                onTestPushAlert={handleTestPush}
                onAcknowledgeAlert={handleAcknowledgeAlert}
                onCreateRule={handleCreateRule}
                onToggleRule={handleToggleRule}
                onUpdateIntegration={handleUpdateIntegration}
                onDispatchIntegration={handleDispatchIntegration}
              />
            </>
          )}

          {activeSection === 'access' && ssoConfig && (
            <>
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  Role-Based Access Control & SAML / OIDC SSO
                </h1>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                  Granular enterprise permissions across departments with federated identity provider integration
                </p>
              </div>
              <AccessSsoPanel
                roles={roles}
                users={users}
                ssoConfig={ssoConfig}
                session={session}
                onOpenAuthModal={() => setAuthModalOpen(true)}
                onUpdateUser={handleUpdateUser}
                onCreateUser={handleCreateUser}
                onUpdateRolePermissions={handleUpdateRolePermissions}
                onUpdateSsoConfig={handleUpdateSsoConfig}
                onTestSsoSignIn={handleSsoLogin}
              />
            </>
          )}

          {activeSection === 'compliance' && securityOverview && (
            <>
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
                  SOC2 Compliance, Pen Testing, Backups & Audit Trail
                </h1>
                <p className="text-sm text-slate-500 dark:text-slate-400 mt-0.5">
                  Continuous compliance controls, encryption verification, vulnerability scans, encrypted cloud backups, and SHA-256 audit logs
                </p>
              </div>
              <ComplianceAuditPanel
                soc2Controls={securityOverview.soc2Controls}
                encryptionPosture={securityOverview.encryptionPosture}
                findings={securityOverview.vulnerabilityFindings}
                penTestHistory={securityOverview.penTestHistory}
                backups={securityOverview.backups}
                auditLogs={auditLogs}
                onRunPenTest={handleRunPenTest}
                onRemediateFinding={handleRemediateFinding}
                onCreateBackup={handleCreateBackup}
                onDownloadBackup={handleDownloadBackup}
                onVerifyAuditChain={handleVerifyAuditChain}
              />
            </>
          )}
        </main>
      </div>

      {/* Modals */}
      <ExportModal
        open={exportModalOpen}
        initialDeviceId={exportDeviceFilter}
        onClose={() => setExportModalOpen(false)}
        onDownload={handleExportDownload}
      />

      <AuthModal
        open={authModalOpen}
        adminClaimed={authStatus.adminClaimed}
        envPasscodeActive={authStatus.envPasscodeActive}
        ssoEnabled={authStatus.ssoEnabled}
        ssoProtocol={authStatus.ssoProtocol}
        ssoProviderName={authStatus.ssoProviderName}
        availableUsers={authStatus.availableUsers}
        onClose={() => setAuthModalOpen(false)}
        onClaimAdmin={handleClaimAdmin}
        onLoginAdmin={handleLoginAdmin}
        onSsoLogin={handleSsoLogin}
      />
    </div>
  );
}
