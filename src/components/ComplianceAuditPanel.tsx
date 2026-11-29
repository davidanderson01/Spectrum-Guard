import React, { useMemo, useState } from 'react';
import { CheckCircle2, DatabaseBackup, Download, Lock, Play, ShieldCheck } from 'lucide-react';
import type {
  AuditLogEntry,
  EncryptedBackupSnapshot,
  PenTestRun,
  Soc2Control,
  VulnerabilityFinding,
} from '../types';

interface ComplianceAuditPanelProps {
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
  findings: VulnerabilityFinding[];
  penTestHistory: PenTestRun[];
  backups: EncryptedBackupSnapshot[];
  auditLogs: AuditLogEntry[];
  onRunPenTest: () => Promise<void>;
  onRemediateFinding: (id: string) => Promise<void>;
  onCreateBackup: () => Promise<void>;
  onDownloadBackup: (id: string) => Promise<void>;
  onVerifyAuditChain: () => Promise<{ verified: boolean; entriesChecked: number; headHash: string } | null>;
}

const sevClass: Record<string, string> = {
  nominal: 'text-emerald-600 dark:text-emerald-400',
  low: 'text-slate-600 dark:text-slate-300',
  medium: 'text-amber-600 dark:text-amber-400',
  high: 'text-amber-600 dark:text-amber-400',
  critical: 'text-red-600 dark:text-red-400',
};

export const ComplianceAuditPanel: React.FC<ComplianceAuditPanelProps> = ({
  soc2Controls,
  encryptionPosture,
  findings,
  penTestHistory,
  backups,
  auditLogs,
  onRunPenTest,
  onRemediateFinding,
  onCreateBackup,
  onDownloadBackup,
  onVerifyAuditChain,
}) => {
  const [scanning, setScanning] = useState(false);
  const [backingUp, setBackingUp] = useState(false);
  const [auditFilter, setAuditFilter] = useState<'all' | 'ALLOWED' | 'DENIED'>('all');
  const [auditSearch, setAuditSearch] = useState('');
  const [chainStatus, setChainStatus] = useState<string | null>(null);

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (auditFilter !== 'all' && entry.outcome !== auditFilter) return false;
      if (!q) return true;
      return (
        entry.actorEmail.toLowerCase().includes(q) ||
        entry.action.toLowerCase().includes(q) ||
        entry.resource.toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q)
      );
    });
  }, [auditLogs, auditFilter, auditSearch]);

  const handleScan = async () => {
    setScanning(true);
    try {
      await onRunPenTest();
    } finally {
      setScanning(false);
    }
  };

  const handleBackup = async () => {
    setBackingUp(true);
    try {
      await onCreateBackup();
    } finally {
      setBackingUp(false);
    }
  };

  const handleVerifyChain = async () => {
    const result = await onVerifyAuditChain();
    if (result) {
      setChainStatus(
        result.verified
          ? `Verified ${result.entriesChecked} chained records · Head ${result.headHash.slice(0, 16)}`
          : 'Chain verification detected a mismatch!'
      );
    }
  };

  return (
    <div className="space-y-8">
      {/* SOC2 Type II Controls + Encryption Protocols */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <ShieldCheck className="w-4 h-4 text-emerald-500" />
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  SOC2 Type II Compliance Controls
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Continuous Trust Services Criteria mapping across access, confidentiality, and availability
                </p>
              </div>
            </div>
            <span className="text-xs font-mono tabular-nums text-emerald-600 dark:text-emerald-400 font-medium">
              {soc2Controls.filter((c) => c.status === 'Compliant').length}/{soc2Controls.length} Compliant
            </span>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {soc2Controls.map((ctrl) => (
              <div key={ctrl.code} className="px-6 py-4 flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1 max-w-2xl">
                  <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                    {ctrl.code} · {ctrl.category}
                  </div>
                  <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{ctrl.title}</div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{ctrl.description}</p>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 pt-0.5">
                    Evidence: {ctrl.automatedEvidence}
                  </div>
                </div>
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400 shrink-0">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>{ctrl.status}</span>
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* End-to-End Encryption Posture */}
        <div className="xl:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2.5">
            <Lock className="w-4 h-4 text-blue-500" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Encryption Protocols
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                End-to-end protection at rest and in transit
              </p>
            </div>
          </div>

          <div className="p-5 space-y-4 text-xs">
            <div>
              <div className="text-slate-500 dark:text-slate-400">Data at Rest</div>
              <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                {encryptionPosture.atRestCipher}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Transport Layer</div>
              <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                {encryptionPosture.inTransitProtocol}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Wireless RF Link Standard</div>
              <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                {encryptionPosture.wirelessProtocol}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Session Token Integrity</div>
              <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                {encryptionPosture.sessionSigning}
              </div>
            </div>
            <div>
              <div className="text-slate-500 dark:text-slate-400">Audit Chain Verification</div>
              <div className="font-mono font-medium text-slate-900 dark:text-slate-100 mt-0.5">
                {encryptionPosture.auditIntegrity}
              </div>
            </div>
            <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between font-mono text-slate-500 dark:text-slate-400">
              <span>Key ID: {encryptionPosture.keyId}</span>
              <span>Rotation: {encryptionPosture.keyRotationDays}d</span>
            </div>
          </div>
        </div>
      </div>

      {/* Vulnerability Scanner & Automated Penetration Testing */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Vulnerability Scanning & Automated Penetration Testing
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Periodic wireless RF, RBAC privilege boundary, TLS cipher, and API egress probes
            </p>
          </div>
          <button
            type="button"
            disabled={scanning}
            onClick={handleScan}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{scanning ? 'Running Pen-Test Suite...' : 'Run Penetration Scan'}</span>
          </button>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {findings.map((f) => (
            <div key={f.id} className="px-6 py-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  {f.id} · {f.cwe} · {f.category} ·{' '}
                  <span className={`font-semibold capitalize ${sevClass[f.severity] || ''}`}>
                    {f.severity}
                  </span>
                </div>
                <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{f.title}</div>
                <div className="text-xs text-slate-500 dark:text-slate-400">Asset: {f.affectedAsset}</div>
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">{f.remediation}</p>
              </div>
              <div className="shrink-0">
                {f.status === 'Open' ? (
                  <button
                    type="button"
                    onClick={() => onRemediateFinding(f.id)}
                    className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                  >
                    Mark Remediated
                  </button>
                ) : (
                  <span className="text-xs font-medium text-emerald-600 dark:text-emerald-400">{f.status}</span>
                )}
              </div>
            </div>
          ))}
        </div>

        {penTestHistory.length > 0 && (
          <div className="px-6 py-3 bg-slate-50 dark:bg-slate-950/50 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 flex flex-wrap items-center justify-between gap-2">
            <span>
              Latest Run ({penTestHistory[0].id}): {penTestHistory[0].summary}
            </span>
            <span className="font-mono tabular-nums">
              {penTestHistory[0].passed}/{penTestHistory[0].checksRun} checks passed ·{' '}
              {new Date(penTestHistory[0].completedAt).toLocaleTimeString()}
            </span>
          </div>
        )}
      </div>

      {/* Automated Daily Encrypted Cloud Backups */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <DatabaseBackup className="w-4 h-4 text-blue-500" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Automated Daily Encrypted Cloud Backups
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                AES-256-GCM encrypted policy, RBAC, SSO, and audit snapshots with SHA-256 verification
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={backingUp}
            onClick={handleBackup}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 disabled:opacity-50 transition-opacity whitespace-nowrap shrink-0"
          >
            {backingUp ? 'Encrypting Snapshot...' : 'Create Encrypted Snapshot'}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-6">Snapshot ID</th>
                <th className="py-2.5 px-4">Trigger</th>
                <th className="py-2.5 px-4">Cipher & Key</th>
                <th className="py-2.5 px-4">SHA-256 Digest</th>
                <th className="py-2.5 px-4 text-right">Size</th>
                <th className="py-2.5 px-6 text-right">Bundle</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {backups.map((b) => (
                <tr key={b.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-6 font-mono font-medium text-slate-900 dark:text-slate-100">{b.id}</td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-300">
                    {b.trigger} · {new Date(b.createdAt).toLocaleString()}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-600 dark:text-slate-300">
                    {b.cipher} · {b.keyId}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-500 dark:text-slate-400">
                    {b.sha256Digest.slice(0, 20)}...
                  </td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {(b.sizeBytes / 1024).toFixed(2)} KB
                  </td>
                  <td className="py-3 px-6 text-right">
                    <button
                      type="button"
                      onClick={() => onDownloadBackup(b.id)}
                      className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline font-medium whitespace-nowrap"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Download .enc</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Immutable Audit Trail */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Administrative & Data Access Audit Log
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {chainStatus || 'Every administrative action, log export, and access denial is SHA-256 hash-chained'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="text"
              value={auditSearch}
              onChange={(e) => setAuditSearch(e.target.value)}
              placeholder="Search actor, action, resource..."
              className="px-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
            />
            <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-800 rounded-lg">
              {(['all', 'ALLOWED', 'DENIED'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setAuditFilter(f)}
                  className={`px-2.5 py-1 text-xs rounded-md transition-colors ${
                    auditFilter === f
                      ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {f === 'all' ? 'All' : f === 'ALLOWED' ? 'Allowed' : 'Denied'}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={handleVerifyChain}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              Verify Hash Chain
            </button>
          </div>
        </div>

        <div className="overflow-x-auto max-h-96 overflow-y-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
              <tr>
                <th className="py-2.5 px-5">Timestamp</th>
                <th className="py-2.5 px-3">Actor</th>
                <th className="py-2.5 px-3">Action & Resource</th>
                <th className="py-2.5 px-3">Outcome</th>
                <th className="py-2.5 px-5 text-right">Chain Hash</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredAuditLogs.map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {new Date(entry.timestamp).toLocaleTimeString()}
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{entry.actorEmail}</div>
                    <div className="text-slate-500 dark:text-slate-400">
                      {entry.actorRole} · {entry.department}
                    </div>
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="font-mono text-slate-900 dark:text-slate-100">{entry.action}</div>
                    <div className="text-slate-500 dark:text-slate-400">{entry.details}</div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span
                      className={
                        entry.outcome === 'ALLOWED'
                          ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                          : 'text-red-600 dark:text-red-400 font-semibold'
                      }
                    >
                      {entry.outcome}
                    </span>
                  </td>
                  <td className="py-2.5 px-5 text-right font-mono text-slate-400">
                    {entry.integrityHash.slice(0, 14)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
