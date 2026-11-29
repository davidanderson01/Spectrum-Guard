import React, { useState } from 'react';
import { Download, X } from 'lucide-react';

interface ExportModalProps {
  open: boolean;
  initialDeviceId?: string | null;
  onClose: () => void;
  onDownload: (params: {
    scope: 'all' | 'devices' | 'interference' | 'alerts' | 'audit';
    format: 'csv' | 'json' | 'cef';
    deviceId?: string;
  }) => Promise<void>;
}

export const ExportModal: React.FC<ExportModalProps> = ({
  open,
  initialDeviceId,
  onClose,
  onDownload,
}) => {
  const [scope, setScope] = useState<'all' | 'devices' | 'interference' | 'alerts' | 'audit'>(
    initialDeviceId ? 'devices' : 'all'
  );
  const [format, setFormat] = useState<'csv' | 'json' | 'cef'>('csv');
  const [deviceId, setDeviceId] = useState(initialDeviceId || '');
  const [busy, setBusy] = useState(false);

  React.useEffect(() => {
    if (initialDeviceId) {
      setScope('devices');
      setDeviceId(initialDeviceId);
    }
  }, [initialDeviceId]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onDownload({
        scope,
        format,
        deviceId: deviceId.trim() || undefined,
      });
      onClose();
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
              Export Security & Telemetry Logs
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Includes SHA-256 integrity verification header and audit trail record
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close export modal"
            className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 text-sm">
          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Log Dataset Scope
            </label>
            <select
              value={scope}
              onChange={(e) => setScope(e.target.value as typeof scope)}
              className="w-full px-3 py-2 text-sm bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
            >
              <option value="all">Complete Security Bundle (All Sources)</option>
              <option value="devices">Connected Device Activity Forensics</option>
              <option value="interference">RF Interference Events</option>
              <option value="alerts">Threat & Anomaly Alerts</option>
              <option value="audit">Chained Administrative Audit Log</option>
            </select>
          </div>

          {scope === 'devices' && (
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                Filter by Device Identifier (Optional)
              </label>
              <input
                type="text"
                value={deviceId}
                onChange={(e) => setDeviceId(e.target.value)}
                placeholder="e.g. SG-DEV-006R (leave blank for all devices)"
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Export Format
            </label>
            <div className="grid grid-cols-3 gap-2">
              {(
                [
                  { id: 'csv', label: 'CSV Table' },
                  { id: 'json', label: 'JSON Bundle' },
                  { id: 'cef', label: 'CEF Syslog' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setFormat(opt.id)}
                  className={`py-2 px-3 text-xs font-medium rounded-lg border transition-colors ${
                    format === opt.id
                      ? 'border-blue-600 bg-blue-600/10 text-blue-600 dark:text-blue-400'
                      : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          <div className="pt-2 flex items-center justify-end gap-2.5">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{busy ? 'Generating...' : 'Download Logs'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
