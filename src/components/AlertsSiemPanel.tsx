import React, { useState } from 'react';
import { Bell, CheckCircle2, Cloud, Plus, Send } from 'lucide-react';
import type { AlertRule, CloudIntegration, SecurityAlert, Severity } from '../types';

interface AlertsSiemPanelProps {
  alerts: SecurityAlert[];
  rules: AlertRule[];
  integrations: CloudIntegration[];
  pushPermission: NotificationPermission | 'unsupported';
  onRequestPushPermission: () => Promise<void>;
  onTestPushAlert: () => Promise<void>;
  onAcknowledgeAlert: (id: string) => Promise<void>;
  onCreateRule: (rule: {
    name: string;
    metric: AlertRule['metric'];
    operator: AlertRule['operator'];
    threshold: number;
    unit: string;
    severity: Severity;
    pushNotify: boolean;
    forwardToSiem: boolean;
  }) => Promise<void>;
  onToggleRule: (id: string, patch: Partial<AlertRule>) => Promise<void>;
  onUpdateIntegration: (
    id: string,
    patch: { endpointUrl?: string; enabled?: boolean; autoForwardSeverity?: 'medium' | 'high' | 'critical'; apiSecret?: string }
  ) => Promise<void>;
  onDispatchIntegration: (id: string) => Promise<string | null>;
}

const severityTextClass: Record<Severity, string> = {
  nominal: 'text-emerald-600 dark:text-emerald-400',
  low: 'text-slate-600 dark:text-slate-300',
  medium: 'text-amber-600 dark:text-amber-400',
  high: 'text-amber-600 dark:text-amber-400',
  critical: 'text-red-600 dark:text-red-400',
};

export const AlertsSiemPanel: React.FC<AlertsSiemPanelProps> = ({
  alerts,
  rules,
  integrations,
  pushPermission,
  onRequestPushPermission,
  onTestPushAlert,
  onAcknowledgeAlert,
  onCreateRule,
  onToggleRule,
  onUpdateIntegration,
  onDispatchIntegration,
}) => {
  const [showNewRule, setShowNewRule] = useState(false);
  const [ruleName, setRuleName] = useState('');
  const [metric, setMetric] = useState<AlertRule['metric']>('bandwidth_mbps');
  const [operator, setOperator] = useState<AlertRule['operator']>('gt');
  const [threshold, setThreshold] = useState('350');
  const [severity, setSeverity] = useState<Severity>('high');
  const [pushNotify, setPushNotify] = useState(true);
  const [forwardToSiem, setForwardToSiem] = useState(true);

  const [editingIntId, setEditingIntId] = useState<string | null>(null);
  const [endpointDraft, setEndpointDraft] = useState('');
  const [secretDraft, setSecretDraft] = useState('');
  const [dispatchReceipt, setDispatchReceipt] = useState<Record<string, string>>({});

  const metricUnitMap: Record<AlertRule['metric'], string> = {
    rssi_drop: 'dBm',
    interference_pct: '%',
    bandwidth_mbps: 'Mbps',
    unknown_device: 'event',
    unauthorized_access: 'attempt',
  };

  const handleSubmitRule = async (e: React.FormEvent) => {
    e.preventDefault();
    const num = Number(threshold);
    if (!ruleName.trim() || Number.isNaN(num)) return;
    await onCreateRule({
      name: ruleName.trim(),
      metric,
      operator,
      threshold: num,
      unit: metricUnitMap[metric],
      severity,
      pushNotify,
      forwardToSiem,
    });
    setRuleName('');
    setShowNewRule(false);
  };

  const handleSaveIntegration = async (id: string) => {
    await onUpdateIntegration(id, {
      endpointUrl: endpointDraft,
      apiSecret: secretDraft || undefined,
    });
    setEditingIntId(null);
    setSecretDraft('');
  };

  const handleDispatch = async (id: string) => {
    const receipt = await onDispatchIntegration(id);
    if (receipt) {
      setDispatchReceipt((prev) => ({ ...prev, [id]: receipt }));
    }
  };

  return (
    <div className="space-y-8">
      {/* Push Notification & Live Alert Center */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Real-Time Threat Detection & Push Alerts
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Browser push notifications:{' '}
              <span className="font-medium text-slate-800 dark:text-slate-200 capitalize">{pushPermission}</span>
              {' · '}
              {alerts.filter((a) => !a.acknowledged).length} unacknowledged alerts
            </p>
          </div>

          <div className="flex items-center gap-2.5">
            {pushPermission !== 'granted' && pushPermission !== 'unsupported' && (
              <button
                type="button"
                onClick={onRequestPushPermission}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <Bell className="w-3.5 h-3.5" />
                <span>Enable Push Notifications</span>
              </button>
            )}
            <button
              type="button"
              onClick={onTestPushAlert}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white transition-colors whitespace-nowrap shrink-0"
            >
              <Bell className="w-3.5 h-3.5" />
              <span>Send Test Threat Push</span>
            </button>
          </div>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-80 overflow-y-auto">
          {alerts.map((alert) => (
            <div key={alert.id} className="px-6 py-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className={`font-semibold uppercase tracking-wide ${severityTextClass[alert.severity]}`}>
                    {alert.severity}
                  </span>
                  <span aria-hidden="true" className="text-slate-400">·</span>
                  <span className="text-slate-600 dark:text-slate-300">{alert.category}</span>
                  {alert.deviceIdentifier && (
                    <>
                      <span aria-hidden="true" className="text-slate-400">·</span>
                      <span className="font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {alert.deviceIdentifier}
                      </span>
                    </>
                  )}
                  <span aria-hidden="true" className="text-slate-400">·</span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    {new Date(alert.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <div className="text-sm font-medium text-slate-900 dark:text-slate-100">{alert.title}</div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{alert.description}</p>
              </div>

              <div className="shrink-0">
                {alert.acknowledged ? (
                  <span className="inline-flex items-center gap-1 text-xs text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Acknowledged</span>
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => onAcknowledgeAlert(alert.id)}
                    className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
                  >
                    Acknowledge
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Customizable Anomaly Rules */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Customizable Traffic & RF Alert Rules
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Configure anomaly thresholds for automated push alerting and Cloud SIEM escalation
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowNewRule((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:opacity-90 transition-opacity whitespace-nowrap shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{showNewRule ? 'Close Form' : 'Add Alert Rule'}</span>
          </button>
        </div>

        {showNewRule && (
          <form
            onSubmit={handleSubmitRule}
            className="p-6 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 grid grid-cols-1 md:grid-cols-6 gap-4 items-end"
          >
            <div className="md:col-span-2">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Rule Name
              </label>
              <input
                type="text"
                required
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="e.g. Guest VLAN Exfiltration Burst"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Metric</label>
              <select
                value={metric}
                onChange={(e) => setMetric(e.target.value as AlertRule['metric'])}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              >
                <option value="bandwidth_mbps">Bandwidth (Mbps)</option>
                <option value="interference_pct">RF Interference (%)</option>
                <option value="rssi_drop">Signal RSSI (dBm)</option>
                <option value="unknown_device">Unknown Device</option>
                <option value="unauthorized_access">Unauthorized Access</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Condition & Threshold
              </label>
              <div className="flex gap-1.5">
                <select
                  value={operator}
                  onChange={(e) => setOperator(e.target.value as AlertRule['operator'])}
                  className="px-2 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                >
                  <option value="gt">&gt;</option>
                  <option value="lt">&lt;</option>
                  <option value="eq">=</option>
                </select>
                <input
                  type="number"
                  required
                  value={threshold}
                  onChange={(e) => setThreshold(e.target.value)}
                  className="w-full px-2.5 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">Severity</label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div className="space-y-1 text-xs text-slate-600 dark:text-slate-300">
                <label className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={pushNotify}
                    onChange={(e) => setPushNotify(e.target.checked)}
                  />
                  <span>Push</span>
                </label>
                <label className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={forwardToSiem}
                    onChange={(e) => setForwardToSiem(e.target.checked)}
                  />
                  <span>SIEM</span>
                </label>
              </div>
              <button
                type="submit"
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white whitespace-nowrap shrink-0"
              >
                Save Rule
              </button>
            </div>
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-6">Rule Name</th>
                <th className="py-2.5 px-4">Condition</th>
                <th className="py-2.5 px-4">Severity</th>
                <th className="py-2.5 px-4">Push</th>
                <th className="py-2.5 px-4">Cloud SIEM</th>
                <th className="py-2.5 px-6 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {rules.map((r) => (
                <tr key={r.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-6 font-medium text-slate-900 dark:text-slate-100">{r.name}</td>
                  <td className="py-3 px-4 font-mono tabular-nums text-xs text-slate-600 dark:text-slate-300">
                    {r.metric} {r.operator === 'gt' ? '>' : r.operator === 'lt' ? '<' : '='} {r.threshold} {r.unit}
                  </td>
                  <td className={`py-3 px-4 text-xs font-medium capitalize ${severityTextClass[r.severity]}`}>
                    {r.severity}
                  </td>
                  <td className="py-3 px-4">
                    <button
                      type="button"
                      onClick={() => onToggleRule(r.id, { pushNotify: !r.pushNotify })}
                      className="text-xs font-medium text-slate-700 dark:text-slate-300 hover:underline"
                    >
                      {r.pushNotify ? 'Enabled' : 'Off'}
                    </button>
                  </td>
                  <td className="py-3 px-4">
                    <button
                      type="button"
                      onClick={() => onToggleRule(r.id, { forwardToSiem: !r.forwardToSiem })}
                      className="text-xs font-medium text-slate-700 dark:text-slate-300 hover:underline"
                    >
                      {r.forwardToSiem ? 'Forwarding' : 'Off'}
                    </button>
                  </td>
                  <td className="py-3 px-6 text-right">
                    <button
                      type="button"
                      onClick={() => onToggleRule(r.id, { enabled: !r.enabled })}
                      className={`text-xs font-medium px-2.5 py-1 rounded-md border transition-colors ${
                        r.enabled
                          ? 'border-emerald-500/30 text-emerald-600 dark:text-emerald-400'
                          : 'border-slate-300 dark:border-slate-700 text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {r.enabled ? 'Active' : 'Paused'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Cloud Security API Integrations */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Cloud Security & SIEM API Connectors
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Outbound HTTPS-only endpoints protected by server-side SSRF validation and HMAC-SHA256 signing
          </p>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-slate-800">
          {integrations.map((item) => {
            const isEditing = editingIntId === item.id;
            return (
              <div key={item.id} className="p-6 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2.5">
                      <Cloud className="w-4 h-4 text-blue-500" />
                      <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {item.provider}
                      </span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        · {item.authMode} · Min Severity: {item.autoForwardSeverity}
                      </span>
                    </div>
                    <div className="font-mono text-xs text-slate-600 dark:text-slate-400 break-all">
                      {item.endpointUrl}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                      Credential: {item.secretMasked} · Events Dispatched: {item.eventsDispatched} · Status:{' '}
                      <span
                        className={
                          item.enabled
                            ? 'text-emerald-600 dark:text-emerald-400 font-medium'
                            : 'text-slate-500 dark:text-slate-400'
                        }
                      >
                        {item.lastStatus}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => onUpdateIntegration(item.id, { enabled: !item.enabled })}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      {item.enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setEditingIntId(isEditing ? null : item.id);
                        setEndpointDraft(item.endpointUrl);
                        setSecretDraft('');
                      }}
                      className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                    >
                      {isEditing ? 'Cancel' : 'Configure'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDispatch(item.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white transition-colors whitespace-nowrap"
                    >
                      <Send className="w-3.5 h-3.5" />
                      <span>Test Dispatch</span>
                    </button>
                  </div>
                </div>

                {dispatchReceipt[item.id] && (
                  <div className="text-xs font-mono text-emerald-600 dark:text-emerald-400">
                    {dispatchReceipt[item.id]}
                  </div>
                )}

                {isEditing && (
                  <div className="pt-3 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                    <div className="md:col-span-1">
                      <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                        HTTPS Endpoint URL
                      </label>
                      <input
                        type="url"
                        value={endpointDraft}
                        onChange={(e) => setEndpointDraft(e.target.value)}
                        className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-xs text-slate-600 dark:text-slate-400 mb-1">
                        API Key / Token (Stored Server-Side)
                      </label>
                      <input
                        type="password"
                        value={secretDraft}
                        onChange={(e) => setSecretDraft(e.target.value)}
                        placeholder="Leave blank to keep existing"
                        className="w-full px-3 py-1.5 text-xs font-mono bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100"
                      />
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="button"
                        onClick={() => handleSaveIntegration(item.id)}
                        className="px-4 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900"
                      >
                        Save Connector
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
