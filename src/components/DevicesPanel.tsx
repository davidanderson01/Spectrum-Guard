import React, { useMemo, useState } from 'react';
import { Download, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { ConnectedDevice, WifiBand } from '../types';

interface DevicesPanelProps {
  devices: ConnectedDevice[];
  selectedDeviceId: string | null;
  onSelectDevice: (id: string) => void;
  onChangeDeviceStatus: (deviceId: string, status: 'connected' | 'throttled' | 'quarantined') => Promise<void>;
  onExportDeviceLogs: (deviceIdentifier: string) => void;
}

const riskTextColor: Record<string, string> = {
  nominal: 'text-emerald-600 dark:text-emerald-400',
  low: 'text-slate-600 dark:text-slate-300',
  medium: 'text-amber-600 dark:text-amber-400',
  high: 'text-amber-600 dark:text-amber-400',
  critical: 'text-red-600 dark:text-red-400',
};

const statusLabelMap: Record<ConnectedDevice['status'], { label: string; className: string }> = {
  connected: { label: 'Connected', className: 'text-emerald-600 dark:text-emerald-400' },
  throttled: { label: 'Throttled', className: 'text-amber-600 dark:text-amber-400' },
  quarantined: { label: 'Quarantined', className: 'text-red-600 dark:text-red-400' },
};

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const DevicesPanel: React.FC<DevicesPanelProps> = ({
  devices,
  selectedDeviceId,
  onSelectDevice,
  onChangeDeviceStatus,
  onExportDeviceLogs,
}) => {
  const [query, setQuery] = useState('');
  const [bandFilter, setBandFilter] = useState<'all' | WifiBand>('all');
  const [activityFilter, setActivityFilter] = useState<'all' | 'flagged'>('all');
  const [pendingDeviceId, setPendingDeviceId] = useState<string | null>(null);

  const filteredDevices = useMemo(() => {
    const q = query.trim().toLowerCase();
    return devices.filter((d) => {
      if (bandFilter !== 'all' && d.band !== bandFilter) return false;
      if (!q) return true;
      return (
        d.deviceIdentifier.toLowerCase().includes(q) ||
        d.hostname.toLowerCase().includes(q) ||
        d.macAddress.toLowerCase().includes(q) ||
        d.ipAddress.toLowerCase().includes(q) ||
        d.vendor.toLowerCase().includes(q) ||
        d.department.toLowerCase().includes(q)
      );
    });
  }, [devices, query, bandFilter]);

  const activeDevice =
    devices.find((d) => d.id === selectedDeviceId) || filteredDevices[0] || devices[0] || null;

  const visibleActivities = useMemo(() => {
    if (!activeDevice) return [];
    if (activityFilter === 'flagged') {
      return activeDevice.activities.filter((a) => a.flagged);
    }
    return activeDevice.activities;
  }, [activeDevice, activityFilter]);

  const handleStatusChange = async (id: string, nextStatus: 'connected' | 'throttled' | 'quarantined') => {
    setPendingDeviceId(id);
    try {
      await onChangeDeviceStatus(id, nextStatus);
    } finally {
      setPendingDeviceId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Search & Band Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="relative flex-1 min-w-[260px] max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by Device Identifier, MAC, IP, or hostname..."
            className="w-full pl-9 pr-3 py-2 text-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
          />
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
          {(['all', '2.4GHz', '5GHz', '6GHz'] as const).map((band) => (
            <button
              key={band}
              type="button"
              onClick={() => setBandFilter(band)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                bandFilter === band
                  ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {band === 'all' ? 'All Bands' : band}
            </button>
          ))}
        </div>
      </div>

      {/* Connected Devices Directory + Per-Device Activity Forensic Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Connected Devices Table */}
        <div className="xl:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Detected Connected Devices
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Select any device to inspect its identifier and real-time network activity
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
              {filteredDevices.length} of {devices.length} endpoints
            </span>
          </div>

          {filteredDevices.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
              No connected devices match the current search or band filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4">Device Identifier</th>
                    <th className="py-2.5 px-3">Network & Band</th>
                    <th className="py-2.5 px-3 text-right">Signal</th>
                    <th className="py-2.5 px-3 text-right">Rate</th>
                    <th className="py-2.5 px-4 text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                  {filteredDevices.map((dev) => {
                    const isSelected = activeDevice?.id === dev.id;
                    const st = statusLabelMap[dev.status];
                    return (
                      <tr
                        key={dev.id}
                        onClick={() => onSelectDevice(dev.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-blue-50/70 dark:bg-blue-950/35'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <td className="py-3 px-4">
                          <div className="font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                            {dev.deviceIdentifier}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[200px]">
                            {dev.hostname} · {dev.vendor}
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <div className="font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                            {dev.ipAddress}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            {dev.band} · Ch {dev.channel}
                          </div>
                        </td>
                        <td className="py-3 px-3 text-right font-mono tabular-nums">
                          <div className="text-slate-900 dark:text-slate-100">{dev.rssiDbm} dBm</div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">SNR {dev.snrDb} dB</div>
                        </td>
                        <td className="py-3 px-3 text-right font-mono tabular-nums text-xs text-slate-700 dark:text-slate-300">
                          {dev.txRateMbps} Mbps
                        </td>
                        <td className="py-3 px-4 text-right">
                          <div className={`text-xs font-medium ${st.className}`}>{st.label}</div>
                          <div className={`text-xs capitalize ${riskTextColor[dev.riskLevel] || ''}`}>
                            {dev.riskLevel} risk
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right: Device Identifier & Activity Log Inspector */}
        <div className="xl:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          {activeDevice ? (
            <>
              <div className="p-5 border-b border-slate-200 dark:border-slate-800 space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">Device Identifier</div>
                    <h3 className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                      {activeDevice.deviceIdentifier}
                    </h3>
                    <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
                      {activeDevice.hostname} · {activeDevice.deviceType} · {activeDevice.department}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onExportDeviceLogs(activeDevice.deviceIdentifier)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export Device Logs</span>
                  </button>
                </div>

                {/* Key Identifiers Grid */}
                <div className="grid grid-cols-2 gap-x-4 gap-y-2.5 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs">
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">MAC Address</div>
                    <div className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                      {activeDevice.macAddress}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">IPv4 / IPv6</div>
                    <div className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5 truncate">
                      {activeDevice.ipAddress}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">SSID & Encryption</div>
                    <div className="text-slate-900 dark:text-slate-100 mt-0.5 truncate">
                      {activeDevice.ssid} · {activeDevice.encryption}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-500 dark:text-slate-400">Volume (Tx / Rx)</div>
                    <div className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                      {activeDevice.bytesSentMb.toFixed(1)} MB / {activeDevice.bytesReceivedMb.toFixed(1)} MB
                    </div>
                  </div>
                </div>

                {/* Device Mitigation Actions */}
                <div className="flex flex-wrap items-center gap-2 pt-2">
                  <button
                    type="button"
                    disabled={pendingDeviceId === activeDevice.id || activeDevice.status === 'connected'}
                    onClick={() => handleStatusChange(activeDevice.id, 'connected')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-45 transition-colors whitespace-nowrap shrink-0"
                  >
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                    <span>Authorize</span>
                  </button>
                  <button
                    type="button"
                    disabled={pendingDeviceId === activeDevice.id || activeDevice.status === 'throttled'}
                    onClick={() => handleStatusChange(activeDevice.id, 'throttled')}
                    className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/40 disabled:opacity-45 transition-colors whitespace-nowrap shrink-0"
                  >
                    Throttle Bandwidth
                  </button>
                  <button
                    type="button"
                    disabled={pendingDeviceId === activeDevice.id || activeDevice.status === 'quarantined'}
                    onClick={() => handleStatusChange(activeDevice.id, 'quarantined')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-red-600 hover:bg-red-700 text-white disabled:opacity-45 transition-colors whitespace-nowrap shrink-0"
                  >
                    <ShieldAlert className="w-3.5 h-3.5" />
                    <span>Quarantine Endpoint</span>
                  </button>
                </div>
              </div>

              {/* Activity Timeline Header */}
              <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  Device Activity & Behavioral Trace ({visibleActivities.length})
                </div>
                <div className="flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-800 rounded-md">
                  <button
                    type="button"
                    onClick={() => setActivityFilter('all')}
                    className={`px-2 py-1 text-xs rounded transition-colors ${
                      activityFilter === 'all'
                        ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-slate-100'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    All Activity
                  </button>
                  <button
                    type="button"
                    onClick={() => setActivityFilter('flagged')}
                    className={`px-2 py-1 text-xs rounded transition-colors ${
                      activityFilter === 'flagged'
                        ? 'bg-white dark:bg-slate-700 text-slate-900 dark:text-slate-100'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    Flagged Only
                  </button>
                </div>
              </div>

              <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[420px] overflow-y-auto">
                {visibleActivities.length === 0 ? (
                  <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
                    No matching activity events recorded for this device.
                  </div>
                ) : (
                  visibleActivities.map((act) => (
                    <div key={act.id} className="px-5 py-3.5 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-3">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {act.category} · {act.protocol}
                          {act.flagged && (
                            <span className="ml-2 text-red-600 dark:text-red-400 font-semibold">
                              Flagged Anomaly
                            </span>
                          )}
                        </div>
                        <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                          {new Date(act.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">{act.summary}</p>
                      <div className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        Dest {act.destination}
                        {act.port > 0 ? `:${act.port}` : ''} · Out {formatBytes(act.bytesOut)} · In{' '}
                        {formatBytes(act.bytesIn)}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </>
          ) : (
            <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
              Select a connected device to inspect its identifier and activity trace.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
