export type WifiBand = '2.4GHz' | '5GHz' | '6GHz';

export type Severity = 'nominal' | 'low' | 'medium' | 'high' | 'critical';

export type RbacRoleId =
  | 'super_admin'
  | 'security_analyst'
  | 'network_engineer'
  | 'compliance_auditor'
  | 'department_viewer';

export type Permission =
  | 'telemetry:read'
  | 'devices:quarantine'
  | 'alerts:manage'
  | 'logs:export'
  | 'rbac:admin'
  | 'sso:configure'
  | 'integrations:manage'
  | 'vuln:scan'
  | 'backups:manage'
  | 'audit:read';

export type Department =
  | 'Global HQ'
  | 'SecOps'
  | 'Network Engineering'
  | 'Cloud Infrastructure'
  | 'Compliance & Audit'
  | 'R&D Lab';

export interface SignalSample {
  timestamp: string;
  rssiDbm: number;
  noiseFloorDbm: number;
  snrDb: number;
  utilizationPct: number;
  throughputMbps: number;
  interferencePct: number;
}

export interface SpectrumChannel {
  channel: number;
  band: WifiBand;
  centerFreqMhz: number;
  widthMhz: number;
  noiseFloorDbm: number;
  signalPeakDbm: number;
  utilizationPct: number;
  apCount: number;
  interferenceSource: string | null;
}

export interface InterferenceSource {
  id: string;
  name: string;
  classification: 'Non-802.11 RF' | 'Co-Channel Overlap' | 'Rogue Beacon' | 'FHSS Narrowband' | 'DFS Radar';
  band: WifiBand;
  channel: number;
  frequencyMhz: number;
  attenuationDb: number;
  confidencePct: number;
  severity: Severity;
  detectedAt: string;
  lastSeenAt: string;
  mitigated: boolean;
  mitigationNote: string;
}

export interface DeviceActivityEvent {
  id: string;
  timestamp: string;
  category: 'DNS' | 'TLS' | 'HTTP' | 'DHCP' | 'Auth' | 'Transfer' | 'Policy';
  protocol: string;
  destination: string;
  port: number;
  bytesOut: number;
  bytesIn: number;
  summary: string;
  flagged: boolean;
}

export interface ConnectedDevice {
  id: string;
  deviceIdentifier: string;
  hostname: string;
  macAddress: string;
  vendor: string;
  deviceType: 'Workstation' | 'Mobile' | 'IoT Sensor' | 'Server' | 'Access Point' | 'Unknown';
  ipAddress: string;
  ipv6Address: string;
  ssid: string;
  band: WifiBand;
  channel: number;
  rssiDbm: number;
  noiseDbm: number;
  snrDb: number;
  txRateMbps: number;
  rxRateMbps: number;
  bytesSentMb: number;
  bytesReceivedMb: number;
  encryption: 'WPA3-Enterprise 192-bit' | 'WPA3-SAE' | 'WPA2-Enterprise' | 'Open / Unencrypted';
  department: Department;
  status: 'connected' | 'throttled' | 'quarantined';
  riskLevel: Severity;
  firstSeen: string;
  lastActive: string;
  activities: DeviceActivityEvent[];
}

export interface HostInterfaceInfo {
  name: string;
  address: string;
  netmask: string;
  family: string;
  mac: string;
  internal: boolean;
}

export interface AlertRule {
  id: string;
  name: string;
  metric: 'rssi_drop' | 'interference_pct' | 'bandwidth_mbps' | 'unknown_device' | 'unauthorized_access';
  operator: 'lt' | 'gt' | 'eq';
  threshold: number;
  unit: string;
  severity: Severity;
  enabled: boolean;
  pushNotify: boolean;
  forwardToSiem: boolean;
  lastTriggeredAt: string | null;
}

export interface SecurityAlert {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  category: 'RF Interference' | 'Traffic Anomaly' | 'Rogue Device' | 'Unauthorized Access' | 'Vulnerability';
  deviceIdentifier?: string;
  timestamp: string;
  acknowledged: boolean;
  pushDispatched: boolean;
}

export interface CloudIntegration {
  id: string;
  provider: 'AWS Security Hub' | 'CrowdStrike Falcon' | 'Splunk HEC' | 'Datadog Cloud SIEM';
  endpointUrl: string;
  authMode: 'Bearer Token' | 'HMAC-SHA256' | 'API Key Header';
  hasSecretConfigured: boolean;
  secretMasked: string;
  enabled: boolean;
  autoForwardSeverity: 'medium' | 'high' | 'critical';
  lastSyncAt: string | null;
  lastStatus: 'Connected' | 'Standby' | 'Error';
  eventsDispatched: number;
}

export interface RbacRole {
  id: RbacRoleId;
  name: string;
  description: string;
  hierarchyLevel: number;
  permissions: Permission[];
}

export interface EnterpriseUser {
  id: string;
  email: string;
  fullName: string;
  roleId: RbacRoleId;
  department: Department;
  authSource: 'Local Admin' | 'SAML 2.0' | 'OIDC';
  mfaEnabled: boolean;
  status: 'active' | 'suspended';
  lastLoginAt: string;
}

export interface SsoConfig {
  protocol: 'SAML 2.0' | 'OIDC';
  providerName: string;
  enabled: boolean;
  enforceForDepartments: Department[];
  samlEntityId: string;
  samlSsoUrl: string;
  samlCertFingerprint: string;
  oidcIssuerUrl: string;
  oidcClientId: string;
  defaultMappedRole: RbacRoleId;
  lastVerifiedAt: string | null;
}

export interface AuditLogEntry {
  id: string;
  sequence: number;
  timestamp: string;
  actorEmail: string;
  actorRole: string;
  department: string;
  sourceIp: string;
  action: string;
  resource: string;
  outcome: 'ALLOWED' | 'DENIED';
  details: string;
  integrityHash: string;
  prevHash: string;
}

export interface Soc2Control {
  code: string;
  category: 'Security' | 'Availability' | 'Confidentiality' | 'Privacy';
  title: string;
  description: string;
  status: 'Compliant' | 'Attention Needed';
  automatedEvidence: string;
  lastCheckedAt: string;
}

export interface VulnerabilityFinding {
  id: string;
  title: string;
  category: 'Wireless RF' | 'Access Control' | 'Encryption' | 'API Boundary' | 'Endpoint';
  severity: Severity;
  cwe: string;
  affectedAsset: string;
  status: 'Open' | 'Remediated' | 'Mitigated';
  remediation: string;
  discoveredAt: string;
}

export interface PenTestRun {
  id: string;
  startedAt: string;
  completedAt: string;
  initiatedBy: string;
  suite: string;
  checksRun: number;
  passed: number;
  findingsCount: number;
  summary: string;
}

export interface EncryptedBackupSnapshot {
  id: string;
  createdAt: string;
  trigger: 'Scheduled Daily' | 'Manual';
  cipher: 'AES-256-GCM';
  keyId: string;
  sizeBytes: number;
  sha256Digest: string;
  storageRegion: string;
  status: 'Verified' | 'Restorable';
}

export interface AuthSession {
  token: string;
  user: EnterpriseUser;
  permissions: Permission[];
}

export interface TelemetrySnapshot {
  timestamp: string;
  hostname: string;
  hostInterfaces: HostInterfaceInfo[];
  activeBand: WifiBand;
  summary: {
    avgRssiDbm: number;
    noiseFloorDbm: number;
    snrDb: number;
    channelUtilizationPct: number;
    interferenceIndexPct: number;
    activeDevicesCount: number;
    quarantinedCount: number;
    unacknowledgedAlertsCount: number;
    throughputMbps: number;
  };
  signalHistory: SignalSample[];
  spectrumChannels: SpectrumChannel[];
  interferenceSources: InterferenceSource[];
  devices: ConnectedDevice[];
  alerts: SecurityAlert[];
}
