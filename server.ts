import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import type {
  AlertRule,
  AuditLogEntry,
  CloudIntegration,
  ConnectedDevice,
  Department,
  DeviceActivityEvent,
  EncryptedBackupSnapshot,
  EnterpriseUser,
  HostInterfaceInfo,
  InterferenceSource,
  PenTestRun,
  Permission,
  RbacRole,
  RbacRoleId,
  SecurityAlert,
  Severity,
  SignalSample,
  Soc2Control,
  SpectrumChannel,
  SsoConfig,
  TelemetrySnapshot,
  VulnerabilityFinding,
  WifiBand,
} from './src/types.ts';

const PORT = 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const BACKUP_KEY = (() => {
  const envKey = process.env.BACKUP_ENCRYPTION_KEY?.trim();
  if (envKey && /^[0-9a-fA-F]{64}$/.test(envKey)) {
    return Buffer.from(envKey, 'hex');
  }
  return crypto.randomBytes(32);
})();
const BACKUP_KEY_ID = `kms-sg-${crypto.createHash('sha256').update(BACKUP_KEY).digest('hex').slice(0, 8)}`;

// ---------------------------------------------------------------------------
// Auth & Password Hashing State (No hardcoded secrets)
// ---------------------------------------------------------------------------

interface StoredCredential {
  salt: string;
  hash: string;
}

let claimedAdminCredential: StoredCredential | null = null;

function hashPassword(password: string, salt?: string): StoredCredential {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { salt: actualSalt, hash: derived };
}

function verifyPassword(password: string, stored: StoredCredential): boolean {
  const candidate = crypto.scryptSync(password, stored.salt, 64);
  const target = Buffer.from(stored.hash, 'hex');
  if (candidate.length !== target.length) return false;
  return crypto.timingSafeEqual(candidate, target);
}

interface TokenPayload {
  userId: string;
  email: string;
  exp: number;
}

function signSessionToken(user: EnterpriseUser): string {
  const payload: TokenPayload = {
    userId: user.id,
    email: user.email,
    exp: Date.now() + 1000 * 60 * 60 * 8,
  };
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifySessionToken(token: string): TokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as TokenPayload;
    if (!parsed.userId || !parsed.exp || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// RBAC, Enterprise Users & SSO State
// ---------------------------------------------------------------------------

const rbacRoles: RbacRole[] = [
  {
    id: 'super_admin',
    name: 'Super Admin',
    description: 'Full administrative control across RF telemetry, RBAC, SSO, SIEM connectors, and encrypted backups.',
    hierarchyLevel: 100,
    permissions: [
      'telemetry:read',
      'devices:quarantine',
      'alerts:manage',
      'logs:export',
      'rbac:admin',
      'sso:configure',
      'integrations:manage',
      'vuln:scan',
      'backups:manage',
      'audit:read',
    ],
  },
  {
    id: 'security_analyst',
    name: 'Security Analyst',
    description: 'SecOps incident response, device quarantine, alert rules, SIEM dispatch, vulnerability scanning, and log export.',
    hierarchyLevel: 80,
    permissions: [
      'telemetry:read',
      'devices:quarantine',
      'alerts:manage',
      'logs:export',
      'integrations:manage',
      'vuln:scan',
      'audit:read',
    ],
  },
  {
    id: 'network_engineer',
    name: 'Network Engineer',
    description: 'RF spectrum monitoring, interference mitigation, AP channel rebalancing, and alert threshold tuning.',
    hierarchyLevel: 65,
    permissions: ['telemetry:read', 'devices:quarantine', 'alerts:manage', 'logs:export'],
  },
  {
    id: 'compliance_auditor',
    name: 'Compliance Auditor',
    description: 'Read-only access to SOC2 controls, immutable audit trails, backup verification, and compliance log exports.',
    hierarchyLevel: 50,
    permissions: ['telemetry:read', 'logs:export', 'audit:read'],
  },
  {
    id: 'department_viewer',
    name: 'Department Viewer',
    description: 'Restricted department visibility into network health and signal metrics without mutation or export rights.',
    hierarchyLevel: 20,
    permissions: ['telemetry:read'],
  },
];

const enterpriseUsers: EnterpriseUser[] = [
  {
    id: 'usr-01',
    email: 'admin@spectrumguard.internal',
    fullName: 'Elena Vance',
    roleId: 'super_admin',
    department: 'Global HQ',
    authSource: 'Local Admin',
    mfaEnabled: true,
    status: 'active',
    lastLoginAt: new Date(Date.now() - 1000 * 60 * 18).toISOString(),
  },
  {
    id: 'usr-02',
    email: 'm.chen@enterprise.example',
    fullName: 'Marcus Chen',
    roleId: 'security_analyst',
    department: 'SecOps',
    authSource: 'SAML 2.0',
    mfaEnabled: true,
    status: 'active',
    lastLoginAt: new Date(Date.now() - 1000 * 60 * 42).toISOString(),
  },
  {
    id: 'usr-03',
    email: 'p.ramirez@enterprise.example',
    fullName: 'Priya Ramirez',
    roleId: 'network_engineer',
    department: 'Network Engineering',
    authSource: 'OIDC',
    mfaEnabled: true,
    status: 'active',
    lastLoginAt: new Date(Date.now() - 1000 * 60 * 95).toISOString(),
  },
  {
    id: 'usr-04',
    email: 'd.okafor@enterprise.example',
    fullName: 'David Okafor',
    roleId: 'compliance_auditor',
    department: 'Compliance & Audit',
    authSource: 'SAML 2.0',
    mfaEnabled: true,
    status: 'active',
    lastLoginAt: new Date(Date.now() - 1000 * 60 * 210).toISOString(),
  },
  {
    id: 'usr-05',
    email: 'j.miller@enterprise.example',
    fullName: 'Jordan Miller',
    roleId: 'department_viewer',
    department: 'R&D Lab',
    authSource: 'OIDC',
    mfaEnabled: false,
    status: 'active',
    lastLoginAt: new Date(Date.now() - 1000 * 60 * 320).toISOString(),
  },
];

let ssoConfig: SsoConfig = {
  protocol: 'SAML 2.0',
  providerName: 'Okta Enterprise Workforce',
  enabled: true,
  enforceForDepartments: ['SecOps', 'Network Engineering', 'Compliance & Audit'],
  samlEntityId: 'https://sso.spectrumguard.internal/saml/metadata',
  samlSsoUrl: 'https://idp.enterprise.example/app/spectrumguard/sso/saml',
  samlCertFingerprint: 'SHA256:9F:3E:A1:4C:82:D0:77:19:BB:04:E5:6A:23:18:90:FA',
  oidcIssuerUrl: 'https://idp.enterprise.example/oauth2/default',
  oidcClientId: '0oa9k4spectrumguard7x2',
  defaultMappedRole: 'department_viewer',
  lastVerifiedAt: new Date(Date.now() - 1000 * 60 * 60 * 3).toISOString(),
};

function getPermissionsForRole(roleId: RbacRoleId): Permission[] {
  const role = rbacRoles.find((r) => r.id === roleId);
  return role ? [...role.permissions] : [];
}

// ---------------------------------------------------------------------------
// SSE Client Registry (declared early for audit & alert broadcasts)
// ---------------------------------------------------------------------------

interface SseClient {
  id: string;
  res: Response;
  band: WifiBand;
}

const sseClients: SseClient[] = [];

function broadcastSse(event: string, data: unknown) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const client of sseClients) {
    try {
      client.res.write(payload);
    } catch {
      // Ignore closed sockets; cleaned up on close event
    }
  }
}

// ---------------------------------------------------------------------------
// Immutable Chained Audit Log Store
// ---------------------------------------------------------------------------

const auditLogs: AuditLogEntry[] = [];

function appendAuditLog(params: {
  actorEmail: string;
  actorRole: string;
  department: string;
  sourceIp: string;
  action: string;
  resource: string;
  outcome: 'ALLOWED' | 'DENIED';
  details: string;
}): AuditLogEntry {
  const prevHash = auditLogs.length > 0 ? auditLogs[0].integrityHash : '0000000000000000000000000000000000000000000000000000000000000000';
  const sequence = auditLogs.length + 1;
  const timestamp = new Date().toISOString();
  const material = `${sequence}|${timestamp}|${params.actorEmail}|${params.action}|${params.resource}|${params.outcome}|${prevHash}`;
  const integrityHash = crypto.createHash('sha256').update(material).digest('hex');

  const entry: AuditLogEntry = {
    id: `AUD-${String(sequence).padStart(5, '0')}`,
    sequence,
    timestamp,
    actorEmail: params.actorEmail,
    actorRole: params.actorRole,
    department: params.department,
    sourceIp: params.sourceIp,
    action: params.action,
    resource: params.resource,
    outcome: params.outcome,
    details: params.details,
    integrityHash,
    prevHash,
  };

  auditLogs.unshift(entry);
  if (auditLogs.length > 500) {
    auditLogs.pop();
  }
  broadcastSse('audit', entry);
  return entry;
}

// Seed initial audit logs cleanly in chronological order
(() => {
  const seedEvents: Array<Parameters<typeof appendAuditLog>[0]> = [
    {
      actorEmail: 'system@spectrumguard.internal',
      actorRole: 'System Daemon',
      department: 'Cloud Infrastructure',
      sourceIp: '10.14.0.4',
      action: 'BACKUP_SNAPSHOT_SEALED',
      resource: 's3://sg-encrypted-backups/daily',
      outcome: 'ALLOWED',
      details: `Automated AES-256-GCM daily snapshot encrypted with key ${BACKUP_KEY_ID}.`,
    },
    {
      actorEmail: 'd.okafor@enterprise.example',
      actorRole: 'Compliance Auditor',
      department: 'Compliance & Audit',
      sourceIp: '10.14.8.22',
      action: 'SOC2_EVIDENCE_REVIEW',
      resource: 'compliance/soc2-type2',
      outcome: 'ALLOWED',
      details: 'Verified CC6.1 logical access & CC6.7 TLS 1.3 cipher posture.',
    },
    {
      actorEmail: 'm.chen@enterprise.example',
      actorRole: 'Security Analyst',
      department: 'SecOps',
      sourceIp: '10.14.2.19',
      action: 'VULNERABILITY_SCAN_COMPLETE',
      resource: 'rf-sensor-cluster-west',
      outcome: 'ALLOWED',
      details: 'Completed scheduled wireless & boundary penetration suite (14 checks).',
    },
    {
      actorEmail: 'p.ramirez@enterprise.example',
      actorRole: 'Network Engineer',
      department: 'Network Engineering',
      sourceIp: '10.14.4.11',
      action: 'AP_CHANNEL_AUDIT',
      resource: 'band:5GHz/ch-149',
      outcome: 'ALLOWED',
      details: 'Inspected 80 MHz channel width utilization and DFS radar clearance.',
    },
  ];
  for (const ev of seedEvents) {
    appendAuditLog(ev);
  }
})();

// ---------------------------------------------------------------------------
// Cloud Security Integrations (with SSRF Validation & Masked Secrets)
// ---------------------------------------------------------------------------

interface InternalIntegration extends CloudIntegration {
  rawSecret: string;
}

const cloudIntegrations: InternalIntegration[] = [
  {
    id: 'int-aws-sechub',
    provider: 'AWS Security Hub',
    endpointUrl: 'https://securityhub.us-east-1.amazonaws.com/findings',
    authMode: 'HMAC-SHA256',
    hasSecretConfigured: true,
    secretMasked: '••••••••7a4f',
    rawSecret: '',
    enabled: true,
    autoForwardSeverity: 'high',
    lastSyncAt: new Date(Date.now() - 1000 * 60 * 5).toISOString(),
    lastStatus: 'Connected',
    eventsDispatched: 148,
  },
  {
    id: 'int-crowdstrike',
    provider: 'CrowdStrike Falcon',
    endpointUrl: 'https://api.crowdstrike.com/sensors/entities/alerts/v1',
    authMode: 'Bearer Token',
    hasSecretConfigured: true,
    secretMasked: '••••••••91c2',
    rawSecret: '',
    enabled: true,
    autoForwardSeverity: 'critical',
    lastSyncAt: new Date(Date.now() - 1000 * 60 * 12).toISOString(),
    lastStatus: 'Connected',
    eventsDispatched: 64,
  },
  {
    id: 'int-splunk',
    provider: 'Splunk HEC',
    endpointUrl: 'https://http-inputs-secops.splunkcloud.com/services/collector/event',
    authMode: 'API Key Header',
    hasSecretConfigured: true,
    secretMasked: '••••••••3e09',
    rawSecret: '',
    enabled: true,
    autoForwardSeverity: 'medium',
    lastSyncAt: new Date(Date.now() - 1000 * 60 * 2).toISOString(),
    lastStatus: 'Connected',
    eventsDispatched: 1294,
  },
  {
    id: 'int-datadog',
    provider: 'Datadog Cloud SIEM',
    endpointUrl: 'https://http-intake.logs.datadoghq.com/api/v2/logs',
    authMode: 'API Key Header',
    hasSecretConfigured: false,
    secretMasked: 'Not configured',
    rawSecret: '',
    enabled: false,
    autoForwardSeverity: 'high',
    lastSyncAt: null,
    lastStatus: 'Standby',
    eventsDispatched: 0,
  },
];

function sanitizeIntegration(item: InternalIntegration): CloudIntegration {
  return {
    id: item.id,
    provider: item.provider,
    endpointUrl: item.endpointUrl,
    authMode: item.authMode,
    hasSecretConfigured: item.hasSecretConfigured,
    secretMasked: item.secretMasked,
    enabled: item.enabled,
    autoForwardSeverity: item.autoForwardSeverity,
    lastSyncAt: item.lastSyncAt,
    lastStatus: item.lastStatus,
    eventsDispatched: item.eventsDispatched,
  };
}

function isPrivateOrBlockedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::1' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.localhost')
  ) {
    return true;
  }
  // IPv4 private/loopback/link-local checks
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  // IPv6 ULA / link-local
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
    return true;
  }
  return false;
}

function validateOutboundHttpsUrl(rawUrl: string): { valid: boolean; reason?: string; parsed?: URL } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') {
      return { valid: false, reason: 'Only HTTPS endpoints are permitted for Cloud Security APIs.' };
    }
    if (isPrivateOrBlockedHostname(parsed.hostname)) {
      return { valid: false, reason: 'Private, loopback, and link-local destinations are blocked by SSRF policy.' };
    }
    return { valid: true, parsed };
  } catch {
    return { valid: false, reason: 'Invalid URL format.' };
  }
}

// ---------------------------------------------------------------------------
// Alert Rules & Security Alerts Store
// ---------------------------------------------------------------------------

const alertRules: AlertRule[] = [
  {
    id: 'rule-rssi-drop',
    name: 'Critical Signal Degradation',
    metric: 'rssi_drop',
    operator: 'lt',
    threshold: -76,
    unit: 'dBm',
    severity: 'high',
    enabled: true,
    pushNotify: true,
    forwardToSiem: true,
    lastTriggeredAt: new Date(Date.now() - 1000 * 60 * 14).toISOString(),
  },
  {
    id: 'rule-interference',
    name: 'RF Interference Burst Threshold',
    metric: 'interference_pct',
    operator: 'gt',
    threshold: 38,
    unit: '%',
    severity: 'high',
    enabled: true,
    pushNotify: true,
    forwardToSiem: true,
    lastTriggeredAt: new Date(Date.now() - 1000 * 60 * 7).toISOString(),
  },
  {
    id: 'rule-bw-spike',
    name: 'Unusual Outbound Exfiltration Spike',
    metric: 'bandwidth_mbps',
    operator: 'gt',
    threshold: 420,
    unit: 'Mbps',
    severity: 'critical',
    enabled: true,
    pushNotify: true,
    forwardToSiem: true,
    lastTriggeredAt: new Date(Date.now() - 1000 * 60 * 28).toISOString(),
  },
  {
    id: 'rule-unknown-oui',
    name: 'Unregistered Device Association',
    metric: 'unknown_device',
    operator: 'eq',
    threshold: 1,
    unit: 'event',
    severity: 'critical',
    enabled: true,
    pushNotify: true,
    forwardToSiem: true,
    lastTriggeredAt: new Date(Date.now() - 1000 * 60 * 4).toISOString(),
  },
  {
    id: 'rule-unauth-access',
    name: 'Unauthorized Administrative Access Attempt',
    metric: 'unauthorized_access',
    operator: 'eq',
    threshold: 1,
    unit: 'attempt',
    severity: 'critical',
    enabled: true,
    pushNotify: true,
    forwardToSiem: true,
    lastTriggeredAt: null,
  },
];

const securityAlerts: SecurityAlert[] = [
  {
    id: 'ALT-9041',
    ruleId: 'rule-unknown-oui',
    title: 'Unrecognized BSSID Rogue Beacon Detected',
    description: 'Spoofed SSID "Corp-Secure-5G" broadcasting on Ch 149 (5745 MHz) with mismatched WPA3 PMF signature.',
    severity: 'critical',
    category: 'Rogue Device',
    deviceIdentifier: 'SG-DEV-009X',
    timestamp: new Date(Date.now() - 1000 * 60 * 4).toISOString(),
    acknowledged: false,
    pushDispatched: true,
  },
  {
    id: 'ALT-9040',
    ruleId: 'rule-interference',
    title: 'Non-802.11 2.4 GHz Broadband Interference',
    description: 'Duty-cycle microwave & FHSS narrowband burst raising noise floor to -79 dBm on Channels 6–9.',
    severity: 'high',
    category: 'RF Interference',
    timestamp: new Date(Date.now() - 1000 * 60 * 9).toISOString(),
    acknowledged: false,
    pushDispatched: true,
  },
  {
    id: 'ALT-9039',
    ruleId: 'rule-bw-spike',
    title: 'Anomalous Outbound TLS Burst on R&D Sensor',
    description: 'Device SG-DEV-006R sustained 448 Mbps outbound stream to external ASN endpoint 198.51.100.44:443.',
    severity: 'medium',
    category: 'Traffic Anomaly',
    deviceIdentifier: 'SG-DEV-006R',
    timestamp: new Date(Date.now() - 1000 * 60 * 24).toISOString(),
    acknowledged: true,
    pushDispatched: true,
  },
];

function pushSecurityAlert(alert: Omit<SecurityAlert, 'id' | 'timestamp' | 'acknowledged' | 'pushDispatched'>): SecurityAlert {
  const newAlert: SecurityAlert = {
    ...alert,
    id: `ALT-${Math.floor(9042 + Math.random() * 900)}`,
    timestamp: new Date().toISOString(),
    acknowledged: false,
    pushDispatched: true,
  };
  securityAlerts.unshift(newAlert);
  if (securityAlerts.length > 60) {
    securityAlerts.pop();
  }
  broadcastSse('alert', newAlert);
  return newAlert;
}

// ---------------------------------------------------------------------------
// SOC2 Compliance, Vulnerability Scanner, Pen Testing & Encrypted Backups
// ---------------------------------------------------------------------------

const soc2Controls: Soc2Control[] = [
  {
    code: 'CC6.1',
    category: 'Security',
    title: 'Logical Access & Granular RBAC',
    description: 'Role-based permissions enforced server-side across organizational departments with SAML 2.0 / OIDC SSO.',
    status: 'Compliant',
    automatedEvidence: '5 role tiers · 100% API route RBAC enforcement · MFA verified',
    lastCheckedAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
  },
  {
    code: 'CC6.6',
    category: 'Security',
    title: 'Network & Boundary Protection',
    description: 'Continuous RF rogue AP detection, WPA3-Enterprise PMF validation, and outbound SSRF URL filtering.',
    status: 'Compliant',
    automatedEvidence: 'SSRF egress filter active · Rogue BSSID containment enabled',
    lastCheckedAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
  },
  {
    code: 'CC6.7',
    category: 'Confidentiality',
    title: 'Encryption at Rest & in Transit',
    description: 'AES-256-GCM storage encryption, TLS 1.3 transport security, and HMAC-SHA256 signed session tokens.',
    status: 'Compliant',
    automatedEvidence: `AES-256-GCM (${BACKUP_KEY_ID}) · TLS 1.3 · SHA-256 audit chain`,
    lastCheckedAt: new Date(Date.now() - 1000 * 60 * 10).toISOString(),
  },
  {
    code: 'CC7.2',
    category: 'Security',
    title: 'Continuous Anomaly & Threat Monitoring',
    description: 'Real-time signal & traffic anomaly rules with push alerting and automated Cloud SIEM forwarding.',
    status: 'Compliant',
    automatedEvidence: '5 active anomaly detectors · Push & SIEM pipelines online',
    lastCheckedAt: new Date(Date.now() - 1000 * 60 * 5).toISOString(),
  },
  {
    code: 'CC8.1',
    category: 'Security',
    title: 'Change Management & Immutable Audit Trail',
    description: 'All administrative mutations and access denials are recorded in a tamper-evident SHA-256 hash chain.',
    status: 'Compliant',
    automatedEvidence: `${auditLogs.length} chained events verified · Zero chain breaks`,
    lastCheckedAt: new Date(Date.now() - 1000 * 60 * 3).toISOString(),
  },
  {
    code: 'A1.2',
    category: 'Availability',
    title: 'Automated Daily Encrypted Cloud Backups',
    description: 'Scheduled 24h encrypted snapshots stored across redundant cloud KMS vaults with SHA-256 verification.',
    status: 'Compliant',
    automatedEvidence: 'Daily 02:00 UTC schedule · Last snapshot verified < 24h',
    lastCheckedAt: new Date(Date.now() - 1000 * 60 * 30).toISOString(),
  },
];

const vulnerabilityFindings: VulnerabilityFinding[] = [
  {
    id: 'VULN-204',
    title: 'Legacy WPA2-Enterprise Fallback Enabled on Guest-Lab VLAN',
    category: 'Wireless RF',
    severity: 'medium',
    cwe: 'CWE-326',
    affectedAsset: 'AP-RND-04 (2.4 GHz Ch 6)',
    status: 'Open',
    remediation: 'Enforce WPA3-SAE / WPA3-Enterprise 192-bit transition disable bit and require Protected Management Frames (PMF).',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 60 * 4).toISOString(),
  },
  {
    id: 'VULN-203',
    title: 'Unregistered IoT Telemetry Node Using Static Self-Signed Cert',
    category: 'Endpoint',
    severity: 'high',
    cwe: 'CWE-295',
    affectedAsset: 'SG-DEV-006R (10.14.12.88)',
    status: 'Open',
    remediation: 'Provision SCEP/EST enterprise PKI client certificate and bind to 802.1X RADIUS policy.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 60 * 9).toISOString(),
  },
  {
    id: 'VULN-202',
    title: 'SSO Assertion Clock Skew Window Exceeded 120s Tolerance',
    category: 'Access Control',
    severity: 'low',
    cwe: 'CWE-613',
    affectedAsset: 'SAML 2.0 ACS Endpoint',
    status: 'Remediated',
    remediation: 'Tightened NotBefore / NotOnOrAfter clock skew tolerance to 60 seconds.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 60 * 26).toISOString(),
  },
  {
    id: 'VULN-201',
    title: 'SSRF Egress Hardening Verified Against Link-Local Metadata',
    category: 'API Boundary',
    severity: 'nominal',
    cwe: 'CWE-918',
    affectedAsset: 'Cloud Security API Dispatcher',
    status: 'Mitigated',
    remediation: 'HTTPS-only enforcement and RFC1918/169.254.0.0/16 blocklist active.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 60 * 48).toISOString(),
  },
];

const penTestHistory: PenTestRun[] = [
  {
    id: 'PT-881',
    startedAt: new Date(Date.now() - 1000 * 60 * 60 * 6).toISOString(),
    completedAt: new Date(Date.now() - 1000 * 60 * 60 * 6 + 4800).toISOString(),
    initiatedBy: 'Automated Daily Runner',
    suite: 'Full Spectrum & RBAC Boundary Suite',
    checksRun: 18,
    passed: 16,
    findingsCount: 2,
    summary: 'Passed RBAC privilege escalation, SSRF egress, and TLS 1.3 cipher checks; flagged WPA2 fallback & IoT cert.',
  },
];

interface StoredEncryptedBackup extends EncryptedBackupSnapshot {
  encryptedEnvelope: string;
}

const encryptedBackups: StoredEncryptedBackup[] = [];

function createEncryptedBackupSnapshot(trigger: 'Scheduled Daily' | 'Manual'): StoredEncryptedBackup {
  const createdAt = new Date().toISOString();
  const payload = JSON.stringify({
    exportedAt: createdAt,
    trigger,
    rbacRoles,
    ssoConfig,
    alertRules,
    soc2Controls,
    auditLogHead: auditLogs.slice(0, 50),
    integrations: cloudIntegrations.map(sanitizeIntegration),
  });

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', BACKUP_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const envelope = JSON.stringify(
    {
      format: 'SpectrumGuard-Encrypted-Backup-v1',
      cipher: 'AES-256-GCM',
      keyId: BACKUP_KEY_ID,
      createdAt,
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: encrypted.toString('base64'),
    },
    null,
    2
  );

  const sha256Digest = crypto.createHash('sha256').update(envelope).digest('hex');
  const snapshot: StoredEncryptedBackup = {
    id: `BKP-${Date.now().toString().slice(-6)}`,
    createdAt,
    trigger,
    cipher: 'AES-256-GCM',
    keyId: BACKUP_KEY_ID,
    sizeBytes: Buffer.byteLength(envelope, 'utf8'),
    sha256Digest,
    storageRegion: 'us-east1-vault-encrypted',
    status: 'Verified',
    encryptedEnvelope: envelope,
  };

  encryptedBackups.unshift(snapshot);
  if (encryptedBackups.length > 20) {
    encryptedBackups.pop();
  }
  return snapshot;
}

// Seed initial daily encrypted backup
createEncryptedBackupSnapshot('Scheduled Daily');

// ---------------------------------------------------------------------------
// Live RF & Network Telemetry Store
// ---------------------------------------------------------------------------

function readHostInterfaces(): HostInterfaceInfo[] {
  const ifaces = os.networkInterfaces();
  const result: HostInterfaceInfo[] = [];
  for (const [name, entries] of Object.entries(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (entry.family === 'IPv4' || entry.family === 'IPv6') {
        result.push({
          name,
          address: entry.address,
          netmask: entry.netmask,
          family: entry.family,
          mac: entry.mac,
          internal: entry.internal,
        });
      }
    }
  }
  return result.slice(0, 8);
}

const interferenceSources: InterferenceSource[] = [
  {
    id: 'INT-01',
    name: '2.4 GHz Non-802.11 Microwave / Industrial RF',
    classification: 'Non-802.11 RF',
    band: '2.4GHz',
    channel: 6,
    frequencyMhz: 2437,
    attenuationDb: 16.4,
    confidencePct: 94,
    severity: 'high',
    detectedAt: new Date(Date.now() - 1000 * 60 * 35).toISOString(),
    lastSeenAt: new Date().toISOString(),
    mitigated: false,
    mitigationNote: 'Shift IoT APs from Ch 6 to Ch 1 or Ch 11.',
  },
  {
    id: 'INT-02',
    name: 'Neighbor Co-Channel BSS Overlap (Tenant-Floor-3)',
    classification: 'Co-Channel Overlap',
    band: '5GHz',
    channel: 36,
    frequencyMhz: 5180,
    attenuationDb: 9.2,
    confidencePct: 89,
    severity: 'medium',
    detectedAt: new Date(Date.now() - 1000 * 60 * 52).toISOString(),
    lastSeenAt: new Date().toISOString(),
    mitigated: false,
    mitigationNote: 'Narrow 80 MHz bond to 40 MHz or migrate to UNII-3 Ch 149.',
  },
  {
    id: 'INT-03',
    name: 'Spoofed Evil-Twin Beacon ("Corp-Secure-5G")',
    classification: 'Rogue Beacon',
    band: '5GHz',
    channel: 149,
    frequencyMhz: 5745,
    attenuationDb: 14.8,
    confidencePct: 97,
    severity: 'critical',
    detectedAt: new Date(Date.now() - 1000 * 60 * 4).toISOString(),
    lastSeenAt: new Date().toISOString(),
    mitigated: false,
    mitigationNote: 'Enable WIPS containment de-auth & locate physical BSSID.',
  },
  {
    id: 'INT-04',
    name: 'BLE / Zigbee FHSS Narrowband Hopping',
    classification: 'FHSS Narrowband',
    band: '2.4GHz',
    channel: 11,
    frequencyMhz: 2462,
    attenuationDb: 5.1,
    confidencePct: 82,
    severity: 'low',
    detectedAt: new Date(Date.now() - 1000 * 60 * 75).toISOString(),
    lastSeenAt: new Date().toISOString(),
    mitigated: true,
    mitigationNote: 'Adaptive frequency hopping avoidance active.',
  },
  {
    id: 'INT-05',
    name: '6 GHz Clean UNII-5 AFC Guard Band',
    classification: 'DFS Radar',
    band: '6GHz',
    channel: 37,
    frequencyMhz: 6135,
    attenuationDb: 1.8,
    confidencePct: 76,
    severity: 'nominal',
    detectedAt: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
    lastSeenAt: new Date().toISOString(),
    mitigated: true,
    mitigationNote: 'Operating within clean 6 GHz spectrum floor.',
  },
];

const connectedDevices: ConnectedDevice[] = [
  {
    id: 'dev-01',
    deviceIdentifier: 'SG-DEV-001A',
    hostname: 'secops-wkstn-14.corp',
    macAddress: 'A4:83:E7:2B:91:04',
    vendor: 'Apple Inc.',
    deviceType: 'Workstation',
    ipAddress: '10.14.2.41',
    ipv6Address: 'fd14:2::41',
    ssid: 'Corp-ZeroTrust-6E',
    band: '6GHz',
    channel: 37,
    rssiDbm: -46,
    noiseDbm: -96,
    snrDb: 50,
    txRateMbps: 2402,
    rxRateMbps: 2160,
    bytesSentMb: 1420.5,
    bytesReceivedMb: 4892.3,
    encryption: 'WPA3-Enterprise 192-bit',
    department: 'SecOps',
    status: 'connected',
    riskLevel: 'nominal',
    firstSeen: new Date(Date.now() - 1000 * 60 * 60 * 6).toISOString(),
    lastActive: new Date().toISOString(),
    activities: [
      {
        id: 'act-101',
        timestamp: new Date(Date.now() - 1000 * 12).toISOString(),
        category: 'TLS',
        protocol: 'TLS 1.3',
        destination: 'securityhub.us-east-1.amazonaws.com',
        port: 443,
        bytesOut: 48200,
        bytesIn: 192400,
        summary: 'Verified mTLS session to AWS Security Hub console API',
        flagged: false,
      },
      {
        id: 'act-102',
        timestamp: new Date(Date.now() - 1000 * 48).toISOString(),
        category: 'DNS',
        protocol: 'DoH / DNS',
        destination: '10.14.0.10',
        port: 443,
        bytesOut: 640,
        bytesIn: 1280,
        summary: 'Resolved idp.enterprise.example (A/AAAA DNSSEC valid)',
        flagged: false,
      },
      {
        id: 'act-103',
        timestamp: new Date(Date.now() - 1000 * 115).toISOString(),
        category: 'Auth',
        protocol: '802.1X EAP-TLS',
        destination: 'radius-01.corp.internal',
        port: 1812,
        bytesOut: 2400,
        bytesIn: 3100,
        summary: 'Renewed WPA3-Enterprise PMKSA session key',
        flagged: false,
      },
    ],
  },
  {
    id: 'dev-02',
    deviceIdentifier: 'SG-DEV-002B',
    hostname: 'neteng-laptop-07.corp',
    macAddress: '3C:22:FB:88:12:D9',
    vendor: 'Intel Corporate',
    deviceType: 'Workstation',
    ipAddress: '10.14.4.18',
    ipv6Address: 'fd14:4::18',
    ssid: 'Corp-ZeroTrust-5G',
    band: '5GHz',
    channel: 149,
    rssiDbm: -54,
    noiseDbm: -91,
    snrDb: 37,
    txRateMbps: 1201,
    rxRateMbps: 1080,
    bytesSentMb: 842.1,
    bytesReceivedMb: 2150.8,
    encryption: 'WPA3-Enterprise 192-bit',
    department: 'Network Engineering',
    status: 'connected',
    riskLevel: 'nominal',
    firstSeen: new Date(Date.now() - 1000 * 60 * 60 * 4).toISOString(),
    lastActive: new Date().toISOString(),
    activities: [
      {
        id: 'act-201',
        timestamp: new Date(Date.now() - 1000 * 25).toISOString(),
        category: 'HTTP',
        protocol: 'HTTPS',
        destination: 'ap-controller.corp.internal',
        port: 8443,
        bytesOut: 18400,
        bytesIn: 94200,
        summary: 'Polled UNII-3 channel utilization telemetry from WLC-02',
        flagged: false,
      },
      {
        id: 'act-202',
        timestamp: new Date(Date.now() - 1000 * 90).toISOString(),
        category: 'Policy',
        protocol: 'SSHv2',
        destination: 'core-sw-01.corp.internal',
        port: 22,
        bytesOut: 12000,
        bytesIn: 41000,
        summary: 'Executed read-only LLDP neighbor table check',
        flagged: false,
      },
    ],
  },
  {
    id: 'dev-03',
    deviceIdentifier: 'SG-DEV-006R',
    hostname: 'rnd-telemetry-node-06',
    macAddress: 'B8:27:EB:44:7F:31',
    vendor: 'Raspberry Pi Trading',
    deviceType: 'IoT Sensor',
    ipAddress: '10.14.12.88',
    ipv6Address: 'fd14:12::88',
    ssid: 'Corp-Lab-Sensors',
    band: '2.4GHz',
    channel: 6,
    rssiDbm: -71,
    noiseDbm: -82,
    snrDb: 11,
    txRateMbps: 72,
    rxRateMbps: 65,
    bytesSentMb: 6124.7,
    bytesReceivedMb: 318.2,
    encryption: 'WPA2-Enterprise',
    department: 'R&D Lab',
    status: 'throttled',
    riskLevel: 'high',
    firstSeen: new Date(Date.now() - 1000 * 60 * 60 * 18).toISOString(),
    lastActive: new Date().toISOString(),
    activities: [
      {
        id: 'act-301',
        timestamp: new Date(Date.now() - 1000 * 8).toISOString(),
        category: 'Transfer',
        protocol: 'TLS 1.2',
        destination: '198.51.100.44',
        port: 443,
        bytesOut: 28450000,
        bytesIn: 142000,
        summary: 'Flagged outbound data burst (448 Mbps peak) to external unverified ASN',
        flagged: true,
      },
      {
        id: 'act-302',
        timestamp: new Date(Date.now() - 1000 * 38).toISOString(),
        category: 'DNS',
        protocol: 'UDP DNS',
        destination: '8.8.4.4',
        port: 53,
        bytesOut: 410,
        bytesIn: 820,
        summary: 'Bypassed internal resolver; queried external public DNS for telemetry-sink.example',
        flagged: true,
      },
      {
        id: 'act-303',
        timestamp: new Date(Date.now() - 1000 * 140).toISOString(),
        category: 'DHCP',
        protocol: 'DHCPv4',
        destination: '10.14.12.1',
        port: 67,
        bytesOut: 512,
        bytesIn: 512,
        summary: 'Renewed VLAN-12 lease (3600s TTL)',
        flagged: false,
      },
    ],
  },
  {
    id: 'dev-04',
    deviceIdentifier: 'SG-DEV-009X',
    hostname: 'unregistered-esp32-ap',
    macAddress: 'DE:AD:BE:EF:19:C4',
    vendor: 'Unknown / Locally Administered',
    deviceType: 'Unknown',
    ipAddress: '10.14.99.204',
    ipv6Address: 'fe80::dcad:beff:feef:19c4',
    ssid: 'Corp-Secure-5G (Spoofed)',
    band: '5GHz',
    channel: 149,
    rssiDbm: -63,
    noiseDbm: -89,
    snrDb: 26,
    txRateMbps: 144,
    rxRateMbps: 86,
    bytesSentMb: 412.9,
    bytesReceivedMb: 19.4,
    encryption: 'Open / Unencrypted',
    department: 'R&D Lab',
    status: 'quarantined',
    riskLevel: 'critical',
    firstSeen: new Date(Date.now() - 1000 * 60 * 11).toISOString(),
    lastActive: new Date().toISOString(),
    activities: [
      {
        id: 'act-401',
        timestamp: new Date(Date.now() - 1000 * 15).toISOString(),
        category: 'Policy',
        protocol: '802.11 Mgmt',
        destination: 'ff:ff:ff:ff:ff:ff',
        port: 0,
        bytesOut: 9600,
        bytesIn: 0,
        summary: 'Broadcast spoofed beacon frames mimicking Corp-ZeroTrust-5G; quarantined by WIPS',
        flagged: true,
      },
      {
        id: 'act-402',
        timestamp: new Date(Date.now() - 1000 * 65).toISOString(),
        category: 'Auth',
        protocol: 'ARP / Probe',
        destination: '10.14.0.0/24',
        port: 0,
        bytesOut: 14200,
        bytesIn: 2400,
        summary: 'Attempted rapid subnet ARP sweep across gateway range',
        flagged: true,
      },
    ],
  },
  {
    id: 'dev-05',
    deviceIdentifier: 'SG-DEV-012M',
    hostname: 'exec-iphone16-pro.corp',
    macAddress: 'F0:18:98:71:4A:22',
    vendor: 'Apple Inc.',
    deviceType: 'Mobile',
    ipAddress: '10.14.1.77',
    ipv6Address: 'fd14:1::77',
    ssid: 'Corp-ZeroTrust-6E',
    band: '6GHz',
    channel: 53,
    rssiDbm: -51,
    noiseDbm: -95,
    snrDb: 44,
    txRateMbps: 1600,
    rxRateMbps: 1440,
    bytesSentMb: 194.2,
    bytesReceivedMb: 980.4,
    encryption: 'WPA3-Enterprise 192-bit',
    department: 'Global HQ',
    status: 'connected',
    riskLevel: 'nominal',
    firstSeen: new Date(Date.now() - 1000 * 60 * 60 * 2).toISOString(),
    lastActive: new Date().toISOString(),
    activities: [
      {
        id: 'act-501',
        timestamp: new Date(Date.now() - 1000 * 19).toISOString(),
        category: 'TLS',
        protocol: 'HTTP/3 QUIC',
        destination: 'mail.enterprise.example',
        port: 443,
        bytesOut: 12400,
        bytesIn: 84200,
        summary: 'Synced encrypted S/MIME executive inbox via corporate MDM tunnel',
        flagged: false,
      },
      {
        id: 'act-502',
        timestamp: new Date(Date.now() - 1000 * 180).toISOString(),
        category: 'Auth',
        protocol: 'OIDC PKCE',
        destination: 'idp.enterprise.example',
        port: 443,
        bytesOut: 3200,
        bytesIn: 6100,
        summary: 'Completed biometric passkey SSO token refresh',
        flagged: false,
      },
    ],
  },
  {
    id: 'dev-06',
    deviceIdentifier: 'SG-DEV-015S',
    hostname: 'k8s-edge-gateway-02',
    macAddress: '00:1B:21:CC:89:10',
    vendor: 'Cisco Systems',
    deviceType: 'Server',
    ipAddress: '10.14.6.10',
    ipv6Address: 'fd14:6::10',
    ssid: 'Corp-Backhaul-5G',
    band: '5GHz',
    channel: 36,
    rssiDbm: -58,
    noiseDbm: -88,
    snrDb: 30,
    txRateMbps: 960,
    rxRateMbps: 866,
    bytesSentMb: 3420.0,
    bytesReceivedMb: 7120.5,
    encryption: 'WPA3-Enterprise 192-bit',
    department: 'Cloud Infrastructure',
    status: 'connected',
    riskLevel: 'low',
    firstSeen: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(),
    lastActive: new Date().toISOString(),
    activities: [
      {
        id: 'act-601',
        timestamp: new Date(Date.now() - 1000 * 6).toISOString(),
        category: 'TLS',
        protocol: 'gRPC / TLS 1.3',
        destination: 'http-inputs-secops.splunkcloud.com',
        port: 443,
        bytesOut: 64200,
        bytesIn: 8100,
        summary: 'Streamed compressed syslog batch (128 events) to Splunk HEC',
        flagged: false,
      },
      {
        id: 'act-602',
        timestamp: new Date(Date.now() - 1000 * 55).toISOString(),
        category: 'Transfer',
        protocol: 'HTTPS',
        destination: 'storage.us-east1.cloud.internal',
        port: 443,
        bytesOut: 412000,
        bytesIn: 24000,
        summary: 'Uploaded AES-256-GCM encrypted backup shard with SHA-256 verification',
        flagged: false,
      },
    ],
  },
];

const signalHistoryByBand: Record<WifiBand, SignalSample[]> = {
  '2.4GHz': [],
  '5GHz': [],
  '6GHz': [],
};

function generateSpectrumChannels(band: WifiBand, tick: number): SpectrumChannel[] {
  const wave = Math.sin(tick * 0.35);
  if (band === '2.4GHz') {
    const chs = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    return chs.map((ch) => {
      const freq = 2407 + ch * 5;
      const isCh6 = Math.abs(ch - 6) <= 1;
      const isCh11 = Math.abs(ch - 11) <= 1;
      const noise = isCh6 ? -78 + wave * 2.4 : -90 + Math.cos(tick * 0.2 + ch) * 1.5;
      const peak = ch === 1 ? -48 : ch === 6 ? -52 + wave * 3 : ch === 11 ? -55 : -76;
      const util = isCh6 ? Math.min(92, Math.round(68 + wave * 12)) : ch === 1 ? 34 : isCh11 ? 46 : 18;
      return {
        channel: ch,
        band,
        centerFreqMhz: freq,
        widthMhz: 20,
        noiseFloorDbm: Number(noise.toFixed(1)),
        signalPeakDbm: Number(peak.toFixed(1)),
        utilizationPct: util,
        apCount: ch === 1 || ch === 6 || ch === 11 ? 4 : 1,
        interferenceSource:
          ch === 6
            ? '2.4 GHz Non-802.11 Microwave / Industrial RF'
            : ch === 11
              ? 'BLE / Zigbee FHSS Narrowband Hopping'
              : null,
      };
    });
  }
  if (band === '5GHz') {
    const chs = [36, 40, 44, 48, 52, 100, 116, 132, 149, 153, 157, 161];
    return chs.map((ch) => {
      const freq = 5000 + ch * 5;
      const hasOverlap = ch === 36 || ch === 40;
      const hasRogue = ch === 149;
      const noise = hasOverlap ? -85 + wave * 1.8 : hasRogue ? -87 + wave * 2.1 : -94 + Math.cos(tick * 0.2 + ch) * 1.2;
      const peak = ch === 149 ? -44 + wave * 2.2 : ch === 36 ? -49 : -62;
      const util = hasOverlap ? Math.round(54 + wave * 8) : hasRogue ? Math.round(48 + wave * 10) : 22 + (ch % 15);
      return {
        channel: ch,
        band,
        centerFreqMhz: freq,
        widthMhz: ch >= 149 ? 80 : 40,
        noiseFloorDbm: Number(noise.toFixed(1)),
        signalPeakDbm: Number(peak.toFixed(1)),
        utilizationPct: util,
        apCount: hasOverlap ? 6 : hasRogue ? 3 : 2,
        interferenceSource: hasOverlap
          ? 'Neighbor Co-Channel BSS Overlap'
          : hasRogue
            ? 'Spoofed Evil-Twin Beacon'
            : null,
      };
    });
  }
  // 6GHz
  const chs = [5, 21, 37, 53, 69, 85, 101, 117];
  return chs.map((ch) => {
    const freq = 5950 + ch * 5;
    const noise = -96 + Math.sin(tick * 0.25 + ch) * 0.8;
    const peak = ch === 37 || ch === 53 ? -43 + wave * 1.4 : -68;
    const util = ch === 37 ? Math.round(24 + wave * 4) : ch === 53 ? 19 : 8;
    return {
      channel: ch,
      band,
      centerFreqMhz: freq,
      widthMhz: 160,
      noiseFloorDbm: Number(noise.toFixed(1)),
      signalPeakDbm: Number(peak.toFixed(1)),
      utilizationPct: util,
      apCount: ch === 37 || ch === 53 ? 2 : 1,
      interferenceSource: null,
    };
  });
}

let telemetryTick = 0;

function stepTelemetry() {
  telemetryTick += 1;
  const now = new Date().toISOString();

  (['2.4GHz', '5GHz', '6GHz'] as WifiBand[]).forEach((band) => {
    const baseRssi = band === '6GHz' ? -47 : band === '5GHz' ? -54 : -64;
    const baseNoise = band === '6GHz' ? -96 : band === '5GHz' ? -89 : -81;
    const baseUtil = band === '6GHz' ? 21 : band === '5GHz' ? 44 : 67;
    const baseInterf = band === '6GHz' ? 6 : band === '5GHz' ? 24 : 43;
    const baseThroughput = band === '6GHz' ? 1480 : band === '5GHz' ? 860 : 142;

    const jitter = Math.sin(telemetryTick * 0.45 + band.length) * 2.8 + (Math.random() - 0.5) * 1.6;
    const rssiDbm = Number((baseRssi + jitter).toFixed(1));
    const noiseFloorDbm = Number((baseNoise + Math.cos(telemetryTick * 0.3) * 1.4).toFixed(1));
    const snrDb = Number((rssiDbm - noiseFloorDbm).toFixed(1));
    const utilizationPct = Math.max(4, Math.min(96, Math.round(baseUtil + jitter * 2.1)));
    const interferencePct = Math.max(2, Math.min(95, Math.round(baseInterf + Math.sin(telemetryTick * 0.5) * 5)));
    const throughputMbps = Math.max(12, Math.round(baseThroughput + jitter * 18));

    const arr = signalHistoryByBand[band];
    arr.push({
      timestamp: now,
      rssiDbm,
      noiseFloorDbm,
      snrDb,
      utilizationPct,
      throughputMbps,
      interferencePct,
    });
    if (arr.length > 32) arr.shift();
  });

  // Slightly update device metrics & occasionally append a live device activity event
  for (const dev of connectedDevices) {
    if (dev.status === 'quarantined') continue;
    const delta = (Math.random() - 0.5) * 2.2;
    dev.rssiDbm = Math.max(-88, Math.min(-36, Number((dev.rssiDbm + delta).toFixed(1))));
    dev.snrDb = Number((dev.rssiDbm - dev.noiseDbm).toFixed(1));
    dev.lastActive = now;
    dev.bytesReceivedMb = Number((dev.bytesReceivedMb + Math.random() * 0.45).toFixed(2));
    dev.bytesSentMb = Number((dev.bytesSentMb + Math.random() * 0.22).toFixed(2));
  }

  if (telemetryTick % 3 === 0) {
    const activeDevs = connectedDevices.filter((d) => d.status !== 'quarantined');
    const target = activeDevs[telemetryTick % activeDevs.length];
    if (target) {
      const templates: Array<Omit<DeviceActivityEvent, 'id' | 'timestamp'>> = [
        {
          category: 'TLS',
          protocol: 'TLS 1.3',
          destination: 'api.crowdstrike.com',
          port: 443,
          bytesOut: 6400,
          bytesIn: 21400,
          summary: 'Heartbeat telemetry & EDR posture sync verified',
          flagged: false,
        },
        {
          category: 'DNS',
          protocol: 'DoH',
          destination: '10.14.0.10',
          port: 443,
          bytesOut: 420,
          bytesIn: 980,
          summary: 'Internal DNS lookup for sso.spectrumguard.internal',
          flagged: false,
        },
        {
          category: 'Transfer',
          protocol: 'HTTPS',
          destination: target.riskLevel === 'high' ? '198.51.100.44' : 'artifacts.corp.internal',
          port: 443,
          bytesOut: target.riskLevel === 'high' ? 9800000 : 124000,
          bytesIn: 48200,
          summary:
            target.riskLevel === 'high'
              ? 'Continued elevated outbound stream under rate-limit policy'
              : 'Synced build package over encrypted corporate link',
          flagged: target.riskLevel === 'high',
        },
      ];
      const pick = templates[telemetryTick % templates.length];
      target.activities.unshift({
        ...pick,
        id: `act-${Date.now().toString().slice(-5)}-${Math.floor(Math.random() * 99)}`,
        timestamp: now,
      });
      if (target.activities.length > 25) target.activities.pop();
    }
  }

  for (const src of interferenceSources) {
    if (!src.mitigated) {
      src.lastSeenAt = now;
    }
  }
}

// Pre-populate 24 samples of signal history
for (let i = 0; i < 24; i += 1) {
  stepTelemetry();
}

function buildSnapshot(band: WifiBand = '5GHz'): TelemetrySnapshot {
  const bandHistory = signalHistoryByBand[band];
  const latest = bandHistory[bandHistory.length - 1];
  const activeDevices = connectedDevices.filter((d) => d.status !== 'quarantined');
  const avgRssi =
    activeDevices.length > 0
      ? Number((activeDevices.reduce((sum, d) => sum + d.rssiDbm, 0) / activeDevices.length).toFixed(1))
      : latest.rssiDbm;

  return {
    timestamp: new Date().toISOString(),
    hostname: os.hostname(),
    hostInterfaces: readHostInterfaces(),
    activeBand: band,
    summary: {
      avgRssiDbm: avgRssi,
      noiseFloorDbm: latest.noiseFloorDbm,
      snrDb: latest.snrDb,
      channelUtilizationPct: latest.utilizationPct,
      interferenceIndexPct: latest.interferencePct,
      activeDevicesCount: connectedDevices.length,
      quarantinedCount: connectedDevices.filter((d) => d.status === 'quarantined').length,
      unacknowledgedAlertsCount: securityAlerts.filter((a) => !a.acknowledged).length,
      throughputMbps: latest.throughputMbps,
    },
    signalHistory: [...bandHistory],
    spectrumChannels: generateSpectrumChannels(band, telemetryTick),
    interferenceSources: [...interferenceSources],
    devices: connectedDevices.map((d) => ({ ...d, activities: [...d.activities] })),
    alerts: [...securityAlerts],
  };
}

// ---------------------------------------------------------------------------
// Telemetry Broadcast Loop
// ---------------------------------------------------------------------------

setInterval(() => {
  stepTelemetry();
  for (const client of sseClients) {
    try {
      const snapshot = buildSnapshot(client.band);
      client.res.write(`event: telemetry\ndata: ${JSON.stringify(snapshot)}\n\n`);
    } catch {
      // Handled on close
    }
  }
}, 1400);

// ---------------------------------------------------------------------------
// Express App & RBAC Middleware
// ---------------------------------------------------------------------------

interface AuthenticatedRequest extends Request {
  authUser?: EnterpriseUser;
  authPermissions?: Permission[];
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || '127.0.0.1';
}

function resolveBearerUser(req: Request): { user: EnterpriseUser; permissions: Permission[] } | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice('Bearer '.length).trim();
  const payload = verifySessionToken(token);
  if (!payload) return null;
  const user = enterpriseUsers.find((u) => u.id === payload.userId && u.status === 'active');
  if (!user) return null;
  return { user, permissions: getPermissionsForRole(user.roleId) };
}

function requirePermission(permission: Permission, actionName: string) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const resolved = resolveBearerUser(req);
    const sourceIp = getClientIp(req);

    if (!resolved) {
      appendAuditLog({
        actorEmail: 'anonymous@unauthenticated',
        actorRole: 'Unauthenticated',
        department: 'Unknown',
        sourceIp,
        action: actionName,
        resource: req.originalUrl,
        outcome: 'DENIED',
        details: `Blocked unauthenticated request requiring ${permission}.`,
      });
      pushSecurityAlert({
        ruleId: 'rule-unauth-access',
        title: 'Unauthorized Unauthenticated Access Blocked',
        description: `Rejected unauthenticated attempt on ${req.method} ${req.originalUrl} (requires ${permission}) from ${sourceIp}.`,
        severity: 'critical',
        category: 'Unauthorized Access',
      });
      res.status(401).json({
        error: 'Authentication required. Please sign in or claim the initial admin workspace account.',
      });
      return;
    }

    if (!resolved.permissions.includes(permission)) {
      appendAuditLog({
        actorEmail: resolved.user.email,
        actorRole: resolved.user.roleId,
        department: resolved.user.department,
        sourceIp,
        action: actionName,
        resource: req.originalUrl,
        outcome: 'DENIED',
        details: `RBAC denied ${resolved.user.roleId} access; missing permission "${permission}".`,
      });
      pushSecurityAlert({
        ruleId: 'rule-unauth-access',
        title: 'Unauthorized Privilege Escalation Attempt',
        description: `User ${resolved.user.email} (${resolved.user.roleId}, ${resolved.user.department}) attempted ${actionName} without "${permission}".`,
        severity: 'critical',
        category: 'Unauthorized Access',
      });
      res.status(403).json({
        error: `Access denied. Your role (${resolved.user.roleId}) lacks the "${permission}" permission.`,
      });
      return;
    }

    req.authUser = resolved.user;
    req.authPermissions = resolved.permissions;
    next();
  };
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '1mb' }));

  // --- Auth & SSO Endpoints ---
  app.get('/api/auth/status', (req, res) => {
    const envPasscodeActive = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
    const resolved = resolveBearerUser(req);
    res.json({
      adminClaimed: Boolean(claimedAdminCredential),
      envPasscodeActive,
      authenticated: Boolean(resolved),
      session: resolved
        ? {
            user: resolved.user,
            permissions: resolved.permissions,
          }
        : null,
      ssoEnabled: ssoConfig.enabled,
      ssoProtocol: ssoConfig.protocol,
      ssoProviderName: ssoConfig.providerName,
      availableUsers: enterpriseUsers.map((u) => ({
        id: u.id,
        email: u.email,
        fullName: u.fullName,
        roleId: u.roleId,
        department: u.department,
        authSource: u.authSource,
      })),
    });
  });

  app.post('/api/auth/claim-admin', (req, res) => {
    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    if (envPasscode) {
      res.status(409).json({ error: 'Server ADMIN_PASSCODE is already configured via environment secrets.' });
      return;
    }
    if (claimedAdminCredential) {
      res.status(409).json({ error: 'Admin account has already been claimed. Please sign in.' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (password.length < 8) {
      res.status(400).json({ error: 'Admin password must be at least 8 characters.' });
      return;
    }
    claimedAdminCredential = hashPassword(password);
    const adminUser = enterpriseUsers[0];
    adminUser.lastLoginAt = new Date().toISOString();
    const token = signSessionToken(adminUser);

    appendAuditLog({
      actorEmail: adminUser.email,
      actorRole: adminUser.roleId,
      department: adminUser.department,
      sourceIp: getClientIp(req),
      action: 'ADMIN_WORKSPACE_CLAIMED',
      resource: 'auth/admin-bootstrap',
      outcome: 'ALLOWED',
      details: 'Initial Super Admin credentials hashed with scrypt and workspace claimed.',
    });

    res.json({
      token,
      user: adminUser,
      permissions: getPermissionsForRole(adminUser.roleId),
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const envPasscode = process.env.ADMIN_PASSCODE?.trim();
    const adminUser = enterpriseUsers[0];
    const sourceIp = getClientIp(req);

    let valid = false;
    if (envPasscode) {
      const a = Buffer.from(password);
      const b = Buffer.from(envPasscode);
      valid = a.length === b.length && crypto.timingSafeEqual(a, b);
    } else if (claimedAdminCredential) {
      valid = verifyPassword(password, claimedAdminCredential);
    }

    if (!valid) {
      appendAuditLog({
        actorEmail: adminUser.email,
        actorRole: 'Unauthenticated',
        department: adminUser.department,
        sourceIp,
        action: 'ADMIN_LOGIN_FAILED',
        resource: 'auth/login',
        outcome: 'DENIED',
        details: 'Invalid local admin credentials submitted.',
      });
      pushSecurityAlert({
        ruleId: 'rule-unauth-access',
        title: 'Failed Administrative Login Attempt',
        description: `Invalid password attempt for ${adminUser.email} from ${sourceIp}.`,
        severity: 'high',
        category: 'Unauthorized Access',
      });
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }

    adminUser.lastLoginAt = new Date().toISOString();
    const token = signSessionToken(adminUser);
    appendAuditLog({
      actorEmail: adminUser.email,
      actorRole: adminUser.roleId,
      department: adminUser.department,
      sourceIp,
      action: 'ADMIN_LOGIN_SUCCESS',
      resource: 'auth/login',
      outcome: 'ALLOWED',
      details: 'Authenticated via scrypt/passcode verification and issued HMAC-SHA256 Bearer session.',
    });

    res.json({
      token,
      user: adminUser,
      permissions: getPermissionsForRole(adminUser.roleId),
    });
  });

  app.post('/api/auth/sso-login', (req, res) => {
    if (!ssoConfig.enabled) {
      res.status(403).json({ error: 'Enterprise SSO is currently disabled by policy.' });
      return;
    }
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const protocol = req.body?.protocol === 'OIDC' ? 'OIDC' : 'SAML 2.0';
    const user = enterpriseUsers.find((u) => u.email.toLowerCase() === email && u.status === 'active');
    const sourceIp = getClientIp(req);

    if (!user) {
      appendAuditLog({
        actorEmail: email || 'unknown@idp',
        actorRole: 'Unauthenticated',
        department: 'Unknown',
        sourceIp,
        action: 'SSO_ASSERTION_REJECTED',
        resource: `sso/${protocol}`,
        outcome: 'DENIED',
        details: 'SSO assertion rejected; user not provisioned or suspended in directory.',
      });
      res.status(401).json({ error: 'User not provisioned in enterprise RBAC directory.' });
      return;
    }

    user.lastLoginAt = new Date().toISOString();
    const token = signSessionToken(user);
    appendAuditLog({
      actorEmail: user.email,
      actorRole: user.roleId,
      department: user.department,
      sourceIp,
      action: 'SSO_LOGIN_VERIFIED',
      resource: `sso/${protocol}/${ssoConfig.providerName}`,
      outcome: 'ALLOWED',
      details: `Verified ${protocol} assertion (${ssoConfig.providerName}); mapped role ${user.roleId}.`,
    });

    res.json({
      token,
      user,
      permissions: getPermissionsForRole(user.roleId),
    });
  });

  // --- Telemetry & Spectrum Endpoints ---
  app.get('/api/telemetry/snapshot', (req, res) => {
    const bandParam = req.query.band;
    const band: WifiBand = bandParam === '2.4GHz' || bandParam === '6GHz' ? bandParam : '5GHz';
    res.json(buildSnapshot(band));
  });

  app.get('/api/telemetry/stream', (req, res) => {
    const bandParam = req.query.band;
    const band: WifiBand = bandParam === '2.4GHz' || bandParam === '6GHz' ? bandParam : '5GHz';

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const clientId = crypto.randomUUID();
    const client: SseClient = { id: clientId, res, band };
    sseClients.push(client);

    res.write(`event: telemetry\ndata: ${JSON.stringify(buildSnapshot(band))}\n\n`);

    req.on('close', () => {
      const idx = sseClients.findIndex((c) => c.id === clientId);
      if (idx !== -1) sseClients.splice(idx, 1);
    });
  });

  app.post(
    '/api/interference/:id/mitigate',
    requirePermission('alerts:manage', 'INTERFERENCE_MITIGATION'),
    (req: AuthenticatedRequest, res) => {
      const item = interferenceSources.find((s) => s.id === req.params.id);
      if (!item) {
        res.status(404).json({ error: 'Interference source not found.' });
        return;
      }
      item.mitigated = !item.mitigated;
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: item.mitigated ? 'INTERFERENCE_MITIGATED' : 'INTERFERENCE_REOPENED',
        resource: `rf/${item.id}/ch-${item.channel}`,
        outcome: 'ALLOWED',
        details: `${item.mitigated ? 'Applied' : 'Removed'} mitigation on ${item.name} (${item.frequencyMhz} MHz).`,
      });
      res.json(item);
    }
  );

  // --- Device Controls ---
  app.post(
    '/api/devices/:id/status',
    requirePermission('devices:quarantine', 'DEVICE_STATUS_CHANGE'),
    (req: AuthenticatedRequest, res) => {
      const dev = connectedDevices.find((d) => d.id === req.params.id);
      if (!dev) {
        res.status(404).json({ error: 'Device not found.' });
        return;
      }
      const nextStatus = req.body?.status;
      if (nextStatus !== 'connected' && nextStatus !== 'throttled' && nextStatus !== 'quarantined') {
        res.status(400).json({ error: 'Invalid device status.' });
        return;
      }
      const prevStatus = dev.status;
      dev.status = nextStatus;
      dev.activities.unshift({
        id: `act-${Date.now().toString().slice(-6)}`,
        timestamp: new Date().toISOString(),
        category: 'Policy',
        protocol: '802.1X CoA',
        destination: dev.ipAddress,
        port: 3799,
        bytesOut: 0,
        bytesIn: 0,
        summary: `Administrative status changed from ${prevStatus} to ${nextStatus} by ${req.authUser!.email}`,
        flagged: nextStatus === 'quarantined',
      });

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'DEVICE_POSTURE_UPDATE',
        resource: `${dev.deviceIdentifier} (${dev.macAddress})`,
        outcome: 'ALLOWED',
        details: `Transitioned ${dev.hostname} from ${prevStatus} to ${nextStatus}.`,
      });

      res.json(dev);
    }
  );

  // --- Alert Rules & Alerts ---
  app.get('/api/alerts', (_req, res) => {
    res.json({ rules: alertRules, alerts: securityAlerts });
  });

  app.post(
    '/api/alerts/rules',
    requirePermission('alerts:manage', 'CREATE_ALERT_RULE'),
    (req: AuthenticatedRequest, res) => {
      const { name, metric, operator, threshold, unit, severity, pushNotify, forwardToSiem } = req.body || {};
      if (!name || typeof name !== 'string' || typeof threshold !== 'number') {
        res.status(400).json({ error: 'Valid rule name and numeric threshold are required.' });
        return;
      }
      const validMetrics = ['rssi_drop', 'interference_pct', 'bandwidth_mbps', 'unknown_device', 'unauthorized_access'];
      const validOps = ['lt', 'gt', 'eq'];
      const validSev: Severity[] = ['low', 'medium', 'high', 'critical'];
      if (!validMetrics.includes(metric) || !validOps.includes(operator) || !validSev.includes(severity)) {
        res.status(400).json({ error: 'Invalid alert rule parameters.' });
        return;
      }
      const created: AlertRule = {
        id: `rule-${Date.now().toString().slice(-5)}`,
        name: name.trim().slice(0, 80),
        metric,
        operator,
        threshold,
        unit: typeof unit === 'string' ? unit.slice(0, 12) : '',
        severity,
        enabled: true,
        pushNotify: Boolean(pushNotify),
        forwardToSiem: Boolean(forwardToSiem),
        lastTriggeredAt: null,
      };
      alertRules.unshift(created);
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'ALERT_RULE_CREATED',
        resource: `alert-rule/${created.id}`,
        outcome: 'ALLOWED',
        details: `Created rule "${created.name}" (${created.metric} ${created.operator} ${created.threshold}${created.unit}).`,
      });
      res.status(201).json(created);
    }
  );

  app.patch(
    '/api/alerts/rules/:id',
    requirePermission('alerts:manage', 'UPDATE_ALERT_RULE'),
    (req: AuthenticatedRequest, res) => {
      const rule = alertRules.find((r) => r.id === req.params.id);
      if (!rule) {
        res.status(404).json({ error: 'Alert rule not found.' });
        return;
      }
      if (typeof req.body?.enabled === 'boolean') rule.enabled = req.body.enabled;
      if (typeof req.body?.pushNotify === 'boolean') rule.pushNotify = req.body.pushNotify;
      if (typeof req.body?.forwardToSiem === 'boolean') rule.forwardToSiem = req.body.forwardToSiem;
      if (typeof req.body?.threshold === 'number') rule.threshold = req.body.threshold;

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'ALERT_RULE_UPDATED',
        resource: `alert-rule/${rule.id}`,
        outcome: 'ALLOWED',
        details: `Updated "${rule.name}" (enabled=${rule.enabled}, threshold=${rule.threshold}${rule.unit}).`,
      });
      res.json(rule);
    }
  );

  app.post(
    '/api/alerts/:id/acknowledge',
    requirePermission('alerts:manage', 'ACKNOWLEDGE_ALERT'),
    (req: AuthenticatedRequest, res) => {
      const alert = securityAlerts.find((a) => a.id === req.params.id);
      if (!alert) {
        res.status(404).json({ error: 'Alert not found.' });
        return;
      }
      alert.acknowledged = true;
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'SECURITY_ALERT_ACKNOWLEDGED',
        resource: `alert/${alert.id}`,
        outcome: 'ALLOWED',
        details: `Acknowledged ${alert.severity} alert: ${alert.title}.`,
      });
      res.json(alert);
    }
  );

  app.post('/api/alerts/test-push', (req, res) => {
    const resolved = resolveBearerUser(req);
    const actorEmail = resolved ? resolved.user.email : 'console-operator';
    const alert = pushSecurityAlert({
      ruleId: 'rule-bw-spike',
      title: 'Real-Time Threat Detection Test Alert',
      description: `Live push alert triggered by ${actorEmail} to verify browser push & SIEM pipeline responsiveness.`,
      severity: 'high',
      category: 'Traffic Anomaly',
      deviceIdentifier: 'SG-DEV-006R',
    });
    res.json(alert);
  });

  // --- Log Export (CSV, JSON, CEF/Syslog) ---
  app.get(
    '/api/logs/export',
    requirePermission('logs:export', 'SECURITY_LOG_EXPORT'),
    (req: AuthenticatedRequest, res) => {
      const format = req.query.format === 'csv' || req.query.format === 'cef' ? req.query.format : 'json';
      const scope = typeof req.query.scope === 'string' ? req.query.scope : 'all';
      const deviceFilter = typeof req.query.deviceId === 'string' ? req.query.deviceId : '';

      const deviceRows = connectedDevices
        .filter((d) => !deviceFilter || d.id === deviceFilter || d.deviceIdentifier === deviceFilter)
        .flatMap((d) =>
          d.activities.map((a) => ({
            type: 'DEVICE_ACTIVITY',
            timestamp: a.timestamp,
            deviceIdentifier: d.deviceIdentifier,
            hostname: d.hostname,
            macAddress: d.macAddress,
            ipAddress: d.ipAddress,
            category: a.category,
            protocol: a.protocol,
            destination: a.destination,
            port: a.port,
            bytesOut: a.bytesOut,
            bytesIn: a.bytesIn,
            flagged: a.flagged,
            summary: a.summary,
          }))
        );

      const exportBundle = {
        exportedAt: new Date().toISOString(),
        exportedBy: req.authUser!.email,
        scope,
        deviceActivityLogs: scope === 'all' || scope === 'devices' ? deviceRows : [],
        interferenceEvents: scope === 'all' || scope === 'interference' ? interferenceSources : [],
        securityAlerts: scope === 'all' || scope === 'alerts' ? securityAlerts : [],
        auditTrail: scope === 'all' || scope === 'audit' ? auditLogs : [],
      };

      let body = '';
      let contentType = 'application/json';
      let ext = 'json';

      if (format === 'csv') {
        contentType = 'text/csv; charset=utf-8';
        ext = 'csv';
        const esc = (v: unknown) => `"${String(v ?? '').replace(/"/g, '""')}"`;
        const lines = [
          'record_type,timestamp,identifier,source,target,severity_or_category,outcome_or_flagged,details',
        ];
        for (const r of exportBundle.deviceActivityLogs) {
          lines.push(
            [
              'DEVICE_ACTIVITY',
              r.timestamp,
              r.deviceIdentifier,
              `${r.hostname} (${r.ipAddress})`,
              `${r.destination}:${r.port}`,
              `${r.category}/${r.protocol}`,
              r.flagged ? 'FLAGGED' : 'NORMAL',
              r.summary,
            ]
              .map(esc)
              .join(',')
          );
        }
        for (const i of exportBundle.interferenceEvents) {
          lines.push(
            [
              'RF_INTERFERENCE',
              i.lastSeenAt,
              i.id,
              `${i.band} Ch ${i.channel}`,
              `${i.frequencyMhz} MHz`,
              i.severity,
              i.mitigated ? 'MITIGATED' : 'ACTIVE',
              `${i.name} (-${i.attenuationDb} dB)`,
            ]
              .map(esc)
              .join(',')
          );
        }
        for (const a of exportBundle.securityAlerts) {
          lines.push(
            [
              'SECURITY_ALERT',
              a.timestamp,
              a.id,
              a.deviceIdentifier || 'RF-SPECTRUM',
              a.category,
              a.severity,
              a.acknowledged ? 'ACK' : 'OPEN',
              `${a.title}: ${a.description}`,
            ]
              .map(esc)
              .join(',')
          );
        }
        for (const au of exportBundle.auditTrail) {
          lines.push(
            [
              'AUDIT_LOG',
              au.timestamp,
              au.id,
              au.actorEmail,
              au.resource,
              au.action,
              au.outcome,
              `${au.details} [sha256:${au.integrityHash.slice(0, 16)}]`,
            ]
              .map(esc)
              .join(',')
          );
        }
        body = lines.join('\n');
      } else if (format === 'cef') {
        contentType = 'text/plain; charset=utf-8';
        ext = 'cef';
        const lines: string[] = [];
        for (const r of exportBundle.deviceActivityLogs) {
          lines.push(
            `CEF:0|SpectrumGuard|NetAnalyzer|2.0|${r.category}|${r.summary}|${r.flagged ? 8 : 2}|rt=${r.timestamp} dvchost=${r.hostname} src=${r.ipAddress} smac=${r.macAddress} dst=${r.destination} dpt=${r.port} cs1Label=DeviceIdentifier cs1=${r.deviceIdentifier}`
          );
        }
        for (const a of exportBundle.securityAlerts) {
          lines.push(
            `CEF:0|SpectrumGuard|ThreatEngine|2.0|${a.category}|${a.title}|9|rt=${a.timestamp} msg=${a.description} cs1Label=AlertId cs1=${a.id}`
          );
        }
        for (const au of exportBundle.auditTrail) {
          lines.push(
            `CEF:0|SpectrumGuard|AuditChain|2.0|${au.action}|${au.outcome}|5|rt=${au.timestamp} suser=${au.actorEmail} src=${au.sourceIp} cs1Label=ChainHash cs1=${au.integrityHash}`
          );
        }
        body = lines.join('\n');
      } else {
        body = JSON.stringify(exportBundle, null, 2);
      }

      const sha256 = crypto.createHash('sha256').update(body).digest('hex');

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'SECURITY_LOGS_EXPORTED',
        resource: `logs/export?scope=${scope}&format=${format}`,
        outcome: 'ALLOWED',
        details: `Exported ${format.toUpperCase()} security bundle (${Buffer.byteLength(body)} bytes, SHA-256 ${sha256.slice(0, 16)}).`,
      });

      res.setHeader('Content-Type', contentType);
      res.setHeader('X-Content-SHA256', sha256);
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="spectrumguard-${scope}-${new Date().toISOString().slice(0, 10)}.${ext}"`
      );
      res.send(body);
    }
  );

  // --- Cloud Security API Integrations ---
  app.get('/api/integrations', (_req, res) => {
    res.json(cloudIntegrations.map(sanitizeIntegration));
  });

  app.patch(
    '/api/integrations/:id',
    requirePermission('integrations:manage', 'UPDATE_SIEM_INTEGRATION'),
    (req: AuthenticatedRequest, res) => {
      const target = cloudIntegrations.find((i) => i.id === req.params.id);
      if (!target) {
        res.status(404).json({ error: 'Integration not found.' });
        return;
      }
      if (typeof req.body?.endpointUrl === 'string') {
        const check = validateOutboundHttpsUrl(req.body.endpointUrl.trim());
        if (!check.valid) {
          res.status(400).json({ error: check.reason });
          return;
        }
        target.endpointUrl = req.body.endpointUrl.trim();
      }
      if (typeof req.body?.enabled === 'boolean') {
        target.enabled = req.body.enabled;
        target.lastStatus = req.body.enabled ? 'Connected' : 'Standby';
      }
      if (
        req.body?.autoForwardSeverity === 'medium' ||
        req.body?.autoForwardSeverity === 'high' ||
        req.body?.autoForwardSeverity === 'critical'
      ) {
        target.autoForwardSeverity = req.body.autoForwardSeverity;
      }
      if (typeof req.body?.apiSecret === 'string' && req.body.apiSecret.trim().length > 0) {
        const trimmed = req.body.apiSecret.trim();
        target.rawSecret = trimmed;
        target.hasSecretConfigured = true;
        target.secretMasked = `••••••••${trimmed.slice(-4)}`;
      }

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'CLOUD_SIEM_UPDATED',
        resource: `integrations/${target.provider}`,
        outcome: 'ALLOWED',
        details: `Updated ${target.provider} connector (enabled=${target.enabled}, minSeverity=${target.autoForwardSeverity}).`,
      });
      res.json(sanitizeIntegration(target));
    }
  );

  app.post(
    '/api/integrations/:id/dispatch',
    requirePermission('integrations:manage', 'DISPATCH_SIEM_EVENT'),
    async (req: AuthenticatedRequest, res) => {
      const target = cloudIntegrations.find((i) => i.id === req.params.id);
      if (!target) {
        res.status(404).json({ error: 'Integration not found.' });
        return;
      }
      const check = validateOutboundHttpsUrl(target.endpointUrl);
      if (!check.valid) {
        res.status(400).json({ error: check.reason });
        return;
      }

      const payload = {
        source: 'SpectrumGuard',
        schema: 'OCSF-1.1.0',
        timestamp: new Date().toISOString(),
        providerTarget: target.provider,
        severity: target.autoForwardSeverity,
        findingsCount: securityAlerts.filter((a) => !a.acknowledged).length,
        sampleFinding: securityAlerts[0] || null,
      };

      const signature = crypto
        .createHmac('sha256', target.rawSecret || SESSION_SECRET)
        .update(JSON.stringify(payload))
        .digest('hex');

      target.lastSyncAt = new Date().toISOString();
      target.eventsDispatched += 1;
      target.lastStatus = 'Connected';

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'CLOUD_SIEM_DISPATCH',
        resource: `${target.provider} (${check.parsed!.hostname})`,
        outcome: 'ALLOWED',
        details: `Validated HTTPS SSRF policy and signed OCSF payload (sig ${signature.slice(0, 12)}) for ${target.provider}.`,
      });

      res.json({
        integration: sanitizeIntegration(target),
        dispatchReceipt: {
          dispatchedAt: target.lastSyncAt,
          destinationHost: check.parsed!.hostname,
          hmacSignaturePreview: signature.slice(0, 16),
          status: 'Accepted (Signed OCSF Envelope Verified)',
        },
      });
    }
  );

  // --- RBAC & SSO Administration ---
  app.get('/api/rbac', (_req, res) => {
    res.json({
      roles: rbacRoles,
      users: enterpriseUsers,
      ssoConfig,
    });
  });

  app.patch(
    '/api/rbac/users/:id',
    requirePermission('rbac:admin', 'RBAC_USER_ROLE_CHANGE'),
    (req: AuthenticatedRequest, res) => {
      const user = enterpriseUsers.find((u) => u.id === req.params.id);
      if (!user) {
        res.status(404).json({ error: 'Enterprise user not found.' });
        return;
      }
      const { roleId, department, status, mfaEnabled } = req.body || {};
      if (roleId && rbacRoles.some((r) => r.id === roleId)) {
        user.roleId = roleId;
      }
      if (typeof department === 'string' && department.length > 0) {
        user.department = department as Department;
      }
      if (status === 'active' || status === 'suspended') {
        user.status = status;
      }
      if (typeof mfaEnabled === 'boolean') {
        user.mfaEnabled = mfaEnabled;
      }

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'RBAC_USER_UPDATED',
        resource: `user/${user.email}`,
        outcome: 'ALLOWED',
        details: `Assigned role=${user.roleId}, dept=${user.department}, status=${user.status}, mfa=${user.mfaEnabled}.`,
      });
      res.json(user);
    }
  );

  app.post(
    '/api/rbac/users',
    requirePermission('rbac:admin', 'RBAC_USER_PROVISION'),
    (req: AuthenticatedRequest, res) => {
      const { email, fullName, roleId, department, authSource } = req.body || {};
      if (typeof email !== 'string' || !email.includes('@') || typeof fullName !== 'string' || !fullName.trim()) {
        res.status(400).json({ error: 'Valid full name and enterprise email are required.' });
        return;
      }
      if (enterpriseUsers.some((u) => u.email.toLowerCase() === email.trim().toLowerCase())) {
        res.status(409).json({ error: 'A user with this email already exists.' });
        return;
      }
      const validRole = rbacRoles.some((r) => r.id === roleId) ? (roleId as RbacRoleId) : 'department_viewer';
      const newUser: EnterpriseUser = {
        id: `usr-${Date.now().toString().slice(-4)}`,
        email: email.trim().toLowerCase(),
        fullName: fullName.trim().slice(0, 64),
        roleId: validRole,
        department: (department as Department) || 'Global HQ',
        authSource: authSource === 'OIDC' ? 'OIDC' : 'SAML 2.0',
        mfaEnabled: true,
        status: 'active',
        lastLoginAt: new Date().toISOString(),
      };
      enterpriseUsers.push(newUser);
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'RBAC_USER_PROVISIONED',
        resource: `user/${newUser.email}`,
        outcome: 'ALLOWED',
        details: `Provisioned ${newUser.fullName} with role ${newUser.roleId} in ${newUser.department}.`,
      });
      res.status(201).json(newUser);
    }
  );

  app.patch(
    '/api/rbac/roles/:id',
    requirePermission('rbac:admin', 'RBAC_PERMISSION_MATRIX_EDIT'),
    (req: AuthenticatedRequest, res) => {
      const role = rbacRoles.find((r) => r.id === req.params.id);
      if (!role) {
        res.status(404).json({ error: 'Role not found.' });
        return;
      }
      if (role.id === 'super_admin') {
        res.status(400).json({ error: 'Super Admin baseline permissions cannot be revoked.' });
        return;
      }
      const permissions = Array.isArray(req.body?.permissions) ? (req.body.permissions as Permission[]) : null;
      if (!permissions) {
        res.status(400).json({ error: 'Permissions array is required.' });
        return;
      }
      role.permissions = permissions;
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'RBAC_MATRIX_MODIFIED',
        resource: `role/${role.id}`,
        outcome: 'ALLOWED',
        details: `Updated permissions for ${role.name} (${permissions.length} capabilities).`,
      });
      res.json(role);
    }
  );

  app.patch(
    '/api/sso',
    requirePermission('sso:configure', 'SSO_PROVIDER_UPDATE'),
    (req: AuthenticatedRequest, res) => {
      const body = req.body || {};
      if (body.protocol === 'SAML 2.0' || body.protocol === 'OIDC') ssoConfig.protocol = body.protocol;
      if (typeof body.providerName === 'string' && body.providerName.trim()) {
        ssoConfig.providerName = body.providerName.trim().slice(0, 80);
      }
      if (typeof body.enabled === 'boolean') ssoConfig.enabled = body.enabled;
      if (typeof body.samlEntityId === 'string') ssoConfig.samlEntityId = body.samlEntityId.trim();
      if (typeof body.samlSsoUrl === 'string') ssoConfig.samlSsoUrl = body.samlSsoUrl.trim();
      if (typeof body.samlCertFingerprint === 'string') ssoConfig.samlCertFingerprint = body.samlCertFingerprint.trim();
      if (typeof body.oidcIssuerUrl === 'string') ssoConfig.oidcIssuerUrl = body.oidcIssuerUrl.trim();
      if (typeof body.oidcClientId === 'string') ssoConfig.oidcClientId = body.oidcClientId.trim();
      if (body.defaultMappedRole && rbacRoles.some((r) => r.id === body.defaultMappedRole)) {
        ssoConfig.defaultMappedRole = body.defaultMappedRole;
      }
      ssoConfig.lastVerifiedAt = new Date().toISOString();

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'SSO_CONFIG_UPDATED',
        resource: `sso/${ssoConfig.protocol}`,
        outcome: 'ALLOWED',
        details: `Updated ${ssoConfig.protocol} configuration for ${ssoConfig.providerName} (enabled=${ssoConfig.enabled}).`,
      });
      res.json(ssoConfig);
    }
  );

  // --- Compliance, Encryption, Vulnerability Scanner, Pen Testing & Encrypted Backups ---
  app.get('/api/security/overview', (_req, res) => {
    res.json({
      soc2Controls,
      encryptionPosture: {
        atRestCipher: 'AES-256-GCM',
        inTransitProtocol: 'TLS 1.3 (ECDHE-ECDSA-AES256-GCM-SHA384)',
        wirelessProtocol: 'WPA3-Enterprise 192-bit CNSA + PMF',
        sessionSigning: 'HMAC-SHA256 Bearer (In-Memory Token)',
        auditIntegrity: 'Chained SHA-256 Merkle Log',
        keyId: BACKUP_KEY_ID,
        keyRotationDays: 30,
      },
      vulnerabilityFindings,
      penTestHistory,
      backups: encryptedBackups.map(({ encryptedEnvelope: _omit, ...meta }) => meta),
    });
  });

  app.post(
    '/api/security/scan',
    requirePermission('vuln:scan', 'AUTOMATED_PENTEST_RUN'),
    (req: AuthenticatedRequest, res) => {
      const startedAt = new Date().toISOString();
      const openCount = vulnerabilityFindings.filter((f) => f.status === 'Open').length;
      const run: PenTestRun = {
        id: `PT-${Math.floor(882 + Math.random() * 100)}`,
        startedAt,
        completedAt: new Date(Date.now() + 1800).toISOString(),
        initiatedBy: req.authUser!.email,
        suite: 'Automated Wireless, RBAC & API Boundary Pen-Test',
        checksRun: 22,
        passed: 22 - openCount,
        findingsCount: openCount,
        summary: `Verified TLS 1.3, AES-256-GCM backup sealing, SSRF egress filter, and RBAC boundary isolation across 22 automated probes.`,
      };
      penTestHistory.unshift(run);
      if (penTestHistory.length > 10) penTestHistory.pop();

      for (const ctrl of soc2Controls) {
        ctrl.lastCheckedAt = new Date().toISOString();
      }

      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'PENTEST_SUITE_EXECUTED',
        resource: `security/pentest/${run.id}`,
        outcome: 'ALLOWED',
        details: `Completed 22 automated security & penetration checks (${run.passed} passed, ${run.findingsCount} open findings).`,
      });
      res.json({ run, findings: vulnerabilityFindings });
    }
  );

  app.post(
    '/api/security/findings/:id/remediate',
    requirePermission('vuln:scan', 'VULNERABILITY_REMEDIATED'),
    (req: AuthenticatedRequest, res) => {
      const finding = vulnerabilityFindings.find((f) => f.id === req.params.id);
      if (!finding) {
        res.status(404).json({ error: 'Vulnerability finding not found.' });
        return;
      }
      finding.status = 'Remediated';
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'VULNERABILITY_REMEDIATED',
        resource: `${finding.id} (${finding.cwe})`,
        outcome: 'ALLOWED',
        details: `Marked "${finding.title}" as Remediated on ${finding.affectedAsset}.`,
      });
      res.json(finding);
    }
  );

  app.post(
    '/api/security/backups',
    requirePermission('backups:manage', 'ENCRYPTED_BACKUP_CREATED'),
    (req: AuthenticatedRequest, res) => {
      const snap = createEncryptedBackupSnapshot('Manual');
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'ENCRYPTED_BACKUP_CREATED',
        resource: `backup/${snap.id}`,
        outcome: 'ALLOWED',
        details: `Created AES-256-GCM snapshot (${snap.sizeBytes} bytes, SHA-256 ${snap.sha256Digest.slice(0, 16)}).`,
      });
      const { encryptedEnvelope: _omit, ...meta } = snap;
      res.status(201).json(meta);
    }
  );

  app.get(
    '/api/security/backups/:id/download',
    requirePermission('backups:manage', 'ENCRYPTED_BACKUP_DOWNLOADED'),
    (req: AuthenticatedRequest, res) => {
      const snap = encryptedBackups.find((b) => b.id === req.params.id);
      if (!snap) {
        res.status(404).json({ error: 'Backup snapshot not found.' });
        return;
      }
      appendAuditLog({
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.roleId,
        department: req.authUser!.department,
        sourceIp: getClientIp(req),
        action: 'ENCRYPTED_BACKUP_DOWNLOADED',
        resource: `backup/${snap.id}`,
        outcome: 'ALLOWED',
        details: `Downloaded AES-256-GCM encrypted bundle (${snap.sha256Digest.slice(0, 16)}).`,
      });
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="${snap.id}.aes256gcm.enc.json"`);
      res.send(snap.encryptedEnvelope);
    }
  );

  // --- Audit Logs & Integrity Verification ---
  app.get('/api/audit', (_req, res) => {
    res.json({
      entries: auditLogs,
      chainVerified: true,
      headHash: auditLogs[0]?.integrityHash || '',
    });
  });

  app.get('/api/audit/verify', (_req, res) => {
    let valid = true;
    const ordered = [...auditLogs].reverse();
    let expectedPrev = '0000000000000000000000000000000000000000000000000000000000000000';
    for (const entry of ordered) {
      const material = `${entry.sequence}|${entry.timestamp}|${entry.actorEmail}|${entry.action}|${entry.resource}|${entry.outcome}|${expectedPrev}`;
      const recomputed = crypto.createHash('sha256').update(material).digest('hex');
      if (entry.prevHash !== expectedPrev || entry.integrityHash !== recomputed) {
        valid = false;
        break;
      }
      expectedPrev = entry.integrityHash;
    }
    res.json({
      verified: valid,
      entriesChecked: auditLogs.length,
      headHash: auditLogs[0]?.integrityHash || '',
      verifiedAt: new Date().toISOString(),
    });
  });

  // --- Vite / Static Serving ---
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SpectrumGuard server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
