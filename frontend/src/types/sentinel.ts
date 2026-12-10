export interface SecurityEventT {
  id: number;
  created_at: string;
  source: string;
  category: string;
  event_type: string;
  severity: string;
  message: string;
  username: string;
  source_ip: string;
  target: string;
  details: Record<string, unknown>;
  is_simulated: boolean;
}

export interface AlertT {
  id: number;
  alert_type: string;
  severity: string;
  title: string;
  description: string;
  username: string;
  resource: string;
  status: string;
  is_simulated: boolean;
  acknowledged_by?: string | null;
  created_at: string;
}

export interface ActionT {
  id: number;
  incident_id: number | null;
  action_type: string;
  action_label: string;
  target: string;
  parameters: Record<string, unknown>;
  rationale: string;
  status: string;
  requested_by: string;
  approved_by: string;
  executed_at: string | null;
  result: string;
  reversible: boolean;
  automated: boolean;
  is_simulated: boolean;
  created_at: string;
}

export interface IncidentT {
  id: number;
  reference: string;
  title: string;
  description: string;
  category: string;
  severity: string;
  status: string;
  assignee: string;
  source_alert_id: number | null;
  affected_username: string;
  affected_ip: string;
  affected_asset: string;
  is_simulated: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  playbook: { action_type: string; label: string }[];
  timeline?: { id: number; author: string; kind: string; body: string; created_at: string }[];
  actions?: ActionT[];
}

export interface SocSummary {
  generated_at: string;
  include_simulated: boolean;
  threat_level: "low" | "guarded" | "elevated" | "critical";
  security_score: number;
  directory_mode: string;
  simulated_ratio: number;
  incidents: {
    open: number;
    by_severity: Record<string, number>;
    by_status: Record<string, number>;
    recent: { id: number; reference: string; title: string; severity: string; status: string; is_simulated: boolean; created_at: string }[];
  };
  alerts: { open: number; by_type: Record<string, number> };
  auth: { failures_24h: number; success_24h: number; top_failure_sources: { ip: string; count: number }[] };
  timeline: { hour: string; events: number; threats: number; auth_failures: number; auth_success: number }[];
  recent_events: SecurityEventT[];
  vulnerabilities: { open: number; by_severity: Record<string, number> };
  network: { total: number; up: number; down: number; degraded: number; live: number };
  endpoints: { total: number; high_risk: number; avg_risk: number };
  compliance: { score: number; passed: number; failed: number; at: string } | null;
  response: { blocked_ips: number; pending_actions: number };
  tactics: { tactic: string; count: number }[];
}

export interface NetDevice {
  id: number;
  node_id: string;
  name: string;
  device_type: string;
  model: string;
  ip_address: string;
  vlan_id: number | null;
  check_port: number | null;
  monitor_mode: "live" | "simulated";
  is_simulated: boolean;
  status: string;
  latency_ms: number | null;
  cpu_pct: number | null;
  mem_pct: number | null;
  last_checked: string | null;
  last_error: string;
}

export interface TopoNode {
  node_id: string;
  name: string;
  device_type: string;
  model: string;
  ip: string;
  vlan: number | null;
  x: number;
  y: number;
  status: string;
  latency_ms: number | null;
  segment: "lab" | "vmware";
  is_simulated: boolean;
  color: string;
}

export interface Topology {
  nodes: TopoNode[];
  links: { source: string; target: string; label: string; segment: string }[];
  vlans: { vlan_id: number; name: string; department: string; subnet: string; gateway: string; dhcp_pool: string; switch_ports: string; color: string }[];
  acl_rules: { acl_name: string; applied_on: string; rule: string; effect: string }[];
  acl_matrix: { vlans: { id: number; name: string }[]; cells: { src: number; dst: number; effect: string; acl: string }[] };
  notice: string;
}

export interface EndpointT {
  id: number;
  hostname: string;
  ip_address: string;
  os_name: string;
  os_version: string;
  kernel: string;
  department: string;
  firewall_enabled: boolean | null;
  antivirus_enabled: boolean | null;
  disk_encrypted: boolean | null;
  auto_updates_enabled: boolean | null;
  pending_updates: number | null;
  security_updates: number | null;
  ssh_root_login: boolean | null;
  listening_ports: number[];
  threats_detected: number;
  risk_score: number;
  risk_level: string;
  issues: string[];
  isolated: boolean;
  source: string;
  is_simulated: boolean;
  last_report_at: string;
}

export interface VulnT {
  id: number;
  title: string;
  description: string;
  asset: string;
  category: string;
  severity: string;
  cvss: number;
  remediation: string;
  status: string;
  first_seen: string;
  last_seen: string;
  is_simulated: boolean;
}

export interface ComplianceResult {
  id: string;
  title: string;
  cis: string;
  nist: string;
  domain: string;
  status: "pass" | "fail" | "na";
  evidence: string;
}

export interface ComplianceSnap {
  id: number;
  score: number;
  passed: number;
  failed: number;
  results: ComplianceResult[];
  created_at: string;
}

export interface BackupT {
  filename: string;
  size_bytes: number;
  sha256: string;
  kind: string;
  note?: string;
  created_by?: string;
  created_at?: string;
  last_verified_at?: string | null;
  last_verify_ok?: boolean | null;
}

export interface SentinelSettingsT {
  lockout_threshold: number;
  lockout_window_mins: number;
  lockout_duration_mins: number;
  bruteforce_ip_threshold: number;
  spray_user_threshold: number;
  business_hours_start: number;
  business_hours_end: number;
  auto_response_enabled: boolean;
  auto_block_minutes: number;
  require_two_person_approval: boolean;
}
