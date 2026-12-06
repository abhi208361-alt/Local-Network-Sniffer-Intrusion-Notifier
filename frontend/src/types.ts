export interface Device {
  id: number
  ip_address: string | null
  ipv4_address: string | null
  ipv6_address: string | null
  mac_address: string | null
  hostname: string | null
  vendor: string | null
  network_interface: string | null
  discovery_source: string
  observation_status: string
  trust_state: 'trusted' | 'untrusted' | 'unclassified'
  confidence: number
  analyst_notes: string | null
  trusted: boolean
  first_seen: string
  last_seen: string
}

export interface DeviceStats {
  total: number
  recent_24h: number
  new_24h: number
  trusted: number
  unclassified: number
}

export interface DeviceHistoryRecord {
  event_type: string
  ipv4_address: string | null
  ipv6_address: string | null
  mac_address: string | null
  network_interface: string | null
  discovery_source: string
  observation_status: string
  trust_state: string
  confidence: number
  observed_at: string
}

export interface EventRecord {
  id: number
  rule_id: string | null
  category: string
  severity: string
  description: string
  source_ip: string | null
  destination_ip: string | null
  protocol: string | null
  evidence: string
  evidence_fields: Record<string, unknown>
  risk_score: number
  risk_explanation: string
  acknowledged: boolean
  false_positive: boolean
  analyst_notes: string | null
  created_at: string
}

export interface DetectionRule {
  rule_id: string
  name: string
  description: string
  threshold: number
  window_seconds: number
  severity: string
  cooldown_seconds: number
  enabled: boolean
}

export interface DetectionStat {
  rule_id: string | null
  severity: string
  count: number
}

export interface DetectionExclusion {
  id: number
  source_ip: string
  rule_id: string | null
  reason: string
  created_at: string
  expires_at: string
  expired?: boolean
}

export interface Packet {
  observed_at: string
  source_ip: string | null
  destination_ip: string | null
  source_port: number | null
  destination_port: number | null
  protocol: string
  packet_length: number
  tcp_flags: string | null
  dns_query_length: number | null
  dns_label_count: number | null
  dns_max_label_length: number | null
  interface: string | null
}

export interface InterfaceInfo {
  name: string
  ipv4_address: string | null
  ipv6_address: string | null
  mac_address: string | null
  is_up: boolean
  speed_mbps: number
}

export interface Health {
  status: string
  database: string
  database_size_bytes?: number | null
  persistence?: {
    queue_depth: number
    queue_capacity: number
    dropped_packets: number
    failed_writes: number
    last_error: string | null
  }
  discovery?: {
    running: boolean
    queue_depth: number
    dropped_observations: number
    source_errors: Record<string, number>
    last_error: string | null
  }
}

export interface CaptureStatus {
  running: boolean
  worker_running: boolean
  interface: string | null
  dropped_packets: number
  error_count: number
  last_error: string | null
  persistence_queue_depth?: number
  persistence_dropped?: number
  persistence_failed_writes?: number
}

export interface SocSummary {
  generated_at: string
  window_minutes: number
  kpis: {
    observed_events: number
    active_detections: number
    critical_detections: number
    high_detections: number
    observed_devices: number
    new_devices: number
    trusted_devices: number
    unclassified_devices: number
    enabled_rules: number
    traffic_packets: number
    traffic_bytes: number
  }
  capture: { running: boolean; interface: string | null; error_count: number; dropped_packets: number }
  persistence: { queue_depth: number; queue_capacity: number; dropped_packets: number; failed_writes: number }
  severity_distribution: { severity: string; count: number }[]
  recent_events: EventRecord[]
}

export interface TrafficAnalytics {
  since: string
  until: string
  bucket_minutes: number
  total_packets: number
  total_bytes: number
  timeline: { timestamp: string; packets: number; bytes: number }[]
  protocols: { protocol: string; packets: number; bytes: number }[]
  top_sources: { ip: string; packets: number; bytes: number }[]
  top_destinations: { ip: string; packets: number; bytes: number }[]
  interfaces: { interface: string; packets: number; bytes: number }[]
}

export interface BehaviorProfile {
  source_ip: string
  window_hours: number
  packets: number
  bytes: number
  average_packets_per_second: number
  first_observed: string | null
  last_observed: string | null
  common_protocols: { protocol: string; packets: number }[]
  common_destination_ports: { port: number; packets: number }[]
  detection_count: number
  identity_confidence: string
}

export interface Incident {
  id: number
  title: string
  description: string
  severity: string
  priority: string
  status: string
  assigned_analyst: string | null
  resolution_summary: string | null
  created_at: string
  updated_at: string
  closed_at: string | null
  event_ids?: number[]
  device_ids?: number[]
  evidence?: { id: number; source_type: string; source_id: number | null; details: string; observed_at: string | null; added_at: string }[]
  timeline?: { id: number; actor: string; action: string; details: Record<string, unknown>; created_at: string }[]
  detections?: EventRecord[]
}

export interface ThreatIndicator {
  id: number
  indicator_type: string
  value: string
  category: string
  description: string
  source: string
  confidence: number
  severity: string
  first_seen: string
  updated_at: string
  expires_at: string | null
  analyst_notes: string | null
  enabled: boolean
  expired: boolean
}

export interface ThreatMatch {
  id: number
  indicator: ThreatIndicator
  packet_id: number
  event_id: number | null
  matched_field: string
  matched_value: string
  observed_at: string
}

export interface ReportJob {
  id: number
  report_type: string
  output_format: string
  status: string
  since: string
  until: string
  filename: string | null
  error: string | null
  created_at: string
  completed_at: string | null
}
