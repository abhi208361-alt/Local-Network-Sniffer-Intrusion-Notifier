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
