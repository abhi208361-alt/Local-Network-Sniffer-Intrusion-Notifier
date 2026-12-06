export interface Device {
  id: number
  ip_address: string
  mac_address: string | null
  hostname: string | null
  trusted: boolean
  first_seen: string
  last_seen: string
}

export interface EventRecord {
  id: number
  category: string
  severity: string
  description: string
  source_ip: string | null
  evidence: string
  acknowledged: boolean
  created_at: string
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
  mac_address: string | null
  is_up: boolean
  speed_mbps: number
}

export interface Health {
  status: string
  database: string
}

export interface CaptureStatus {
  running: boolean
  interface: string | null
  dropped_packets: number
  error_count: number
  last_error: string | null
}
