use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ThreatLevel {
    Safe,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureStatus {
    Valid,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpConnectionInfo {
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub is_suspicious_port: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: String,
    pub cmd_line: String,
    pub cpu_usage: f32,
    pub memory_mb: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub status: String,
    pub user: String,
    pub threads: u32,
    pub uptime_sec: u64,
    pub is_system_critical: bool,
    pub threat_level: ThreatLevel,
    pub threat_score: u8,
    pub threat_reasons: Vec<String>,
    pub matched_flags: Vec<String>,
    pub publisher: String,
    pub signature_status: SignatureStatus,
    pub tcp_connections: Vec<TcpConnectionInfo>,
    pub child_count: u32,
    pub has_visible_window: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceEntry {
    pub id: String,
    pub name: String,
    pub source: String,
    pub hive: String,
    pub command: String,
    pub exe_path: String,
    pub registry_key: Option<String>,
    pub enabled: bool,
    pub signature_status: SignatureStatus,
    pub threat_level: ThreatLevel,
    pub threat_reasons: Vec<String>,
    pub removable: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSocket {
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
    pub is_external: bool,
    pub is_suspicious_port: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkInterfaceStat {
    pub name: String,
    pub rx_kb_s: f64,
    pub tx_kb_s: f64,
    pub total_rx_mb: f64,
    pub total_tx_mb: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessNetworkSummary {
    pub pid: u32,
    pub process_name: String,
    pub tcp_count: u32,
    pub udp_count: u32,
    pub external_count: u32,
    pub listen_count: u32,
    pub has_suspicious_port: bool,
    pub rx_kb_s: Option<f64>,
    pub tx_kb_s: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub timestamp: u64,
    pub total_rx_kb_s: f64,
    pub total_tx_kb_s: f64,
    pub total_rx_mb: f64,
    pub total_tx_mb: f64,
    pub tcp_count: usize,
    pub udp_count: usize,
    pub established_count: usize,
    pub listen_count: usize,
    pub external_count: usize,
    pub suspicious_count: usize,
    pub per_process_traffic_supported: bool,
    pub interfaces: Vec<NetworkInterfaceStat>,
    pub sockets: Vec<NetworkSocket>,
    pub per_process: Vec<ProcessNetworkSummary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkHealthStatus {
    Healthy,
    Degraded,
    RouterUnreachable,
    IspOutage,
    DnsFailure,
    AdapterDisconnected,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeHopStatus {
    pub id: String,
    pub label: String,
    pub target: String,
    pub ok: bool,
    pub latency_ms: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiLinkInfo {
    pub interface_name: String,
    pub state: String,
    pub radio_on: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub phy_standard: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub signal_pct: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub rx_rate_mbps: Option<u32>,
    pub tx_rate_mbps: Option<u32>,
    pub nearby_networks: usize,
    pub target_ssid_visible: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkIncident {
    pub id: String,
    pub timestamp: u64,
    pub time_label: String,
    pub source: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub duration_sec: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnostics {
    pub checked_at: u64,
    pub overall_status: NetworkHealthStatus,
    pub diagnosis_title: String,
    pub diagnosis_summary: String,
    pub probable_causes: Vec<String>,
    pub recommendations: Vec<String>,
    pub connection_type: String,
    pub adapter_name: Option<String>,
    pub link_speed_mbps: Option<u32>,
    pub gateway_ip: Option<String>,
    pub vpn_active: bool,
    pub vpn_name: Option<String>,
    pub wifi: Option<WifiLinkInfo>,
    pub hops: Vec<ProbeHopStatus>,
    pub incidents: Vec<NetworkIncident>,
    pub event_log_supported: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuProcessUsage {
    pub pid: u32,
    pub process_name: String,
    pub vram_mb: f64,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuDeviceInfo {
    pub index: u32,
    pub name: String,
    pub vendor: String,
    pub driver_version: String,
    pub utilization_gpu: Option<f32>,
    pub utilization_mem: Option<f32>,
    pub vram_used_mb: Option<f64>,
    pub vram_total_mb: Option<f64>,
    pub temperature_c: Option<f32>,
    pub power_draw_w: Option<f32>,
    pub power_limit_w: Option<f32>,
    pub clock_core_mhz: Option<u32>,
    pub clock_mem_mhz: Option<u32>,
    pub fan_speed_pct: Option<f32>,
    pub pstate: Option<String>,
    pub pcie_gen: Option<String>,
    pub pcie_width: Option<String>,
    pub resolution: Option<String>,
    pub refresh_hz: Option<u32>,
    pub sensors_source: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GpuSnapshot {
    pub timestamp: u64,
    pub devices: Vec<GpuDeviceInfo>,
    pub processes: Vec<GpuProcessUsage>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPartitionInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub kind: String,
    pub total_gb: f64,
    pub available_gb: f64,
    pub used_gb: f64,
    pub used_percent: f32,
    pub is_removable: bool,
    pub is_read_only: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalDiskInfo {
    pub friendly_name: String,
    pub media_type: String,
    pub bus_type: String,
    pub health_status: String,
    pub operational_status: String,
    pub size_gb: f64,
    pub temperature_c: Option<f32>,
    pub wear_pct: Option<f32>,
    pub power_on_hours: Option<u64>,
    pub read_errors: Option<u64>,
    pub write_errors: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSnapshot {
    pub timestamp: u64,
    pub partitions: Vec<DiskPartitionInfo>,
    pub physical_disks: Vec<PhysicalDiskInfo>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskEntryUsage {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub item_count: u64,
    pub share_pct: f32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskScanResult {
    pub root_path: String,
    pub parent_path: Option<String>,
    pub total_bytes: u64,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub truncated: bool,
    pub duration_ms: u64,
    pub entries: Vec<DiskEntryUsage>,
    pub largest_files: Vec<DiskEntryUsage>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStats {
    pub timestamp: u64,
    pub cpu_total: f32,
    pub cpu_cores: Vec<f32>,
    pub cpu_brand: String,
    pub cpu_freq_mhz: u64,
    pub ram_used_gb: f64,
    pub ram_total_gb: f64,
    pub ram_cached_gb: f64,
    pub ram_percent: f32,
    pub swap_used_gb: f64,
    pub swap_total_gb: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub uptime_sec: u64,
    pub process_count: usize,
    pub thread_count: u32,
    pub threat_count: usize,
    pub warning_count: usize,
    pub network_conn_count: usize,
    pub os_name: String,
    pub host_name: String,
    pub is_elevated: bool,
    pub self_cpu_usage: f32,
    pub self_memory_mb: f64,
    pub processes: Vec<ProcessInfo>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskManagerStatus {
    pub supported: bool,
    pub is_default: bool,
    pub current_debugger: Option<String>,
    pub current_exe_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationSettings {
    pub enabled: bool,
    pub network_outage: bool,
    pub network_recovery: bool,
    pub security_threat: bool,
    pub resource_spike: bool,
    pub quiet_mode: bool,
    pub monitor_name: Option<String>,
    pub duration_sec: u32,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            network_outage: true,
            network_recovery: true,
            security_threat: true,
            resource_spike: false,
            quiet_mode: false,
            monitor_name: None,
            duration_sec: 7,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorOption {
    pub name: String,
    pub label: String,
    pub width: u32,
    pub height: u32,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeNotificationItem {
    pub id: u64,
    pub kind: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub target_tab: Option<String>,
    pub created_at_ms: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToastOverlaySnapshot {
    pub window_style: String,
    pub glass_blur: u32,
    pub items: Vec<NativeNotificationItem>,
}
