export type ThreatLevel = 'safe' | 'warning' | 'danger';
export type SignatureStatus = 'valid' | 'unsigned' | 'invalid' | 'unknown';

export interface TcpConnectionInfo {
  localPort: number;
  remoteIp: string;
  remotePort: number;
  state: string;
  isSuspiciousPort: boolean;
}

export interface ProcessInfo {
  pid: number;
  parentPid: number | null;
  name: string;
  exePath: string;
  cmdLine: string;
  cpuUsage: number;
  memoryMb: number;
  diskReadMbS: number;
  diskWriteMbS: number;
  status: string;
  user: string;
  threads: number;
  uptimeSec: number;
  isSystemCritical: boolean;
  threatLevel: ThreatLevel;
  threatScore: number;
  threatReasons: string[];
  matchedFlags: string[];
  publisher: string;
  signatureStatus: SignatureStatus;
  tcpConnections: TcpConnectionInfo[];
  childCount: number;
  hasVisibleWindow?: boolean;
}

export interface PersistenceEntry {
  id: string;
  name: string;
  source: string;
  hive: string;
  command: string;
  exePath: string;
  registryKey?: string | null;
  enabled: boolean;
  signatureStatus: SignatureStatus;
  threatLevel: ThreatLevel;
  threatReasons: string[];
  removable: boolean;
}

export interface StartupTaskInput {
  name: string;
  exePath: string;
  args: string;
  scope: 'HKCU' | 'HKLM';
  runOnce: boolean;
}

export interface SystemStats {
  timestamp: number;
  cpuTotal: number;
  cpuCores: number[];
  cpuBrand: string;
  cpuFreqMhz: number;
  ramUsedGb: number;
  ramTotalGb: number;
  ramCachedGb: number;
  ramPercent: number;
  swapUsedGb: number;
  swapTotalGb: number;
  diskReadMbS: number;
  diskWriteMbS: number;
  uptimeSec: number;
  processCount: number;
  threadCount: number;
  threatCount: number;
  warningCount: number;
  networkConnCount: number;
  osName: string;
  hostName: string;
  isElevated: boolean;
  selfCpuUsage: number;
  selfMemoryMb: number;
  processes: ProcessInfo[];
}

export interface TelemetryPoint {
  timestamp: number;
  cpuTotal: number;
  cpuCores: number[];
  ramPercent: number;
  ramUsedGb: number;
  diskReadMbS: number;
  diskWriteMbS: number;
}

export interface NetworkSocket {
  protocol: string;
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  state: string;
  pid: number;
  processName: string;
  isExternal: boolean;
  isSuspiciousPort: boolean;
}

export interface NetworkInterfaceStat {
  name: string;
  rxKbS: number;
  txKbS: number;
  totalRxMb: number;
  totalTxMb: number;
}

export interface ProcessNetworkSummary {
  pid: number;
  processName: string;
  tcpCount: number;
  udpCount: number;
  externalCount: number;
  listenCount: number;
  hasSuspiciousPort: boolean;
  rxKbS: number | null;
  txKbS: number | null;
}

export interface NetworkSnapshot {
  timestamp: number;
  totalRxKbS: number;
  totalTxKbS: number;
  totalRxMb: number;
  totalTxMb: number;
  tcpCount: number;
  udpCount: number;
  establishedCount: number;
  listenCount: number;
  externalCount: number;
  suspiciousCount: number;
  perProcessTrafficSupported: boolean;
  interfaces: NetworkInterfaceStat[];
  sockets: NetworkSocket[];
  perProcess: ProcessNetworkSummary[];
}

export interface NetworkHistoryPoint {
  timestamp: number;
  rxKbS: number;
  txKbS: number;
}

export type NetworkHealthStatus =
  | 'healthy'
  | 'degraded'
  | 'router_unreachable'
  | 'isp_outage'
  | 'dns_failure'
  | 'adapter_disconnected';

export interface ProbeHopStatus {
  id: string;
  label: string;
  target: string;
  ok: boolean;
  latencyMs: number | null;
  detail: string;
}

export interface WifiLinkInfo {
  interfaceName: string;
  state: string;
  radioOn: boolean;
  ssid: string | null;
  bssid: string | null;
  phyStandard: string | null;
  band: string | null;
  channel: number | null;
  signalPct: number | null;
  rssiDbm: number | null;
  rxRateMbps: number | null;
  txRateMbps: number | null;
  nearbyNetworks: number;
  targetSsidVisible: boolean | null;
}

export interface NetworkIncident {
  id: string;
  timestamp: number;
  timeLabel: string;
  source: string;
  severity: 'info' | 'warning' | 'danger' | string;
  title: string;
  detail: string;
  durationSec: number | null;
}

export interface NetworkDiagnostics {
  checkedAt: number;
  overallStatus: NetworkHealthStatus;
  diagnosisTitle: string;
  diagnosisSummary: string;
  probableCauses: string[];
  recommendations: string[];
  connectionType: string;
  adapterName: string | null;
  linkSpeedMbps: number | null;
  gatewayIp: string | null;
  vpnActive: boolean;
  vpnName: string | null;
  wifi: WifiLinkInfo | null;
  hops: ProbeHopStatus[];
  incidents: NetworkIncident[];
  eventLogSupported: boolean;
}

export interface GpuProcessUsage {
  pid: number;
  processName: string;
  vramMb: number;
  engine: string;
}

export interface GpuDeviceInfo {
  index: number;
  name: string;
  vendor: string;
  driverVersion: string;
  utilizationGpu: number | null;
  utilizationMem: number | null;
  vramUsedMb: number | null;
  vramTotalMb: number | null;
  temperatureC: number | null;
  powerDrawW: number | null;
  powerLimitW: number | null;
  clockCoreMhz: number | null;
  clockMemMhz: number | null;
  fanSpeedPct: number | null;
  pstate: string | null;
  pcieGen: string | null;
  pcieWidth: string | null;
  resolution: string | null;
  refreshHz: number | null;
  sensorsSource: string;
}

export interface GpuSnapshot {
  timestamp: number;
  devices: GpuDeviceInfo[];
  processes: GpuProcessUsage[];
  note: string | null;
}

export interface GpuHistoryPoint {
  timestamp: number;
  utilizationGpu: number;
  utilizationMem: number;
  temperatureC: number;
  powerDrawW: number;
}

export interface DiskPartitionInfo {
  name: string;
  mountPoint: string;
  fileSystem: string;
  kind: string;
  totalGb: number;
  availableGb: number;
  usedGb: number;
  usedPercent: number;
  isRemovable: boolean;
  isReadOnly: boolean;
}

export interface PhysicalDiskInfo {
  friendlyName: string;
  mediaType: string;
  busType: string;
  healthStatus: string;
  operationalStatus: string;
  sizeGb: number;
  temperatureC: number | null;
  wearPct: number | null;
  powerOnHours: number | null;
  readErrors: number | null;
  writeErrors: number | null;
}

export interface DiskSnapshot {
  timestamp: number;
  partitions: DiskPartitionInfo[];
  physicalDisks: PhysicalDiskInfo[];
  note: string | null;
}

export interface DiskEntryUsage {
  name: string;
  path: string;
  isDir: boolean;
  sizeBytes: number;
  itemCount: number;
  sharePct: number;
}

export interface DiskScanResult {
  rootPath: string;
  parentPath: string | null;
  totalBytes: number;
  scannedFiles: number;
  scannedDirs: number;
  truncated: boolean;
  durationMs: number;
  entries: DiskEntryUsage[];
  largestFiles: DiskEntryUsage[];
}

export type ActiveTab =
  | 'processes'
  | 'performance'
  | 'disk'
  | 'network'
  | 'gpu'
  | 'security'
  | 'startup';
export type WindowStyle = 'obsidian' | 'liquid-glass';
export type ProcessFilter = 'all' | 'threats' | 'network' | 'high-cpu' | 'high-ram';
export type SortField = 'name' | 'pid' | 'cpuUsage' | 'memoryMb' | 'diskTotal' | 'threatScore' | 'tcpCount';
export type SortDirection = 'asc' | 'desc';

export interface TaskManagerStatus {
  supported: boolean;
  isDefault: boolean;
  currentDebugger: string | null;
  currentExePath: string;
}

export interface ToastMessage {
  id: number;
  kind: 'success' | 'warning' | 'error' | 'info';
  title: string;
  detail?: string;
}

export interface NotificationSettings {
  enabled: boolean;
  networkOutage: boolean;
  networkRecovery: boolean;
  securityThreat: boolean;
  resourceSpike: boolean;
  quietMode: boolean;
  monitorName: string | null;
  durationSec: 5 | 7 | 10;
}

export interface MonitorOption {
  name: string;
  label: string;
  width: number;
  height: number;
  isPrimary: boolean;
}

export interface NativeNotificationItem {
  id: number;
  kind: 'danger' | 'success' | 'warning' | 'info';
  category: string;
  title: string;
  detail: string;
  targetTab: ActiveTab | null;
  createdAtMs: number;
  durationMs: number;
}

export interface ToastOverlaySnapshot {
  windowStyle: WindowStyle;
  glassBlur?: number;
  items: NativeNotificationItem[];
}
