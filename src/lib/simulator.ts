import {
  DiskEntryUsage,
  DiskScanResult,
  DiskSnapshot,
  GpuDeviceInfo,
  GpuHistoryPoint,
  GpuProcessUsage,
  GpuSnapshot,
  NetworkDiagnostics,
  NetworkHistoryPoint,
  NetworkSnapshot,
  NetworkSocket,
  PersistenceEntry,
  ProcessInfo,
  ProcessNetworkSummary,
  SignatureStatus,
  StartupTaskInput,
  SystemStats,
  TcpConnectionInfo,
  ThreatLevel,
} from '../types/system';

interface SeedProcess {
  pid: number;
  parentPid: number | null;
  name: string;
  exePath: string;
  cmdLine: string;
  baseCpu: number;
  cpuJitter: number;
  baseRamMb: number;
  ramJitterMb: number;
  baseDiskRead: number;
  baseDiskWrite: number;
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
  hasVisibleWindow?: boolean;
}

const CORE_COUNT = 12;
const RAM_TOTAL_GB = 32.0;
const SWAP_TOTAL_GB = 8.0;

const INITIAL_PROCESSES: SeedProcess[] = [
  {
    pid: 4,
    parentPid: null,
    name: 'System',
    exePath: 'ntoskrnl.exe',
    cmdLine: 'System Idle / Kernel Executive',
    baseCpu: 0.4,
    cpuJitter: 0.3,
    baseRamMb: 42,
    ramJitterMb: 2,
    baseDiskRead: 0.02,
    baseDiskWrite: 0.05,
    status: 'Running',
    user: 'SYSTEM',
    threads: 196,
    uptimeSec: 18940,
    isSystemCritical: true,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 512,
    parentPid: 4,
    name: 'smss.exe',
    exePath: 'C:\\Windows\\System32\\smss.exe',
    cmdLine: '\\SystemRoot\\System32\\smss.exe',
    baseCpu: 0.0,
    cpuJitter: 0.05,
    baseRamMb: 1.4,
    ramJitterMb: 0.1,
    baseDiskRead: 0,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'SYSTEM',
    threads: 2,
    uptimeSec: 18939,
    isSystemCritical: true,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 748,
    parentPid: 696,
    name: 'csrss.exe',
    exePath: 'C:\\Windows\\System32\\csrss.exe',
    cmdLine: '%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768',
    baseCpu: 0.3,
    cpuJitter: 0.2,
    baseRamMb: 8.6,
    ramJitterMb: 0.4,
    baseDiskRead: 0,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'SYSTEM',
    threads: 14,
    uptimeSec: 18938,
    isSystemCritical: true,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 892,
    parentPid: 696,
    name: 'wininit.exe',
    exePath: 'C:\\Windows\\System32\\wininit.exe',
    cmdLine: 'wininit.exe',
    baseCpu: 0.0,
    cpuJitter: 0.05,
    baseRamMb: 7.2,
    ramJitterMb: 0.2,
    baseDiskRead: 0,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'SYSTEM',
    threads: 3,
    uptimeSec: 18937,
    isSystemCritical: true,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 964,
    parentPid: 892,
    name: 'services.exe',
    exePath: 'C:\\Windows\\System32\\services.exe',
    cmdLine: 'C:\\WINDOWS\\system32\\services.exe',
    baseCpu: 0.2,
    cpuJitter: 0.15,
    baseRamMb: 19.5,
    ramJitterMb: 0.8,
    baseDiskRead: 0,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'SYSTEM',
    threads: 11,
    uptimeSec: 18936,
    isSystemCritical: true,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 988,
    parentPid: 892,
    name: 'lsass.exe',
    exePath: 'C:\\Windows\\System32\\lsass.exe',
    cmdLine: 'C:\\WINDOWS\\system32\\lsass.exe',
    baseCpu: 0.3,
    cpuJitter: 0.2,
    baseRamMb: 28.4,
    ramJitterMb: 1.1,
    baseDiskRead: 0.01,
    baseDiskWrite: 0.01,
    status: 'Running',
    user: 'SYSTEM',
    threads: 18,
    uptimeSec: 18935,
    isSystemCritical: true,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 1140,
    parentPid: 964,
    name: 'svchost.exe',
    exePath: 'C:\\Windows\\System32\\svchost.exe',
    cmdLine: 'C:\\WINDOWS\\system32\\svchost.exe -k DcomLaunch -p',
    baseCpu: 0.6,
    cpuJitter: 0.4,
    baseRamMb: 54.0,
    ramJitterMb: 3.0,
    baseDiskRead: 0.04,
    baseDiskWrite: 0.02,
    status: 'Running',
    user: 'SYSTEM',
    threads: 22,
    uptimeSec: 18933,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 1284,
    parentPid: 964,
    name: 'svchost.exe',
    exePath: 'C:\\Windows\\System32\\svchost.exe',
    cmdLine: 'C:\\WINDOWS\\system32\\svchost.exe -k NetworkService -p -s CryptSvc',
    baseCpu: 0.4,
    cpuJitter: 0.3,
    baseRamMb: 36.8,
    ramJitterMb: 2.0,
    baseDiskRead: 0.05,
    baseDiskWrite: 0.03,
    status: 'Running',
    user: 'NETWORK SERVICE',
    threads: 15,
    uptimeSec: 18930,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [
      { localPort: 49812, remoteIp: '20.190.159.4', remotePort: 443, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
  },
  {
    pid: 1596,
    parentPid: 964,
    name: 'MsMpEng.exe',
    exePath: 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090\\MsMpEng.exe',
    cmdLine: '"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090\\MsMpEng.exe"',
    baseCpu: 2.4,
    cpuJitter: 1.8,
    baseRamMb: 342.0,
    ramJitterMb: 18.0,
    baseDiskRead: 1.6,
    baseDiskWrite: 0.4,
    status: 'Running',
    user: 'SYSTEM',
    threads: 48,
    uptimeSec: 18920,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Corporation',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 1824,
    parentPid: 912,
    name: 'dwm.exe',
    exePath: 'C:\\Windows\\System32\\dwm.exe',
    cmdLine: '"dwm.exe"',
    baseCpu: 2.1,
    cpuJitter: 1.1,
    baseRamMb: 196.0,
    ramJitterMb: 14.0,
    baseDiskRead: 0,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'DWM-1',
    threads: 27,
    uptimeSec: 18905,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 4120,
    parentPid: 4008,
    name: 'explorer.exe',
    exePath: 'C:\\Windows\\explorer.exe',
    cmdLine: 'C:\\WINDOWS\\Explorer.EXE',
    baseCpu: 1.3,
    cpuJitter: 0.9,
    baseRamMb: 284.0,
    ramJitterMb: 15.0,
    baseDiskRead: 0.25,
    baseDiskWrite: 0.08,
    status: 'Running',
    user: 'Admin',
    threads: 62,
    uptimeSec: 18890,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 4488,
    parentPid: 964,
    name: 'SearchIndexer.exe',
    exePath: 'C:\\Windows\\System32\\SearchIndexer.exe',
    cmdLine: 'C:\\WINDOWS\\system32\\SearchIndexer.exe /Embedding',
    baseCpu: 0.9,
    cpuJitter: 0.7,
    baseRamMb: 92.0,
    ramJitterMb: 8.0,
    baseDiskRead: 0.95,
    baseDiskWrite: 0.65,
    status: 'Running',
    user: 'SYSTEM',
    threads: 24,
    uptimeSec: 18820,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 5104,
    parentPid: 4120,
    name: 'RuntimeBroker.exe',
    exePath: 'C:\\Windows\\System32\\RuntimeBroker.exe',
    cmdLine: 'C:\\Windows\\System32\\RuntimeBroker.exe -Embedding',
    baseCpu: 0.2,
    cpuJitter: 0.15,
    baseRamMb: 44.5,
    ramJitterMb: 2.5,
    baseDiskRead: 0.02,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'Admin',
    threads: 9,
    uptimeSec: 18400,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 6240,
    parentPid: 4120,
    name: 'chrome.exe',
    exePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    cmdLine: '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=renderer --enable-gpu-rasterization',
    baseCpu: 7.4,
    cpuJitter: 3.6,
    baseRamMb: 2460.0,
    ramJitterMb: 120.0,
    baseDiskRead: 0.85,
    baseDiskWrite: 1.45,
    status: 'Running',
    user: 'Admin',
    threads: 84,
    uptimeSec: 14210,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Google LLC',
    signatureStatus: 'valid',
    tcpConnections: [
      { localPort: 54120, remoteIp: '142.250.185.14', remotePort: 443, state: 'ESTABLISHED', isSuspiciousPort: false },
      { localPort: 54132, remoteIp: '172.217.16.195', remotePort: 443, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
    hasVisibleWindow: true,
  },
  {
    pid: 6812,
    parentPid: 6240,
    name: 'chrome.exe',
    exePath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    cmdLine: '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --type=gpu-process --use-angle=d3d11',
    baseCpu: 3.8,
    cpuJitter: 1.9,
    baseRamMb: 684.0,
    ramJitterMb: 42.0,
    baseDiskRead: 0.12,
    baseDiskWrite: 0.08,
    status: 'Running',
    user: 'Admin',
    threads: 31,
    uptimeSec: 14209,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Google LLC',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 7456,
    parentPid: 4120,
    name: 'Code.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe',
    cmdLine: '"C:\\Users\\Admin\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe" D:\\Projects\\rust-manager',
    baseCpu: 4.9,
    cpuJitter: 2.5,
    baseRamMb: 1480.0,
    ramJitterMb: 95.0,
    baseDiskRead: 0.65,
    baseDiskWrite: 0.9,
    status: 'Running',
    user: 'Admin',
    threads: 58,
    uptimeSec: 12050,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Corporation',
    signatureStatus: 'valid',
    tcpConnections: [
      { localPort: 55201, remoteIp: '140.82.121.6', remotePort: 443, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
    hasVisibleWindow: true,
  },
  {
    pid: 8012,
    parentPid: 7456,
    name: 'rust-analyzer.exe',
    exePath: 'C:\\Users\\Admin\\.vscode\\extensions\\rust-lang.rust-analyzer\\server\\rust-analyzer.exe',
    cmdLine: 'rust-analyzer.exe --stdio',
    baseCpu: 3.2,
    cpuJitter: 2.4,
    baseRamMb: 960.0,
    ramJitterMb: 64.0,
    baseDiskRead: 2.1,
    baseDiskWrite: 0.35,
    status: 'Running',
    user: 'Admin',
    threads: 16,
    uptimeSec: 11990,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'The Rust Project',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 8344,
    parentPid: 7456,
    name: 'node.exe',
    exePath: 'C:\\Program Files\\nodejs\\node.exe',
    cmdLine: '"C:\\Program Files\\nodejs\\node.exe" node_modules/vite/bin/vite.js --port 3000',
    baseCpu: 1.6,
    cpuJitter: 1.1,
    baseRamMb: 312.0,
    ramJitterMb: 28.0,
    baseDiskRead: 0.35,
    baseDiskWrite: 0.15,
    status: 'Running',
    user: 'Admin',
    threads: 19,
    uptimeSec: 8640,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Node.js Foundation',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 9120,
    parentPid: 4120,
    name: 'Discord.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Discord\\app-1.0.9168\\Discord.exe',
    cmdLine: '"C:\\Users\\Admin\\AppData\\Local\\Discord\\app-1.0.9168\\Discord.exe" --start-minimized',
    baseCpu: 1.4,
    cpuJitter: 0.8,
    baseRamMb: 518.0,
    ramJitterMb: 22.0,
    baseDiskRead: 0.08,
    baseDiskWrite: 0.12,
    status: 'Running',
    user: 'Admin',
    threads: 37,
    uptimeSec: 16120,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Discord Inc.',
    signatureStatus: 'valid',
    tcpConnections: [
      { localPort: 56044, remoteIp: '162.159.135.232', remotePort: 443, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
    hasVisibleWindow: true,
  },
  {
    pid: 9448,
    parentPid: 4120,
    name: 'steam.exe',
    exePath: 'C:\\Program Files (x86)\\Steam\\steam.exe',
    cmdLine: '"C:\\Program Files (x86)\\Steam\\steam.exe" -silent',
    baseCpu: 0.9,
    cpuJitter: 0.5,
    baseRamMb: 412.0,
    ramJitterMb: 18.0,
    baseDiskRead: 0.45,
    baseDiskWrite: 0.2,
    status: 'Running',
    user: 'Admin',
    threads: 44,
    uptimeSec: 17100,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Valve Corporation',
    signatureStatus: 'valid',
    tcpConnections: [
      { localPort: 57120, remoteIp: '162.254.197.42', remotePort: 27020, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
    hasVisibleWindow: true,
  },
  {
    pid: 10204,
    parentPid: 4120,
    name: 'powershell.exe',
    exePath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    cmdLine: 'powershell.exe -NoLogo -ExecutionPolicy RemoteSigned',
    baseCpu: 0.3,
    cpuJitter: 0.2,
    baseRamMb: 78.0,
    ramJitterMb: 4.0,
    baseDiskRead: 0.01,
    baseDiskWrite: 0.01,
    status: 'Running',
    user: 'Admin',
    threads: 12,
    uptimeSec: 3420,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
    hasVisibleWindow: true,
  },
  {
    pid: 11044,
    parentPid: 4120,
    name: 'Telegram.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe',
    cmdLine: '"C:\\Users\\Admin\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe" -autostart',
    baseCpu: 0.7,
    cpuJitter: 0.5,
    baseRamMb: 288.0,
    ramJitterMb: 16.0,
    baseDiskRead: 0.22,
    baseDiskWrite: 0.35,
    status: 'Running',
    user: 'Admin',
    threads: 29,
    uptimeSec: 15800,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Telegram FZ-LLC',
    signatureStatus: 'valid',
    tcpConnections: [
      { localPort: 58012, remoteIp: '149.154.167.91', remotePort: 443, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
    hasVisibleWindow: true,
  },
  {
    pid: 11520,
    parentPid: 4120,
    name: 'rust-manager.exe',
    exePath: 'C:\\Program Files\\Rust Manager\\rust-manager.exe',
    cmdLine: '"C:\\Program Files\\Rust Manager\\rust-manager.exe"',
    baseCpu: 0.3,
    cpuJitter: 0.15,
    baseRamMb: 28.4,
    ramJitterMb: 1.8,
    baseDiskRead: 0.02,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'Admin',
    threads: 9,
    uptimeSec: 320,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Проверенная подпись',
    signatureStatus: 'valid',
    tcpConnections: [],
    hasVisibleWindow: true,
  },
  {
    pid: 12088,
    parentPid: 4120,
    name: 'conhost.exe',
    exePath: 'C:\\Windows\\System32\\conhost.exe',
    cmdLine: '\\??\\C:\\WINDOWS\\system32\\conhost.exe 0xffffffff -ForceV1',
    baseCpu: 0.1,
    cpuJitter: 0.1,
    baseRamMb: 14.2,
    ramJitterMb: 0.8,
    baseDiskRead: 0,
    baseDiskWrite: 0,
    status: 'Running',
    user: 'Admin',
    threads: 5,
    uptimeSec: 3419,
    isSystemCritical: false,
    threatLevel: 'safe',
    threatScore: 0,
    threatReasons: [],
    matchedFlags: [],
    publisher: 'Microsoft Windows (проверено)',
    signatureStatus: 'valid',
    tcpConnections: [],
  },
  {
    pid: 12764,
    parentPid: 4120,
    name: 'updater_service.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Programs\\CodecPack\\updater_service.exe',
    cmdLine: '"C:\\Users\\Admin\\AppData\\Local\\Programs\\CodecPack\\updater_service.exe" --silent --check-interval 60',
    baseCpu: 3.1,
    cpuJitter: 1.4,
    baseRamMb: 142.0,
    ramJitterMb: 9.0,
    baseDiskRead: 0.45,
    baseDiskWrite: 0.82,
    status: 'Running',
    user: 'Admin',
    threads: 8,
    uptimeSec: 4920,
    isSystemCritical: false,
    threatLevel: 'warning',
    threatScore: 35,
    threatReasons: [
      'Отсутствует цифровая подпись издателя (Authenticode Unsigned)',
      'Фоновый запуск из пользовательского каталога AppData\\Local\\Programs',
    ],
    matchedFlags: ['--silent'],
    publisher: 'Не подписан',
    signatureStatus: 'unsigned',
    tcpConnections: [
      { localPort: 59310, remoteIp: '185.220.101.42', remotePort: 8080, state: 'ESTABLISHED', isSuspiciousPort: false },
    ],
  },
  {
    pid: 13492,
    parentPid: 10204,
    name: 'svchost.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Temp\\svchost.exe',
    cmdLine:
      'svchost.exe -o pool.supportxmr.com:443 -u 48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD -p x --donate-level=1 -k --tls --cpu-max-threads-hint=50',
    baseCpu: 34.5,
    cpuJitter: 6.2,
    baseRamMb: 2340.0,
    ramJitterMb: 48.0,
    baseDiskRead: 0.15,
    baseDiskWrite: 0.05,
    status: 'Running',
    user: 'Admin',
    threads: 12,
    uptimeSec: 1842,
    isSystemCritical: false,
    threatLevel: 'danger',
    threatScore: 99,
    threatReasons: [
      'Маскировка под системный процесс svchost.exe вне доверенной папки Windows\\System32',
      'Запуск исполняемого файла из временной директории AppData\\Local\\Temp',
      'Обнаружены сигнатуры криптомайнера (RandomX / XMRig пул supportxmr.com)',
      'Активное подключение на характерный порт майнинг-пула (139.99.21.148:3333)',
    ],
    matchedFlags: ['pool.supportxmr.com', '--donate-level=1', '--tls', '--cpu-max-threads-hint'],
    publisher: 'Не подписан',
    signatureStatus: 'unsigned',
    tcpConnections: [
      { localPort: 60114, remoteIp: '139.99.21.148', remotePort: 3333, state: 'ESTABLISHED', isSuspiciousPort: true },
    ],
  },
  {
    pid: 14108,
    parentPid: 13492,
    name: 'WinUpdateHelper.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Cache\\WinUpdateHelper.exe',
    cmdLine:
      'WinUpdateHelper.exe --algo ethash --pool stratum+tcp://eu1.ethermine.org:4444 --worker rig_home_01 --tls --keepalive',
    baseCpu: 18.8,
    cpuJitter: 4.5,
    baseRamMb: 1280.0,
    ramJitterMb: 36.0,
    baseDiskRead: 1.9,
    baseDiskWrite: 2.6,
    status: 'Running',
    user: 'Admin',
    threads: 8,
    uptimeSec: 1839,
    isSystemCritical: false,
    threatLevel: 'danger',
    threatScore: 96,
    threatReasons: [
      'Запуск из скрытого пользовательского каталога AppData\\Roaming\\Microsoft\\Cache',
      'Подключение к майнинг-пулу по протоколу stratum+tcp:// (eu1.ethermine.org:4444)',
      'Подпись файла недействительна (Authenticode Invalid)',
    ],
    matchedFlags: ['stratum+tcp://', '--algo ethash', '--worker', '--keepalive', '--tls'],
    publisher: 'Подпись недействительна!',
    signatureStatus: 'invalid',
    tcpConnections: [
      { localPort: 60448, remoteIp: '172.65.226.101', remotePort: 4444, state: 'ESTABLISHED', isSuspiciousPort: true },
    ],
  },
];

const INITIAL_PERSISTENCE: PersistenceEntry[] = [
  {
    id: 'reg:HKCU:Run:WindowsUpdateSvc',
    name: 'WindowsUpdateSvc',
    source: 'Run',
    hive: 'HKCU',
    command: '"C:\\Users\\Admin\\AppData\\Local\\Temp\\svchost.exe" -o pool.supportxmr.com:443 --donate-level=1',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Temp\\svchost.exe',
    registryKey: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    enabled: true,
    signatureStatus: 'unsigned',
    threatLevel: 'danger',
    threatReasons: [
      'Маскировка под системный процесс svchost.exe вне папки System32',
      'Запуск из временной директории AppData\\Local\\Temp',
      'Обнаружены сигнатуры криптомайнера в команде автозапуска',
    ],
    removable: true,
  },
  {
    id: 'file:startup:WinUpdateHelper.lnk',
    name: 'WinUpdateHelper.exe',
    source: 'Startup (User)',
    hive: 'HKCU',
    command: 'C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Cache\\WinUpdateHelper.exe --algo ethash',
    exePath: 'C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Cache\\WinUpdateHelper.exe',
    registryKey: 'C:\\Users\\Admin\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
    enabled: true,
    signatureStatus: 'invalid',
    threatLevel: 'danger',
    threatReasons: [
      'Запуск из скрытого каталога AppData\\Roaming\\Microsoft\\Cache',
      'Недействительная цифровая подпись (Authenticode Invalid)',
    ],
    removable: true,
  },
  {
    id: 'reg:HKCU:Run:CodecPackUpdater',
    name: 'CodecPackUpdater',
    source: 'Run',
    hive: 'HKCU',
    command: '"C:\\Users\\Admin\\AppData\\Local\\Programs\\CodecPack\\updater_service.exe" --silent',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Programs\\CodecPack\\updater_service.exe',
    registryKey: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    enabled: false,
    signatureStatus: 'unsigned',
    threatLevel: 'warning',
    threatReasons: ['Исполняемый файл не подписан издателем'],
    removable: true,
  },
  {
    id: 'reg:HKLM:Run:SecurityHealth',
    name: 'SecurityHealth',
    source: 'Run',
    hive: 'HKLM',
    command: '%windir%\\system32\\SecurityHealthSystray.exe',
    exePath: 'C:\\Windows\\System32\\SecurityHealthSystray.exe',
    registryKey: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    enabled: true,
    signatureStatus: 'valid',
    threatLevel: 'safe',
    threatReasons: [],
    removable: true,
  },
  {
    id: 'reg:HKCU:Run:Discord',
    name: 'Discord',
    source: 'Run',
    hive: 'HKCU',
    command: '"C:\\Users\\Admin\\AppData\\Local\\Discord\\Update.exe" --processStart Discord.exe',
    exePath: 'C:\\Users\\Admin\\AppData\\Local\\Discord\\Update.exe',
    registryKey: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    enabled: true,
    signatureStatus: 'valid',
    threatLevel: 'safe',
    threatReasons: [],
    removable: true,
  },
  {
    id: 'reg:HKCU:Run:Steam',
    name: 'Steam',
    source: 'Run',
    hive: 'HKCU',
    command: '"C:\\Program Files (x86)\\Steam\\steam.exe" -silent',
    exePath: 'C:\\Program Files (x86)\\Steam\\steam.exe',
    registryKey: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
    enabled: false,
    signatureStatus: 'valid',
    threatLevel: 'safe',
    threatReasons: [],
    removable: true,
  },
];

class SystemSimulator {
  private seeds: Map<number, SeedProcess> = new Map();
  private persistence: PersistenceEntry[] = [];
  private tickCount = 0;
  private startWallSec = Math.floor(Date.now() / 1000);
  private baseUptimeSec = 18940;
  private prevCoreLoads: number[] = Array(CORE_COUNT).fill(18);
  private historySeeded = false;
  private netTickCount = 0;
  private gpuTickCount = 0;
  private totalRxMbEth = 4820.4;
  private totalTxMbEth = 612.8;
  private totalRxMbLoop = 184.2;
  private totalTxMbLoop = 184.2;

  constructor() {
    this.resetProcesses();
    this.resetPersistence();
  }

  public resetProcesses(): void {
    this.seeds.clear();
    for (const p of INITIAL_PROCESSES) {
      this.seeds.set(p.pid, { ...p, tcpConnections: p.tcpConnections.map((c) => ({ ...c })) });
    }
  }

  public resetPersistence(): void {
    this.persistence = INITIAL_PERSISTENCE.map((e) => ({ ...e, threatReasons: [...e.threatReasons] }));
  }

  public getPersistenceEntries(): PersistenceEntry[] {
    return this.persistence.map((e) => ({ ...e }));
  }

  public deletePersistenceEntry(id: string): { ok: boolean; message: string } {
    const idx = this.persistence.findIndex((e) => e.id === id);
    if (idx === -1) {
      return { ok: false, message: 'Запись автозагрузки не найдена' };
    }
    const [removed] = this.persistence.splice(idx, 1);
    return { ok: true, message: `Удалено из автозапуска (демо): ${removed.name}` };
  }

  public setStartupEnabled(id: string, enabled: boolean): { ok: boolean; message: string } {
    const entry = this.persistence.find((e) => e.id === id);
    if (!entry) {
      return { ok: false, message: 'Запись автозагрузки не найдена' };
    }
    entry.enabled = enabled;
    return {
      ok: true,
      message: `${enabled ? 'Автозагрузка включена' : 'Автозагрузка отключена'} (демо): ${entry.name}`,
    };
  }

  public addStartupEntry(input: StartupTaskInput): { ok: boolean; message: string } {
    const name = input.name.trim();
    const exePath = input.exePath.trim().replace(/^"|"$/g, '');
    const args = input.args.trim();
    if (!name || !exePath) {
      return { ok: false, message: 'Укажите название и путь к программе' };
    }
    const subkey = input.runOnce
      ? 'Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
      : 'Software\\Microsoft\\Windows\\CurrentVersion\\Run';
    const command = `${exePath.includes(' ') ? `"${exePath}"` : exePath}${args ? ` ${args}` : ''}`;
    this.persistence.push({
      id: `reg:${input.scope}:${subkey}:${name}`,
      name,
      source: input.runOnce ? 'RunOnce' : 'Run',
      hive: input.scope,
      command,
      exePath,
      registryKey: `${input.scope}\\${subkey}`,
      enabled: true,
      signatureStatus: 'unknown',
      threatLevel: 'safe',
      threatReasons: [],
      removable: true,
    });
    return { ok: true, message: `Добавлено в автозагрузку (демо): ${name}` };
  }

  public hasKilledThreats(): boolean {
    let dangerAlive = 0;
    this.seeds.forEach((p) => {
      if (p.threatLevel === 'danger') dangerAlive++;
    });
    return dangerAlive < 2;
  }

  public killProcess(pid: number): { ok: boolean; message: string } {
    const target = this.seeds.get(pid);
    if (!target) {
      return { ok: false, message: `Процесс с PID ${pid} не найден или уже завершён` };
    }
    this.seeds.delete(pid);
    return {
      ok: true,
      message: `Процесс ${target.name} (PID ${pid}) успешно завершён`,
    };
  }

  public killProcessTree(pid: number): { ok: boolean; message: string } {
    const toKill: number[] = [];
    const stack: number[] = [pid];
    while (stack.length > 0) {
      const curr = stack.pop()!;
      if (toKill.includes(curr)) continue;
      toKill.push(curr);
      this.seeds.forEach((s) => {
        if (s.parentPid === curr) stack.push(s.pid);
      });
    }
    let count = 0;
    for (const id of toKill) {
      if (this.seeds.delete(id)) count++;
    }
    if (count === 0) {
      return { ok: false, message: `Дерево PID ${pid} не найдено` };
    }
    return { ok: true, message: `Завершено процессов в дереве: ${count}` };
  }

  public sample(): SystemStats {
    this.tickCount += 1;
    const nowSec = Math.floor(Date.now() / 1000);
    const elapsed = nowSec - this.startWallSec;

    const wave = Math.sin(this.tickCount * 0.22);
    const microWave = Math.cos(this.tickCount * 0.57);

    const childCounts = new Map<number, number>();
    this.seeds.forEach((s) => {
      if (s.parentPid !== null) {
        childCounts.set(s.parentPid, (childCounts.get(s.parentPid) ?? 0) + 1);
      }
    });

    let totalCpuSum = 0;
    let totalRamMb = 1850;
    let totalDiskRead = 0;
    let totalDiskWrite = 0;
    let threatCount = 0;
    let warningCount = 0;
    let networkConnCount = 0;
    let totalThreads = 0;
    let selfCpuUsage = 0.3;
    let selfMemoryMb = 28.4;

    const processes: ProcessInfo[] = [];

    this.seeds.forEach((s) => {
      const randCpu = (Math.random() - 0.5) * 2 * s.cpuJitter;
      const harmonic = s.threatLevel === 'danger' ? wave * 2.2 : microWave * 0.35;
      const cpuUsage = Math.max(0, Math.min(99, Number((s.baseCpu + randCpu + harmonic).toFixed(1))));

      const randRam = (Math.random() - 0.5) * 2 * s.ramJitterMb;
      const memoryMb = Math.max(1.0, Number((s.baseRamMb + randRam).toFixed(1)));

      const diskSpike = Math.random() > 0.86 ? 1 + Math.random() * 2.6 : 1;
      const diskReadMbS = Math.max(
        0,
        Number((s.baseDiskRead * (0.4 + Math.random() * 1.1) * diskSpike).toFixed(2))
      );
      const diskWriteMbS = Math.max(
        0,
        Number((s.baseDiskWrite * (0.4 + Math.random() * 1.1) * diskSpike).toFixed(2))
      );

      if (s.pid === 11520) {
        selfCpuUsage = cpuUsage;
        selfMemoryMb = memoryMb;
      }

      totalCpuSum += cpuUsage;
      totalRamMb += memoryMb;
      totalDiskRead += diskReadMbS;
      totalDiskWrite += diskWriteMbS;
      totalThreads += s.threads;
      networkConnCount += s.tcpConnections.length;

      if (s.threatLevel === 'danger') threatCount += 1;
      if (s.threatLevel === 'warning') warningCount += 1;

      processes.push({
        pid: s.pid,
        parentPid: s.parentPid,
        name: s.name,
        exePath: s.exePath,
        cmdLine: s.cmdLine,
        cpuUsage,
        memoryMb,
        diskReadMbS,
        diskWriteMbS,
        status: s.status,
        user: s.user,
        threads: s.threads,
        uptimeSec: s.uptimeSec + elapsed,
        isSystemCritical: s.isSystemCritical,
        threatLevel: s.threatLevel,
        threatScore: s.threatScore,
        threatReasons: s.threatReasons,
        matchedFlags: s.matchedFlags,
        publisher: s.publisher,
        signatureStatus: s.signatureStatus,
        tcpConnections: s.tcpConnections,
        childCount: childCounts.get(s.pid) ?? 0,
        hasVisibleWindow: Boolean(s.hasVisibleWindow),
      });
    });

    const cpuTotal = Math.max(1.5, Math.min(100, Number(totalCpuSum.toFixed(1))));

    const cpuCores: number[] = [];
    let hasMiner = false;
    this.seeds.forEach((s) => {
      if (s.pid === 13492 || s.pid === 14108) hasMiner = true;
    });

    for (let i = 0; i < CORE_COUNT; i++) {
      const affinityBoost = hasMiner
        ? i < 6
          ? 1.28 + Math.sin(this.tickCount * 0.3 + i) * 0.14
          : 0.85 + Math.cos(this.tickCount * 0.25 + i) * 0.12
        : 0.72 + Math.sin(this.tickCount * 0.35 + i * 0.9) * 0.35;

      const target = Math.max(
        1,
        Math.min(100, cpuTotal * affinityBoost + (Math.random() - 0.5) * 14)
      );
      const smoothed = this.prevCoreLoads[i] * 0.45 + target * 0.55;
      this.prevCoreLoads[i] = smoothed;
      cpuCores.push(Number(smoothed.toFixed(1)));
    }

    const ramUsedGb = Number(Math.min(RAM_TOTAL_GB - 0.8, totalRamMb / 1024).toFixed(2));
    const ramCachedGb = Number((3.4 + Math.sin(this.tickCount * 0.1) * 0.25).toFixed(2));
    const ramPercent = Number(((ramUsedGb / RAM_TOTAL_GB) * 100).toFixed(1));

    const freqBoost = cpuTotal > 50 ? 4650 : cpuTotal > 25 ? 4280 : 3620;
    const cpuFreqMhz = Math.round(freqBoost + (Math.random() - 0.5) * 180);

    return {
      timestamp: Date.now(),
      cpuTotal,
      cpuCores,
      cpuBrand: 'AMD Ryzen 5 7600X 6-Core Processor',
      cpuFreqMhz,
      ramUsedGb,
      ramTotalGb: RAM_TOTAL_GB,
      ramCachedGb,
      ramPercent,
      swapUsedGb: Number((hasMiner ? 1.84 : 0.72).toFixed(2)),
      swapTotalGb: SWAP_TOTAL_GB,
      diskReadMbS: Number(totalDiskRead.toFixed(2)),
      diskWriteMbS: Number(totalDiskWrite.toFixed(2)),
      uptimeSec: this.baseUptimeSec + elapsed,
      processCount: processes.length,
      threadCount: totalThreads,
      threatCount,
      warningCount,
      networkConnCount,
      osName: 'Windows 11 Pro 24H2',
      hostName: 'WORKSTATION-PRO',
      isElevated: true,
      selfCpuUsage,
      selfMemoryMb,
      processes,
    };
  }

  public getInitialHistory(count = 60): SystemStats[] {
    if (this.historySeeded) return [];
    this.historySeeded = true;
    const now = Date.now();
    const list: SystemStats[] = [];
    for (let i = count; i >= 1; i--) {
      const s = this.sample();
      s.timestamp = now - i * 1000;
      list.push(s);
    }
    return list;
  }

  private isPrivateOrLoopbackIp(ip: string): boolean {
    return (
      ip === '0.0.0.0' ||
      ip === '127.0.0.1' ||
      ip.startsWith('127.') ||
      ip.startsWith('10.') ||
      ip.startsWith('192.168.') ||
      ip.startsWith('169.254.')
    );
  }

  public sampleNetwork(): NetworkSnapshot {
    this.netTickCount += 1;
    const t = this.netTickCount;
    const sockets: NetworkSocket[] = [];
    const procMap = new Map<number, ProcessNetworkSummary>();

    const addSocket = (sock: NetworkSocket) => {
      sockets.push(sock);
      let entry = procMap.get(sock.pid);
      if (!entry) {
        entry = {
          pid: sock.pid,
          processName: sock.processName,
          tcpCount: 0,
          udpCount: 0,
          externalCount: 0,
          listenCount: 0,
          hasSuspiciousPort: false,
          rxKbS: 0,
          txKbS: 0,
        };
        procMap.set(sock.pid, entry);
      }
      if (sock.protocol === 'TCP') {
        entry.tcpCount += 1;
        if (sock.state === 'LISTEN') entry.listenCount += 1;
      } else {
        entry.udpCount += 1;
      }
      if (sock.isExternal) entry.externalCount += 1;
      if (sock.isSuspiciousPort) entry.hasSuspiciousPort = true;
    };

    const extraTcp: Record<number, Omit<NetworkSocket, 'pid' | 'processName'>[]> = {
      6240: [
        { protocol: 'TCP', localIp: '192.168.1.42', localPort: 54198, remoteIp: '104.21.48.209', remotePort: 443, state: 'ESTABLISHED', isExternal: true, isSuspiciousPort: false },
        { protocol: 'TCP', localIp: '192.168.1.42', localPort: 54210, remoteIp: '142.250.185.14', remotePort: 443, state: 'TIME_WAIT', isExternal: true, isSuspiciousPort: false },
      ],
      7456: [
        { protocol: 'TCP', localIp: '127.0.0.1', localPort: 45120, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', isExternal: false, isSuspiciousPort: false },
      ],
      8344: [
        { protocol: 'TCP', localIp: '127.0.0.1', localPort: 3000, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', isExternal: false, isSuspiciousPort: false },
        { protocol: 'TCP', localIp: '127.0.0.1', localPort: 3000, remoteIp: '127.0.0.1', remotePort: 58312, state: 'ESTABLISHED', isExternal: false, isSuspiciousPort: false },
      ],
      1140: [
        { protocol: 'TCP', localIp: '0.0.0.0', localPort: 135, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', isExternal: false, isSuspiciousPort: false },
      ],
      4: [
        { protocol: 'TCP', localIp: '0.0.0.0', localPort: 445, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', isExternal: false, isSuspiciousPort: false },
      ],
      9448: [
        { protocol: 'TCP', localIp: '127.0.0.1', localPort: 27060, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', isExternal: false, isSuspiciousPort: false },
      ],
    };

    const extraUdp: Record<number, Omit<NetworkSocket, 'pid' | 'processName'>[]> = {
      1284: [
        { protocol: 'UDP', localIp: '0.0.0.0', localPort: 5353, remoteIp: '*', remotePort: 0, state: 'BOUND', isExternal: false, isSuspiciousPort: false },
        { protocol: 'UDP', localIp: '192.168.1.42', localPort: 68, remoteIp: '*', remotePort: 0, state: 'BOUND', isExternal: false, isSuspiciousPort: false },
      ],
      6240: [
        { protocol: 'UDP', localIp: '0.0.0.0', localPort: 51482, remoteIp: '*', remotePort: 0, state: 'BOUND', isExternal: false, isSuspiciousPort: false },
      ],
      9120: [
        { protocol: 'UDP', localIp: '0.0.0.0', localPort: 50014, remoteIp: '*', remotePort: 0, state: 'BOUND', isExternal: false, isSuspiciousPort: false },
      ],
    };

    this.seeds.forEach((s) => {
      for (const c of s.tcpConnections) {
        const isExt = c.state !== 'LISTEN' && !this.isPrivateOrLoopbackIp(c.remoteIp);
        addSocket({
          protocol: 'TCP',
          localIp: isExt ? '192.168.1.42' : '127.0.0.1',
          localPort: c.localPort,
          remoteIp: c.remoteIp,
          remotePort: c.remotePort,
          state: c.state,
          pid: s.pid,
          processName: s.name,
          isExternal: isExt,
          isSuspiciousPort: c.isSuspiciousPort,
        });
      }
      for (const ex of extraTcp[s.pid] ?? []) {
        addSocket({ ...ex, pid: s.pid, processName: s.name });
      }
      for (const u of extraUdp[s.pid] ?? []) {
        addSocket({ ...u, pid: s.pid, processName: s.name });
      }
    });

    const trafficBases: Record<number, { rx: number; tx: number; burst: number }> = {
      6240: { rx: 620, tx: 84, burst: 1450 },
      9120: { rx: 145, tx: 112, burst: 190 },
      11044: { rx: 68, tx: 22, burst: 180 },
      9448: { rx: 240, tx: 18, burst: 620 },
      7456: { rx: 42, tx: 14, burst: 90 },
      1284: { rx: 14, tx: 9, burst: 32 },
      8344: { rx: 4, tx: 6, burst: 18 },
      12764: { rx: 18, tx: 12, burst: 55 },
      13492: { rx: 28, tx: 64, burst: 42 },
      14108: { rx: 22, tx: 52, burst: 38 },
    };

    let sumRx = 0;
    let sumTx = 0;
    procMap.forEach((entry) => {
      const base = trafficBases[entry.pid];
      if (!base) {
        entry.rxKbS = 0;
        entry.txKbS = 0;
        return;
      }
      const wave = 0.65 + 0.35 * Math.sin(t * 0.42 + entry.pid * 0.01);
      const spike = Math.sin(t * 0.17 + entry.pid) > 0.86 ? base.burst * (0.4 + Math.random() * 0.6) : 0;
      const rx = Math.max(0, Number((base.rx * wave + spike + (Math.random() - 0.5) * base.rx * 0.28).toFixed(1)));
      const tx = Math.max(0, Number((base.tx * wave + spike * 0.12 + (Math.random() - 0.5) * base.tx * 0.25).toFixed(1)));
      entry.rxKbS = rx;
      entry.txKbS = tx;
      sumRx += rx;
      sumTx += tx;
    });

    const loopRx = Number((4 + Math.random() * 14).toFixed(1));
    const loopTx = loopRx;

    this.totalRxMbEth += sumRx / 1024;
    this.totalTxMbEth += sumTx / 1024;
    this.totalRxMbLoop += loopRx / 1024;
    this.totalTxMbLoop += loopTx / 1024;

    sockets.sort((a, b) => {
      if (a.isSuspiciousPort !== b.isSuspiciousPort) return a.isSuspiciousPort ? -1 : 1;
      if (a.isExternal !== b.isExternal) return a.isExternal ? -1 : 1;
      if ((a.state === 'ESTABLISHED') !== (b.state === 'ESTABLISHED')) {
        return a.state === 'ESTABLISHED' ? -1 : 1;
      }
      return a.processName.localeCompare(b.processName);
    });

    const perProcess = Array.from(procMap.values()).sort((a, b) => {
      if (a.hasSuspiciousPort !== b.hasSuspiciousPort) return a.hasSuspiciousPort ? -1 : 1;
      return (b.rxKbS ?? 0) + (b.txKbS ?? 0) - ((a.rxKbS ?? 0) + (a.txKbS ?? 0));
    });

    const tcpCount = sockets.filter((s) => s.protocol === 'TCP').length;
    const udpCount = sockets.length - tcpCount;
    const establishedCount = sockets.filter((s) => s.state === 'ESTABLISHED').length;
    const listenCount = sockets.filter((s) => s.state === 'LISTEN').length;
    const externalCount = sockets.filter((s) => s.isExternal).length;
    const suspiciousCount = sockets.filter((s) => s.isSuspiciousPort).length;

    return {
      timestamp: Date.now(),
      totalRxKbS: Number(sumRx.toFixed(1)),
      totalTxKbS: Number(sumTx.toFixed(1)),
      totalRxMb: Number((this.totalRxMbEth + this.totalRxMbLoop).toFixed(1)),
      totalTxMb: Number((this.totalTxMbEth + this.totalTxMbLoop).toFixed(1)),
      tcpCount,
      udpCount,
      establishedCount,
      listenCount,
      externalCount,
      suspiciousCount,
      perProcessTrafficSupported: true,
      interfaces: [
        {
          name: 'Ethernet (Intel I225-V)',
          rxKbS: Number(sumRx.toFixed(1)),
          txKbS: Number(sumTx.toFixed(1)),
          totalRxMb: Number(this.totalRxMbEth.toFixed(1)),
          totalTxMb: Number(this.totalTxMbEth.toFixed(1)),
        },
        {
          name: 'Loopback Pseudo-Interface 1',
          rxKbS: loopRx,
          txKbS: loopTx,
          totalRxMb: Number(this.totalRxMbLoop.toFixed(1)),
          totalTxMb: Number(this.totalTxMbLoop.toFixed(1)),
        },
      ],
      sockets,
      perProcess,
    };
  }

  public getInitialNetworkHistory(count = 60): NetworkHistoryPoint[] {
    const now = Date.now();
    const list: NetworkHistoryPoint[] = [];
    for (let i = count; i >= 1; i--) {
      const snap = this.sampleNetwork();
      list.push({
        timestamp: now - i * 1000,
        rxKbS: snap.totalRxKbS,
        txKbS: snap.totalTxKbS,
      });
    }
    return list;
  }

  public sampleGpu(): GpuSnapshot {
    this.gpuTickCount += 1;
    const t = this.gpuTickCount;
    const hasGpuMiner = this.seeds.has(14108);
    const wave = Math.sin(t * 0.25);

    const baseUtil = hasGpuMiner ? 86 : 19;
    const utilGpu = Math.max(2, Math.min(99, Number((baseUtil + wave * 4.5 + (Math.random() - 0.5) * 4).toFixed(1))));
    const baseMemUtil = hasGpuMiner ? 74 : 14;
    const utilMem = Math.max(2, Math.min(99, Number((baseMemUtil + wave * 3.2 + (Math.random() - 0.5) * 3).toFixed(1))));

    const gpuProcesses: GpuProcessUsage[] = [];
    if (hasGpuMiner) {
      gpuProcesses.push({ pid: 14108, processName: 'WinUpdateHelper.exe', vramMb: Math.round(4620 + Math.random() * 45), engine: 'Compute' });
    }
    if (this.seeds.has(6812)) {
      gpuProcesses.push({ pid: 6812, processName: 'chrome.exe', vramMb: Math.round(640 + Math.random() * 35), engine: '3D / Video' });
    }
    if (this.seeds.has(1824)) {
      gpuProcesses.push({ pid: 1824, processName: 'dwm.exe', vramMb: Math.round(318 + Math.random() * 14), engine: 'Desktop Window' });
    }
    if (this.seeds.has(7456)) {
      gpuProcesses.push({ pid: 7456, processName: 'Code.exe', vramMb: Math.round(210 + Math.random() * 12), engine: '3D' });
    }
    if (this.seeds.has(9120)) {
      gpuProcesses.push({ pid: 9120, processName: 'Discord.exe', vramMb: Math.round(145 + Math.random() * 10), engine: 'Video Encode' });
    }
    if (this.seeds.has(11520)) {
      gpuProcesses.push({ pid: 11520, processName: 'rust-manager.exe', vramMb: 42, engine: '3D' });
    }

    const vramTotalMb = 12288;
    const vramUsedMb = Math.min(
      vramTotalMb - 128,
      gpuProcesses.reduce((sum, p) => sum + p.vramMb, 240)
    );
    const tempC = Number(((hasGpuMiner ? 71 : 43) + wave * 1.8 + (Math.random() - 0.5) * 1.4).toFixed(0));
    const powerLimitW = 200;
    const powerDrawW = Number(((hasGpuMiner ? 168 : 34) + wave * 6.5 + (Math.random() - 0.5) * 5).toFixed(1));
    const clockCoreMhz = Math.round((hasGpuMiner ? 2595 : 1140) + wave * 35 + (Math.random() - 0.5) * 20);
    const clockMemMhz = hasGpuMiner ? 10501 : 5001;
    const fanSpeedPct = Math.round(hasGpuMiner ? 68 + wave * 3 : 30 + Math.max(0, wave) * 2);

    const primary: GpuDeviceInfo = {
      index: 0,
      name: 'NVIDIA GeForce RTX 4070',
      vendor: 'NVIDIA',
      driverVersion: '566.14',
      utilizationGpu: utilGpu,
      utilizationMem: utilMem,
      vramUsedMb,
      vramTotalMb,
      temperatureC: tempC,
      powerDrawW,
      powerLimitW,
      clockCoreMhz,
      clockMemMhz,
      fanSpeedPct,
      pstate: hasGpuMiner ? 'P0' : 'P2',
      pcieGen: '4',
      pcieWidth: '16',
      resolution: '2560x1440',
      refreshHz: 165,
      sensorsSource: 'nvidia-smi (демо)',
    };

    return {
      timestamp: Date.now(),
      devices: [primary],
      processes: gpuProcesses,
      note: null,
    };
  }

  public getInitialGpuHistory(count = 60): GpuHistoryPoint[] {
    const now = Date.now();
    const list: GpuHistoryPoint[] = [];
    for (let i = count; i >= 1; i--) {
      const snap = this.sampleGpu();
      const d = snap.devices[0];
      list.push({
        timestamp: now - i * 1500,
        utilizationGpu: d?.utilizationGpu ?? 0,
        utilizationMem: d?.utilizationMem ?? 0,
        temperatureC: d?.temperatureC ?? 0,
        powerDrawW: d?.powerDrawW ?? 0,
      });
    }
    return list;
  }

  public sampleDisk(): DiskSnapshot {
    const jitter = (Math.random() - 0.5) * 1.2;
    return {
      timestamp: Date.now(),
      partitions: [
        {
          name: 'Windows',
          mountPoint: 'C:\\',
          fileSystem: 'NTFS',
          kind: 'SSD',
          totalGb: 931.5,
          usedGb: 518.4,
          availableGb: 413.1,
          usedPercent: 55.7,
          isRemovable: false,
          isReadOnly: false,
        },
        {
          name: 'Games & Projects',
          mountPoint: 'D:\\',
          fileSystem: 'NTFS',
          kind: 'SSD',
          totalGb: 1863.0,
          usedGb: 1214.6,
          availableGb: 648.4,
          usedPercent: 65.2,
          isRemovable: false,
          isReadOnly: false,
        },
        {
          name: 'Archive',
          mountPoint: 'E:\\',
          fileSystem: 'NTFS',
          kind: 'HDD',
          totalGb: 3726.0,
          usedGb: 2684.2,
          availableGb: 1041.8,
          usedPercent: 72.0,
          isRemovable: false,
          isReadOnly: false,
        },
      ],
      physicalDisks: [
        {
          friendlyName: 'Samsung SSD 990 PRO 1TB',
          mediaType: 'SSD',
          busType: 'NVMe',
          healthStatus: 'Healthy',
          operationalStatus: 'OK',
          sizeGb: 931.5,
          temperatureC: Math.round(41 + jitter),
          wearPct: 4,
          powerOnHours: 2418,
          readErrors: 0,
          writeErrors: 0,
        },
        {
          friendlyName: 'WD Black SN850X 2TB',
          mediaType: 'SSD',
          busType: 'NVMe',
          healthStatus: 'Healthy',
          operationalStatus: 'OK',
          sizeGb: 1863.0,
          temperatureC: Math.round(38 + jitter),
          wearPct: 2,
          powerOnHours: 1620,
          readErrors: 0,
          writeErrors: 0,
        },
        {
          friendlyName: 'Seagate BarraCuda ST4000DM004',
          mediaType: 'HDD',
          busType: 'SATA',
          healthStatus: 'Warning',
          operationalStatus: 'OK',
          sizeGb: 3726.0,
          temperatureC: Math.round(35 + jitter),
          wearPct: null,
          powerOnHours: 11840,
          readErrors: 2,
          writeErrors: 0,
        },
      ],
      note: null,
    };
  }

  public scanDirectory(rawPath: string): DiskScanResult {
    const GB = 1024 * 1024 * 1024;
    const MB = 1024 * 1024;
    const norm = rawPath.trim().replace(/[\\/]+$/, '') || 'C:';
    const key = norm.length === 2 && norm.endsWith(':') ? `${norm}\\` : norm;

    const trees: Record<string, { parent: string | null; items: Omit<DiskEntryUsage, 'sharePct'>[]; files: Omit<DiskEntryUsage, 'sharePct'>[] }> = {
      'C:\\': {
        parent: null,
        items: [
          { name: 'Users', path: 'C:\\Users', isDir: true, sizeBytes: Math.round(246.4 * GB), itemCount: 58412 },
          { name: 'Program Files', path: 'C:\\Program Files', isDir: true, sizeBytes: Math.round(118.2 * GB), itemCount: 34210 },
          { name: 'Program Files (x86)', path: 'C:\\Program Files (x86)', isDir: true, sizeBytes: Math.round(74.8 * GB), itemCount: 21084 },
          { name: 'Windows', path: 'C:\\Windows', isDir: true, sizeBytes: Math.round(38.6 * GB), itemCount: 118400 },
          { name: 'ProgramData', path: 'C:\\ProgramData', isDir: true, sizeBytes: Math.round(24.1 * GB), itemCount: 14230 },
          { name: 'pagefile.sys', path: 'C:\\pagefile.sys', isDir: false, sizeBytes: Math.round(12.0 * GB), itemCount: 1 },
          { name: 'hiberfil.sys', path: 'C:\\hiberfil.sys', isDir: false, sizeBytes: Math.round(6.4 * GB), itemCount: 1 },
        ],
        files: [
          { name: 'pagefile.sys', path: 'C:\\pagefile.sys', isDir: false, sizeBytes: Math.round(12.0 * GB), itemCount: 1 },
          { name: 'Win11_24H2_x64.iso', path: 'C:\\Users\\Admin\\Downloads\\Win11_24H2_x64.iso', isDir: false, sizeBytes: Math.round(6.8 * GB), itemCount: 1 },
          { name: 'hiberfil.sys', path: 'C:\\hiberfil.sys', isDir: false, sizeBytes: Math.round(6.4 * GB), itemCount: 1 },
          { name: 'rustup-cache.tar', path: 'C:\\Users\\Admin\\AppData\\Local\\Temp\\rustup-cache.tar', isDir: false, sizeBytes: Math.round(2.9 * GB), itemCount: 1 },
          { name: 'chrome_crashpad.dmp', path: 'C:\\Users\\Admin\\AppData\\Local\\Google\\Chrome\\chrome_crashpad.dmp', isDir: false, sizeBytes: Math.round(1.1 * GB), itemCount: 1 },
        ],
      },
      'C:\\Users': {
        parent: 'C:\\',
        items: [
          { name: 'Admin', path: 'C:\\Users\\Admin', isDir: true, sizeBytes: Math.round(244.8 * GB), itemCount: 57920 },
          { name: 'Public', path: 'C:\\Users\\Public', isDir: true, sizeBytes: Math.round(1.6 * GB), itemCount: 492 },
        ],
        files: [
          { name: 'Win11_24H2_x64.iso', path: 'C:\\Users\\Admin\\Downloads\\Win11_24H2_x64.iso', isDir: false, sizeBytes: Math.round(6.8 * GB), itemCount: 1 },
          { name: 'obs-recording-12.mkv', path: 'C:\\Users\\Admin\\Videos\\obs-recording-12.mkv', isDir: false, sizeBytes: Math.round(4.7 * GB), itemCount: 1 },
        ],
      },
      'C:\\Users\\Admin': {
        parent: 'C:\\Users',
        items: [
          { name: 'Downloads', path: 'C:\\Users\\Admin\\Downloads', isDir: true, sizeBytes: Math.round(86.2 * GB), itemCount: 1248 },
          { name: 'AppData', path: 'C:\\Users\\Admin\\AppData', isDir: true, sizeBytes: Math.round(72.5 * GB), itemCount: 41010 },
          { name: 'Videos', path: 'C:\\Users\\Admin\\Videos', isDir: true, sizeBytes: Math.round(44.1 * GB), itemCount: 88 },
          { name: 'Desktop', path: 'C:\\Users\\Admin\\Desktop', isDir: true, sizeBytes: Math.round(24.6 * GB), itemCount: 9640 },
          { name: 'Documents', path: 'C:\\Users\\Admin\\Documents', isDir: true, sizeBytes: Math.round(17.4 * GB), itemCount: 5934 },
        ],
        files: [
          { name: 'Win11_24H2_x64.iso', path: 'C:\\Users\\Admin\\Downloads\\Win11_24H2_x64.iso', isDir: false, sizeBytes: Math.round(6.8 * GB), itemCount: 1 },
          { name: 'obs-recording-12.mkv', path: 'C:\\Users\\Admin\\Videos\\obs-recording-12.mkv', isDir: false, sizeBytes: Math.round(4.7 * GB), itemCount: 1 },
          { name: 'rust-manager-backup.zip', path: 'C:\\Users\\Admin\\Desktop\\rust-manager-backup.zip', isDir: false, sizeBytes: Math.round(1.9 * GB), itemCount: 1 },
        ],
      },
      'D:\\': {
        parent: null,
        items: [
          { name: 'SteamLibrary', path: 'D:\\SteamLibrary', isDir: true, sizeBytes: Math.round(842.0 * GB), itemCount: 48210 },
          { name: 'Projects', path: 'D:\\Projects', isDir: true, sizeBytes: Math.round(218.5 * GB), itemCount: 94120 },
          { name: 'VMs', path: 'D:\\VMs', isDir: true, sizeBytes: Math.round(124.1 * GB), itemCount: 14 },
          { name: 'SDKs', path: 'D:\\SDKs', isDir: true, sizeBytes: Math.round(30.0 * GB), itemCount: 16210 },
        ],
        files: [
          { name: 'ubuntu-dev.vhdx', path: 'D:\\VMs\\ubuntu-dev.vhdx', isDir: false, sizeBytes: Math.round(68.4 * GB), itemCount: 1 },
          { name: 'win11-test.vhdx', path: 'D:\\VMs\\win11-test.vhdx', isDir: false, sizeBytes: Math.round(55.7 * GB), itemCount: 1 },
          { name: 'archive-2026.7z', path: 'D:\\Projects\\archive-2026.7z', isDir: false, sizeBytes: Math.round(8.2 * GB), itemCount: 1 },
        ],
      },
      'E:\\': {
        parent: null,
        items: [
          { name: 'Backups', path: 'E:\\Backups', isDir: true, sizeBytes: Math.round(1420.0 * GB), itemCount: 412 },
          { name: 'Media', path: 'E:\\Media', isDir: true, sizeBytes: Math.round(980.4 * GB), itemCount: 2810 },
          { name: 'Installers', path: 'E:\\Installers', isDir: true, sizeBytes: Math.round(283.8 * GB), itemCount: 192 },
        ],
        files: [
          { name: 'pc-image-2026-12.mrimg', path: 'E:\\Backups\\pc-image-2026-12.mrimg', isDir: false, sizeBytes: Math.round(312.5 * GB), itemCount: 1 },
          { name: 'pc-image-2026-10.mrimg', path: 'E:\\Backups\\pc-image-2026-10.mrimg', isDir: false, sizeBytes: Math.round(298.0 * GB), itemCount: 1 },
        ],
      },
    };

    const node = trees[key] ?? {
      parent: key.includes('\\') ? key.slice(0, key.lastIndexOf('\\')) || 'C:\\' : 'C:\\',
      items: [
        { name: 'cache', path: `${key}\\cache`, isDir: true, sizeBytes: Math.round(820 * MB), itemCount: 412 },
        { name: 'logs', path: `${key}\\logs`, isDir: true, sizeBytes: Math.round(180 * MB), itemCount: 54 },
        { name: 'data.bin', path: `${key}\\data.bin`, isDir: false, sizeBytes: Math.round(640 * MB), itemCount: 1 },
      ],
      files: [
        { name: 'data.bin', path: `${key}\\data.bin`, isDir: false, sizeBytes: Math.round(640 * MB), itemCount: 1 },
      ],
    };

    const totalBytes = node.items.reduce((sum, x) => sum + x.sizeBytes, 0);
    const denom = Math.max(1, totalBytes);
    const entries: DiskEntryUsage[] = node.items
      .map((x) => ({ ...x, sharePct: (x.sizeBytes / denom) * 100 }))
      .sort((a, b) => b.sizeBytes - a.sizeBytes);
    const largestFiles: DiskEntryUsage[] = node.files
      .map((x) => ({ ...x, sharePct: (x.sizeBytes / denom) * 100 }))
      .sort((a, b) => b.sizeBytes - a.sizeBytes);

    return {
      rootPath: key,
      parentPath: node.parent,
      totalBytes,
      scannedFiles: entries.reduce((sum, x) => sum + x.itemCount, 0),
      scannedDirs: entries.filter((x) => x.isDir).length * 42 + 12,
      truncated: false,
      durationMs: 142,
      entries,
      largestFiles,
    };
  }

  sampleNetworkDiagnostics(): NetworkDiagnostics {
    const t = Math.floor(Date.now() / 1000);
    const signal = 84 + Math.round(Math.sin(t * 0.25) * 6);
    const rssi = -58 + Math.round((signal - 84) * 0.6);
    const gwMs = 1 + (t % 3 === 0 ? 1 : 0);
    const inetMs = 13 + (t % 5);
    const dnsMs = 16 + (t % 7);
    const now = Date.now();

    return {
      checkedAt: now,
      overallStatus: 'healthy',
      diagnosisTitle: 'Соединение стабильно',
      diagnosisSummary: 'Адаптер, роутер, внешний канал и DNS отвечают в штатном режиме.',
      probableCauses: [],
      recommendations: [],
      connectionType: 'Wi-Fi',
      adapterName: 'Intel(R) Wi-Fi 6 AX201 160MHz',
      linkSpeedMbps: 866,
      gatewayIp: '192.168.1.1',
      vpnActive: false,
      vpnName: null,
      wifi: {
        interfaceName: 'Intel(R) Wi-Fi 6 AX201 160MHz',
        state: 'Подключён',
        radioOn: true,
        ssid: 'HomeNet_5G',
        bssid: 'A4:2B:B0:4E:19:C2',
        phyStandard: 'Wi-Fi 6 (802.11ax)',
        band: '5 ГГц',
        channel: 44,
        signalPct: signal,
        rssiDbm: rssi,
        rxRateMbps: 866,
        txRateMbps: 720,
        nearbyNetworks: 7,
        targetSsidVisible: true,
      },
      hops: [
        {
          id: 'adapter',
          label: 'Wi-Fi адаптер',
          target: 'HomeNet_5G',
          ok: true,
          latencyMs: null,
          detail: `5 ГГц · ${signal}% (${rssi} dBm)`,
        },
        {
          id: 'gateway',
          label: 'Роутер (шлюз)',
          target: '192.168.1.1',
          ok: true,
          latencyMs: gwMs,
          detail: `Отвечает за ${gwMs} мс`,
        },
        {
          id: 'internet',
          label: 'Внешняя сеть (IP)',
          target: '77.88.8.8 / 1.1.1.1',
          ok: true,
          latencyMs: inetMs,
          detail: `РФ ${inetMs} мс · Мир ${inetMs + 11} мс`,
        },
        {
          id: 'dns',
          label: 'DNS-резолвинг',
          target: 'ya.ru',
          ok: true,
          latencyMs: dnsMs,
          detail: `Резолвится без кэша за ${dnsMs} мс`,
        },
      ],
      incidents: [
        {
          id: 'demo-ev-1',
          timestamp: now - 42 * 60 * 1000,
          timeLabel: 'Сегодня',
          source: 'WLAN 8001',
          severity: 'info',
          title: 'Подключено к HomeNet_5G',
          detail: 'Соединение Wi-Fi успешно установлено',
          durationSec: null,
        },
        {
          id: 'demo-ev-2',
          timestamp: now - 43 * 60 * 1000,
          timeLabel: 'Сегодня',
          source: 'WLAN 8003',
          severity: 'danger',
          title: 'Обрыв Wi-Fi (HomeNet_5G)',
          detail:
            'Сеть пропала из эфира — роутер выключился, перезагрузился или потерян радиосигнал',
          durationSec: 48,
        },
      ],
      eventLogSupported: true,
    };
  }
}

export const simulator = new SystemSimulator();
