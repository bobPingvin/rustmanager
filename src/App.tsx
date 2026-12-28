import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ActiveTab,
  DiskScanResult,
  DiskSnapshot,
  GpuHistoryPoint,
  GpuSnapshot,
  MonitorOption,
  NativeNotificationItem,
  NetworkDiagnostics,
  NetworkHistoryPoint,
  NetworkSnapshot,
  NotificationSettings,
  PersistenceEntry,
  ProcessInfo,
  StartupTaskInput,
  SystemStats,
  TaskManagerStatus,
  TelemetryPoint,
  ToastMessage,
  WindowStyle,
} from './types/system';
import {
  addStartupEntry,
  applyGlassBlurVars,
  DEFAULT_GLASS_BLUR,
  deletePersistenceEntry,
  getAvailableMonitors,
  getDiskStats,
  getGpuStats,
  getNetworkDiagnostics,
  getNetworkSnapshot,
  getPersistenceEntries,
  getProcessIcons,
  getSeededGpuHistory,
  getSeededHistory,
  getSeededNetworkHistory,
  getSystemStats,
  getTaskManagerStatus,
  hasKilledDemoThreats,
  hideWindowToTray,
  isTauriRuntime,
  isWindowMaximized,
  killProcessByPid,
  killProcessTreeByPid,
  minimizeWindow,
  openFileLocation,
  openFileProperties,
  pickExecutable,
  pickFolder,
  restoreDefaultTaskManager,
  restoreDemoProcesses,
  scanDirectoryUsage,
  sendTestNotification,
  setAsDefaultTaskManager,
  setGlassBlur as applyNativeGlassBlur,
  setStartupEnabled,
  setWindowStyle as applyNativeWindowStyle,
  startWindowDragging,
  toggleMaximizeWindow,
  updateNotificationSettings,
} from './lib/systemBridge';
import { TitleBar } from './components/TitleBar';
import { Sidebar } from './components/Sidebar';
import { ProcessesView } from './components/ProcessesView';
import { PerformanceView } from './components/PerformanceView';
import { DiskView } from './components/DiskView';
import { NetworkView } from './components/NetworkView';
import { GpuView } from './components/GpuView';
import { SecurityView } from './components/SecurityView';
import { StartupView } from './components/StartupView';
import { ProcessInspector } from './components/ProcessInspector';
import { ProcessContextMenu } from './components/ProcessContextMenu';
import { SettingsModal } from './components/SettingsModal';
import { ToastStack } from './components/ToastStack';
import { ToastCardList } from './components/ToastOverlayApp';

const HISTORY_LIMIT = 60;
const PROCESS_HISTORY_LIMIT = 30;
const DEFAULT_NOTIFICATION_SETTINGS: NotificationSettings = {
  enabled: true,
  networkOutage: true,
  networkRecovery: true,
  securityThreat: true,
  resourceSpike: false,
  quietMode: false,
  monitorName: null,
  durationSec: 7,
};

function toTelemetryPoint(s: SystemStats): TelemetryPoint {
  return {
    timestamp: s.timestamp,
    cpuTotal: s.cpuTotal,
    cpuCores: s.cpuCores,
    ramPercent: s.ramPercent,
    ramUsedGb: s.ramUsedGb,
    diskReadMbS: s.diskReadMbS,
    diskWriteMbS: s.diskWriteMbS,
  };
}

export default function App() {
  const [isTauri] = useState<boolean>(() => isTauriRuntime());
  const [activeTab, setActiveTab] = useState<ActiveTab>('processes');
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [history, setHistory] = useState<TelemetryPoint[]>([]);
  const [network, setNetwork] = useState<NetworkSnapshot | null>(null);
  const [networkHistory, setNetworkHistory] = useState<NetworkHistoryPoint[]>([]);
  const [networkLoading, setNetworkLoading] = useState<boolean>(false);
  const [networkDiag, setNetworkDiag] = useState<NetworkDiagnostics | null>(null);
  const [networkDiagLoading, setNetworkDiagLoading] = useState<boolean>(false);
  const [gpu, setGpu] = useState<GpuSnapshot | null>(null);
  const [gpuHistory, setGpuHistory] = useState<GpuHistoryPoint[]>([]);
  const [gpuLoading, setGpuLoading] = useState<boolean>(false);
  const [disk, setDisk] = useState<DiskSnapshot | null>(null);
  const [diskLoading, setDiskLoading] = useState<boolean>(false);
  const [diskScan, setDiskScan] = useState<DiskScanResult | null>(null);
  const [diskScanning, setDiskScanning] = useState<boolean>(false);
  const [iconMap, setIconMap] = useState<Record<string, string | null>>({});
  const requestedIconsRef = useRef<Set<string>>(new Set());
  const [persistence, setPersistence] = useState<PersistenceEntry[]>([]);
  const [persistenceLoading, setPersistenceLoading] = useState<boolean>(false);
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [contextMenu, setContextMenu] = useState<{ pid: number; x: number; y: number } | null>(null);
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [refreshMs, setRefreshMs] = useState<number>(1000);
  const [windowStyle, setWindowStyle] = useState<WindowStyle>(() => {
    try {
      const saved = window.localStorage.getItem('rm-window-style');
      if (saved === 'liquid-glass' || saved === 'hyper-glass') {
        return 'liquid-glass';
      }
      return 'obsidian';
    } catch {
      return 'obsidian';
    }
  });
  const [glassBlur, setGlassBlur] = useState<number>(() => {
    try {
      const raw = window.localStorage.getItem('rm-glass-blur');
      if (raw !== null) {
        const parsed = Number(raw);
        if (Number.isFinite(parsed)) {
          return Math.round(Math.max(0, Math.min(32, parsed)));
        }
      }
    } catch {
      // ignore storage errors
    }
    return DEFAULT_GLASS_BLUR;
  });
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [settingsOpen, setSettingsOpen] = useState<boolean>(false);
  const [taskManagerStatus, setTaskManagerStatus] = useState<TaskManagerStatus | null>(null);
  const [taskManagerLoading, setTaskManagerLoading] = useState<boolean>(false);
  const [taskManagerBusy, setTaskManagerBusy] = useState<boolean>(false);
  const [notificationSettings, setNotificationSettings] = useState<NotificationSettings>(() => {
    try {
      const raw = window.localStorage.getItem('rm-notify-settings');
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<NotificationSettings>;
        return {
          ...DEFAULT_NOTIFICATION_SETTINGS,
          ...parsed,
        };
      }
    } catch {
      // ignore invalid stored config
    }
    return DEFAULT_NOTIFICATION_SETTINGS;
  });
  const [monitors, setMonitors] = useState<MonitorOption[]>([]);
  const [monitorsLoading, setMonitorsLoading] = useState<boolean>(false);
  const [webOverlayToasts, setWebOverlayToasts] = useState<NativeNotificationItem[]>([]);
  const [isMaximized, setIsMaximized] = useState<boolean>(false);

  const toastSeqRef = useRef(1);
  const procHistoryRef = useRef<Map<number, number[]>>(new Map());
  const initializedRef = useRef(false);
  const statsInFlightRef = useRef(false);
  const netInFlightRef = useRef(false);
  const netDiagInFlightRef = useRef(false);
  const gpuInFlightRef = useRef(false);
  const styleAppliedRef = useRef(false);

  const pushToast = useCallback(
    (kind: ToastMessage['kind'], title: string, detail?: string) => {
      const id = toastSeqRef.current++;
      setToasts((prev) => [...prev.slice(-3), { id, kind, title, detail }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4200);
    },
    []
  );

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const ingestSample = useCallback((sample: SystemStats) => {
    setStats(sample);
    setErrorMsg(null);

    const alivePids = new Set<number>();
    const map = procHistoryRef.current;

    for (const p of sample.processes) {
      alivePids.add(p.pid);
      const arr = map.get(p.pid) ?? [];
      arr.push(p.cpuUsage);
      if (arr.length > PROCESS_HISTORY_LIMIT) {
        arr.splice(0, arr.length - PROCESS_HISTORY_LIMIT);
      }
      map.set(p.pid, arr);
    }

    for (const pid of Array.from(map.keys())) {
      if (!alivePids.has(pid)) {
        map.delete(pid);
      }
    }

    setHistory((prev) => {
      const next = [...prev, toTelemetryPoint(sample)];
      if (next.length > HISTORY_LIMIT) {
        return next.slice(next.length - HISTORY_LIMIT);
      }
      return next;
    });
  }, []);

  const fetchOnce = useCallback(async () => {
    if (statsInFlightRef.current) return;
    statsInFlightRef.current = true;
    try {
      const sample = await getSystemStats();
      ingestSample(sample);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      statsInFlightRef.current = false;
    }
  }, [ingestSample]);

  const loadPersistence = useCallback(async () => {
    setPersistenceLoading(true);
    try {
      const items = await getPersistenceEntries();
      setPersistence(items);
    } catch (err) {
      pushToast('error', 'Ошибка чтения автозапуска', String(err));
    } finally {
      setPersistenceLoading(false);
    }
  }, [pushToast]);

  const fetchDisk = useCallback(async () => {
    setDiskLoading(true);
    try {
      const snap = await getDiskStats();
      setDisk(snap);
    } catch (err) {
      pushToast('error', 'Ошибка опроса дисков', String(err));
    } finally {
      setDiskLoading(false);
    }
  }, [pushToast]);

  const handleScanDiskPath = useCallback(
    async (path: string) => {
      setDiskScanning(true);
      try {
        const res = await scanDirectoryUsage(path);
        setDiskScan(res);
      } catch (err) {
        pushToast('error', 'Ошибка сканирования папки', String(err));
      } finally {
        setDiskScanning(false);
      }
    },
    [pushToast]
  );

  const handlePickDiskFolder = useCallback(
    async (currentPath: string): Promise<string | null> => {
      if (!isTauri) {
        pushToast(
          'info',
          'Выбор папки',
          'В desktop-версии откроется системный диалог выбора папки.'
        );
        return null;
      }
      try {
        return await pickFolder(currentPath);
      } catch (err) {
        pushToast('error', 'Не удалось выбрать папку', String(err));
        return null;
      }
    },
    [isTauri, pushToast]
  );

  const fetchNetwork = useCallback(
    async (showSpinner = false) => {
      if (netInFlightRef.current && !showSpinner) return;
      netInFlightRef.current = true;
      if (showSpinner) setNetworkLoading(true);
      try {
        const snap = await getNetworkSnapshot();
        setNetwork(snap);
        setNetworkHistory((prev) => {
          const next = [
            ...prev,
            { timestamp: snap.timestamp, rxKbS: snap.totalRxKbS, txKbS: snap.totalTxKbS },
          ];
          return next.length > HISTORY_LIMIT ? next.slice(next.length - HISTORY_LIMIT) : next;
        });
      } catch (err) {
        if (showSpinner) pushToast('error', 'Ошибка опроса сети', String(err));
      } finally {
        netInFlightRef.current = false;
        if (showSpinner) setNetworkLoading(false);
      }
    },
    [pushToast]
  );

  const fetchNetworkDiagnostics = useCallback(
    async (includeEventLog = false, showSpinner = false) => {
      if (netDiagInFlightRef.current && !showSpinner) return;
      netDiagInFlightRef.current = true;
      if (showSpinner) setNetworkDiagLoading(true);
      try {
        const diag = await getNetworkDiagnostics(includeEventLog);
        setNetworkDiag(diag);
      } catch (err) {
        if (showSpinner) pushToast('error', 'Ошибка диагностики сети', String(err));
      } finally {
        netDiagInFlightRef.current = false;
        if (showSpinner) setNetworkDiagLoading(false);
      }
    },
    [pushToast]
  );

  const fetchGpu = useCallback(
    async (showSpinner = false) => {
      if (gpuInFlightRef.current && !showSpinner) return;
      gpuInFlightRef.current = true;
      if (showSpinner) setGpuLoading(true);
      try {
        const snap = await getGpuStats();
        setGpu(snap);
        const primary = snap.devices[0];
        if (primary) {
          setGpuHistory((prev) => {
            const next = [
              ...prev,
              {
                timestamp: snap.timestamp,
                utilizationGpu: primary.utilizationGpu ?? 0,
                utilizationMem: primary.utilizationMem ?? 0,
                temperatureC: primary.temperatureC ?? 0,
                powerDrawW: primary.powerDrawW ?? 0,
              },
            ];
            return next.length > HISTORY_LIMIT ? next.slice(next.length - HISTORY_LIMIT) : next;
          });
        }
      } catch (err) {
        if (showSpinner) pushToast('error', 'Ошибка опроса видеокарты', String(err));
      } finally {
        gpuInFlightRef.current = false;
        if (showSpinner) setGpuLoading(false);
      }
    },
    [pushToast]
  );

  // Lazy-fetch real native Windows .exe icons in small idle batches so startup stays instant
  useEffect(() => {
    if (!isTauri || !stats) return;
    const missing: string[] = [];
    const seen = requestedIconsRef.current;
    for (const p of stats.processes) {
      if (p.exePath && !seen.has(p.exePath)) {
        seen.add(p.exePath);
        missing.push(p.exePath);
        if (missing.length >= 16) break;
      }
    }
    if (missing.length === 0) return;
    const timer = window.setTimeout(() => {
      void getProcessIcons(missing).then((icons) => {
        if (Object.keys(icons).length > 0) {
          setIconMap((prev) => ({ ...prev, ...icons }));
        }
      });
    }, 350);
    return () => window.clearTimeout(timer);
  }, [isTauri, stats]);

  // Initial seed
  useEffect(() => {
    if (initializedRef.current) return;
    initializedRef.current = true;

    const seeded = getSeededHistory(HISTORY_LIMIT);
    if (seeded.length > 0) {
      const map = procHistoryRef.current;
      for (const s of seeded) {
        for (const p of s.processes) {
          const arr = map.get(p.pid) ?? [];
          arr.push(p.cpuUsage);
          if (arr.length > PROCESS_HISTORY_LIMIT) {
            arr.splice(0, arr.length - PROCESS_HISTORY_LIMIT);
          }
          map.set(p.pid, arr);
        }
      }
      setHistory(seeded.map(toTelemetryPoint));
      setStats(seeded[seeded.length - 1]);
      setNetworkHistory(getSeededNetworkHistory(HISTORY_LIMIT));
      setGpuHistory(getSeededGpuHistory(HISTORY_LIMIT));
    } else {
      void fetchOnce();
    }
  }, [fetchOnce]);

  // Load persistence entries strictly on demand when tab is opened
  useEffect(() => {
    if (activeTab === 'startup') {
      void loadPersistence();
    }
  }, [activeTab, loadPersistence]);

  // Load disk partitions & SMART telemetry on demand when Disk tab opens
  useEffect(() => {
    if (activeTab === 'disk') {
      void fetchDisk();
    }
  }, [activeTab, fetchDisk]);

  // Poll network connections & diagnostics strictly while Network tab is open
  useEffect(() => {
    if (activeTab !== 'network') return;
    void fetchNetwork(true);
    void fetchNetworkDiagnostics(true, true);
    if (isPaused) return;
    const sockId = window.setInterval(() => {
      if (!document.hidden) {
        void fetchNetwork(false);
      }
    }, refreshMs);
    const diagId = window.setInterval(() => {
      if (!document.hidden) {
        void fetchNetworkDiagnostics(true, false);
      }
    }, Math.max(refreshMs, 4000));
    return () => {
      window.clearInterval(sockId);
      window.clearInterval(diagId);
    };
  }, [activeTab, isPaused, refreshMs, fetchNetwork, fetchNetworkDiagnostics]);

  // Poll GPU telemetry strictly while GPU tab is open (at least 1.5s interval)
  useEffect(() => {
    if (activeTab !== 'gpu') return;
    void fetchGpu(true);
    if (isPaused) return;
    const intervalMs = Math.max(refreshMs, 1500);
    const id = window.setInterval(() => {
      if (!document.hidden) {
        void fetchGpu(false);
      }
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [activeTab, isPaused, refreshMs, fetchGpu]);

  // Live refresh loop (automatically pauses when minimized to tray for ~0% idle CPU)
  useEffect(() => {
    if (isPaused) return;
    const id = window.setInterval(() => {
      if (!document.hidden) {
        void fetchOnce();
      }
    }, refreshMs);
    const onVisibility = () => {
      if (!document.hidden) {
        void fetchOnce();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.clearInterval(id);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [isPaused, refreshMs, fetchOnce]);

  // Sync window style with DOM dataset, localStorage, and native Tauri Acrylic/Mica blur
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.windowStyle = windowStyle;
    root.dataset.runtime = isTauri ? 'tauri' : 'web';
    try {
      window.localStorage.setItem('rm-window-style', windowStyle);
    } catch {
      // ignore storage errors
    }
    // На первом запуске с обычным стилем не дёргаем нативный clear_acrylic/clear_mica впустую
    if (!styleAppliedRef.current && windowStyle === 'obsidian') {
      styleAppliedRef.current = true;
      return;
    }
    styleAppliedRef.current = true;
    void applyNativeWindowStyle(windowStyle);
  }, [windowStyle, isTauri]);

  // Apply Liquid Glass blur level immediately via CSS variables and sync with Rust overlay worker
  useEffect(() => {
    const clamped = applyGlassBlurVars(glassBlur);
    try {
      window.localStorage.setItem('rm-glass-blur', String(clamped));
    } catch {
      // ignore storage errors
    }
    const timer = window.setTimeout(() => {
      void applyNativeGlassBlur(clamped);
    }, 60);
    return () => window.clearTimeout(timer);
  }, [glassBlur]);

  // Persist and sync notification preferences with Rust overlay worker
  useEffect(() => {
    try {
      window.localStorage.setItem('rm-notify-settings', JSON.stringify(notificationSettings));
    } catch {
      // ignore storage errors
    }
    void updateNotificationSettings(notificationSettings);
  }, [notificationSettings]);

  // Browser-only fallback overlay preview when testing notifications outside Tauri
  useEffect(() => {
    if (isTauri) return;
    const onWebToast = (ev: Event) => {
      const detail = (ev as CustomEvent<NativeNotificationItem>).detail;
      if (!detail) return;
      const durationMs = notificationSettings.durationSec * 1000;
      const item: NativeNotificationItem = { ...detail, durationMs };
      setWebOverlayToasts((prev) => [item, ...prev].slice(0, 3));
      window.setTimeout(() => {
        setWebOverlayToasts((prev) => prev.filter((t) => t.id !== item.id));
      }, durationMs);
    };
    window.addEventListener('rm-web-toast', onWebToast);
    return () => window.removeEventListener('rm-web-toast', onWebToast);
  }, [isTauri, notificationSettings.durationSec]);

  // Listen to native Tauri tray menu navigation events
  useEffect(() => {
    const validTabs: ActiveTab[] = [
      'processes',
      'performance',
      'disk',
      'network',
      'gpu',
      'security',
      'startup',
    ];
    const onTrayNav = (e: Event) => {
      const target = (e as CustomEvent<string>).detail as ActiveTab;
      if (validTabs.includes(target)) {
        setActiveTab(target);
      }
    };
    window.addEventListener('rm-navigate', onTrayNav);
    return () => window.removeEventListener('rm-navigate', onTrayNav);
  }, []);

  // Escape closes the Process Inspector when context menu is not open
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !contextMenu && selectedPid !== null) {
        setSelectedPid(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedPid, contextMenu]);

  const contextMenuProcess = useMemo<ProcessInfo | null>(() => {
    if (!stats || !contextMenu) return null;
    return stats.processes.find((p) => p.pid === contextMenu.pid) ?? null;
  }, [stats, contextMenu]);

  const handleContextMenuProcess = useCallback((pid: number, x: number, y: number) => {
    setContextMenu({ pid, x, y });
  }, []);

  const handleCopyText = useCallback(
    (label: string, value: string) => {
      if (navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(value).then(
          () => pushToast('success', `${label} скопирован`, value),
          () => pushToast('warning', `Не удалось скопировать ${label.toLowerCase()}`, value)
        );
      } else {
        pushToast('info', label, value);
      }
    },
    [pushToast]
  );

  const selectedProcess = useMemo<ProcessInfo | null>(() => {
    if (!stats || selectedPid === null) return null;
    return stats.processes.find((p) => p.pid === selectedPid) ?? null;
  }, [stats, selectedPid]);

  const selectedCpuHistory = useMemo<number[]>(() => {
    if (selectedPid === null) return [];
    const arr = procHistoryRef.current.get(selectedPid);
    return arr ? [...arr] : [];
  }, [selectedPid, stats]);

  const handleKillProcess = useCallback(
    async (proc: ProcessInfo) => {
      const res = await killProcessByPid(proc.pid);
      if (res.ok) {
        if (selectedPid === proc.pid) {
          setSelectedPid(null);
        }
        pushToast(
          proc.threatLevel === 'danger' ? 'success' : 'info',
          proc.threatLevel === 'danger'
            ? `Угроза нейтрализована: ${proc.name}`
            : `Процесс завершён: ${proc.name}`,
          `PID ${proc.pid} · освобождено ${proc.memoryMb.toFixed(0)} МБ RAM`
        );
        await fetchOnce();
      } else {
        pushToast('error', `Не удалось завершить ${proc.name}`, res.message);
      }
    },
    [selectedPid, pushToast, fetchOnce]
  );

  const handleKillProcessTree = useCallback(
    async (proc: ProcessInfo) => {
      const res = await killProcessTreeByPid(proc.pid);
      if (res.ok) {
        if (selectedPid === proc.pid) {
          setSelectedPid(null);
        }
        pushToast('success', `Дерево ${proc.name} завершено`, res.message);
        await fetchOnce();
      } else {
        pushToast('error', `Ошибка завершения дерева ${proc.name}`, res.message);
      }
    },
    [selectedPid, pushToast, fetchOnce]
  );

  const handleOpenPath = useCallback(
    async (path: string) => {
      const res = await openFileLocation(path);
      pushToast(
        res.ok ? 'info' : 'error',
        res.ok ? 'Расположение файла' : 'Ошибка открытия пути',
        res.message
      );
    },
    [pushToast]
  );

  const handleOpenLocation = useCallback(
    async (proc: ProcessInfo) => {
      await handleOpenPath(proc.exePath);
    },
    [handleOpenPath]
  );

  const handleDeletePersistence = useCallback(
    async (entry: PersistenceEntry) => {
      const res = await deletePersistenceEntry(entry.id);
      if (res.ok) {
        pushToast('success', `Удалено из автозагрузки: ${entry.name}`, res.message);
        await loadPersistence();
      } else {
        pushToast('error', `Ошибка удаления ${entry.name}`, res.message);
      }
    },
    [pushToast, loadPersistence]
  );

  const handleToggleStartup = useCallback(
    async (entry: PersistenceEntry, nextEnabled: boolean) => {
      const res = await setStartupEnabled(entry.id, nextEnabled);
      if (res.ok) {
        pushToast(
          'success',
          nextEnabled ? `Включено: ${entry.name}` : `Отключено: ${entry.name}`,
          res.message
        );
        await loadPersistence();
      } else {
        pushToast('error', `Не удалось изменить ${entry.name}`, res.message);
      }
    },
    [pushToast, loadPersistence]
  );

  const handleAddStartupTask = useCallback(
    async (input: StartupTaskInput) => {
      const res = await addStartupEntry(input);
      if (res.ok) {
        pushToast('success', `Задача добавлена: ${input.name}`, res.message);
        await loadPersistence();
      }
      return res;
    },
    [pushToast, loadPersistence]
  );

  const handlePickExecutable = useCallback(
    async (currentPath: string): Promise<string | null> => {
      if (!isTauri) {
        pushToast(
          'info',
          'Выбор файла',
          'В desktop-версии откроется системный диалог выбора программы.'
        );
        return null;
      }
      try {
        return await pickExecutable(currentPath);
      } catch (err) {
        pushToast('error', 'Не удалось выбрать файл', String(err));
        return null;
      }
    },
    [isTauri, pushToast]
  );

  const handleOpenProperties = useCallback(
    async (path: string) => {
      const res = await openFileProperties(path);
      pushToast(
        res.ok ? 'info' : 'error',
        res.ok ? 'Свойства файла' : 'Ошибка открытия свойств',
        res.message
      );
    },
    [pushToast]
  );

  const handleCopyPath = useCallback(
    (path: string) => {
      if (navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(path).then(
          () => pushToast('success', 'Путь скопирован в буфер обмена', path),
          () => pushToast('warning', 'Не удалось скопировать путь автоматически', path)
        );
      } else {
        pushToast('info', 'Путь к файлу', path);
      }
    },
    [pushToast]
  );

  const handleRestoreDemo = useCallback(() => {
    restoreDemoProcesses();
    pushToast('warning', 'Демо-угрозы восстановлены', 'Симулятор снова запустил тестовые майнеры');
    void fetchOnce();
    if (activeTab === 'startup') {
      void loadPersistence();
    }
  }, [pushToast, fetchOnce, activeTab, loadPersistence]);

  const handleRescan = useCallback(() => {
    void fetchOnce().then(() => {
      pushToast('info', 'Сканирование завершено', 'Эвристический анализ процессов обновлён');
    });
  }, [fetchOnce, pushToast]);

  const handleExportReport = useCallback(() => {
    if (!stats) return;
    const report = {
      generatedAt: new Date().toISOString(),
      hostName: stats.hostName,
      osName: stats.osName,
      isElevated: stats.isElevated,
      summary: {
        processCount: stats.processCount,
        threatCount: stats.threatCount,
        warningCount: stats.warningCount,
        networkConnCount: stats.networkConnCount,
      },
      flaggedProcesses: stats.processes.filter((p) => p.threatLevel !== 'safe'),
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rust-manager-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast('success', 'Отчёт экспортирован', a.download);
  }, [stats, pushToast]);

  const handleInspectProcess = useCallback((pid: number) => {
    setSelectedPid(pid);
  }, []);

  const refreshTaskManagerStatus = useCallback(async () => {
    setTaskManagerLoading(true);
    try {
      const next = await getTaskManagerStatus();
      setTaskManagerStatus(next);
    } catch (err) {
      pushToast(
        'error',
        'Не удалось проверить статус Taskmgr.exe',
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setTaskManagerLoading(false);
    }
  }, [pushToast]);

  const refreshMonitors = useCallback(async () => {
    setMonitorsLoading(true);
    try {
      const list = await getAvailableMonitors();
      setMonitors(list);
    } catch {
      // Silent fallback
    } finally {
      setMonitorsLoading(false);
    }
  }, []);

  useEffect(() => {
    void getTaskManagerStatus()
      .then((next) => setTaskManagerStatus(next))
      .catch(() => {
        // Silent initial probe
      });
    void refreshMonitors();
    void isWindowMaximized().then(setIsMaximized);

    const onMaxSync = (ev: Event) => {
      const val = Boolean((ev as CustomEvent<boolean>).detail);
      setIsMaximized(val);
    };
    window.addEventListener('rm-window-maximized', onMaxSync);
    return () => window.removeEventListener('rm-window-maximized', onMaxSync);
  }, [refreshMonitors]);

  const handleStartDrag = useCallback(() => {
    void startWindowDragging();
  }, []);

  const handleMinimizeWindow = useCallback(() => {
    void minimizeWindow();
  }, []);

  const handleToggleMaximize = useCallback(() => {
    if (isTauri) {
      void toggleMaximizeWindow().then(setIsMaximized);
      return;
    }
    setIsMaximized((prev) => !prev);
  }, [isTauri]);

  const handleCloseWindow = useCallback(() => {
    if (isTauri) {
      void hideWindowToTray();
      return;
    }
    pushToast(
      'info',
      'Сворачивание в системный трей',
      'В desktop-версии на Windows крестик скрывает окно в трей без выгрузки мониторинга.'
    );
  }, [isTauri, pushToast]);

  const handleOpenSettings = useCallback(() => {
    setSettingsOpen(true);
    void refreshTaskManagerStatus();
    void refreshMonitors();
  }, [refreshTaskManagerStatus, refreshMonitors]);

  const handleTestNotification = useCallback(
    async (kind: 'outage' | 'recovery' | 'info') => {
      try {
        await sendTestNotification(kind);
      } catch (err) {
        pushToast(
          'error',
          'Не удалось показать тестовое уведомление',
          err instanceof Error ? err.message : String(err)
        );
      }
    },
    [pushToast]
  );

  const handleSetDefaultTaskManager = useCallback(async () => {
    setTaskManagerBusy(true);
    try {
      const next = await setAsDefaultTaskManager();
      setTaskManagerStatus(next);
      pushToast(
        'success',
        'Rust Manager назначен системным диспетчером',
        'Теперь Ctrl+Shift+Esc и Ctrl+Alt+Del будут открывать Rust Manager'
      );
    } catch (err) {
      pushToast(
        'error',
        'Не удалось заменить Taskmgr.exe',
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setTaskManagerBusy(false);
    }
  }, [pushToast]);

  const handleRestoreDefaultTaskManager = useCallback(async () => {
    setTaskManagerBusy(true);
    try {
      const next = await restoreDefaultTaskManager();
      setTaskManagerStatus(next);
      pushToast(
        'info',
        'Возвращён стандартный Taskmgr.exe',
        'Запись Debugger удалена из Image File Execution Options'
      );
    } catch (err) {
      pushToast(
        'error',
        'Не удалось вернуть Taskmgr.exe',
        err instanceof Error ? err.message : String(err)
      );
    } finally {
      setTaskManagerBusy(false);
    }
  }, [pushToast]);

  if (!stats) {
    return (
      <div className="rm-shell h-screen w-screen bg-[#09090b] text-zinc-300 flex flex-col overflow-hidden">
        <TitleBar
          windowStyle={windowStyle}
          isMaximized={isMaximized}
          onStartDrag={handleStartDrag}
          onMinimize={handleMinimizeWindow}
          onToggleMaximize={handleToggleMaximize}
          onClose={handleCloseWindow}
        />
        <div className="flex-1 flex items-center justify-center p-6">
          <div className="bg-[#111114] border border-zinc-800 rounded-md px-6 py-4 text-center max-w-sm">
            <div className="text-sm font-medium text-zinc-100">Запуск Rust Manager...</div>
            <div className="mt-1 text-xs font-mono text-zinc-500">
              {errorMsg ? errorMsg : 'Инициализация сбора системной телеметрии'}
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="rm-shell h-screen w-screen bg-[#09090b] text-zinc-100 flex flex-col overflow-hidden">
      <TitleBar
        windowStyle={windowStyle}
        isMaximized={isMaximized}
        onStartDrag={handleStartDrag}
        onMinimize={handleMinimizeWindow}
        onToggleMaximize={handleToggleMaximize}
        onClose={handleCloseWindow}
      />

      <div className="flex-1 min-h-0 min-w-0 flex overflow-hidden">
        <Sidebar
          activeTab={activeTab}
          onSelectTab={setActiveTab}
          processCount={stats.processCount}
          cpuTotal={stats.cpuTotal}
          networkConnCount={network ? network.sockets.length : stats.networkConnCount}
          threatCount={stats.threatCount}
          warningCount={stats.warningCount}
          isPaused={isPaused}
          onTogglePause={() => setIsPaused((p) => !p)}
          refreshMs={refreshMs}
          onChangeRefreshMs={setRefreshMs}
          onOpenSettings={handleOpenSettings}
          isDefaultTaskManager={Boolean(taskManagerStatus?.isDefault)}
        />

        <main className="@container flex-1 min-w-0 min-h-0 h-full flex flex-col bg-[#09090b] overflow-hidden">
        {activeTab === 'processes' && (
          <ProcessesView
            stats={stats}
            history={history}
            iconMap={iconMap}
            selectedPid={selectedPid}
            onSelectProcess={handleInspectProcess}
            onContextMenuProcess={handleContextMenuProcess}
            onKillProcess={handleKillProcess}
            onJumpToSecurity={() => setActiveTab('security')}
          />
        )}

        {activeTab === 'performance' && (
          <PerformanceView stats={stats} history={history} />
        )}

        {activeTab === 'disk' && (
          <DiskView
            stats={stats}
            history={history}
            snapshot={disk}
            scanResult={diskScan}
            iconMap={iconMap}
            loading={diskLoading}
            scanning={diskScanning}
            onRefresh={() => void fetchDisk()}
            onScanPath={(path) => void handleScanDiskPath(path)}
            onPickFolder={handlePickDiskFolder}
            onOpenLocation={(path) => void handleOpenPath(path)}
            onInspectProcess={handleInspectProcess}
          />
        )}

        {activeTab === 'network' && (
          <NetworkView
            snapshot={network}
            history={networkHistory}
            diagnostics={networkDiag}
            diagLoading={networkDiagLoading}
            processes={stats.processes}
            iconMap={iconMap}
            loading={networkLoading}
            onRefresh={() => {
              void fetchNetwork(true);
              void fetchNetworkDiagnostics(true, true);
            }}
            onRunDiagnostics={() => void fetchNetworkDiagnostics(true, true)}
            onInspectProcess={handleInspectProcess}
            onKillProcess={handleKillProcess}
            onCopyText={handleCopyText}
          />
        )}

        {activeTab === 'gpu' && (
          <GpuView
            snapshot={gpu}
            history={gpuHistory}
            processes={stats.processes}
            iconMap={iconMap}
            loading={gpuLoading}
            onRefresh={() => void fetchGpu(true)}
            onInspectProcess={handleInspectProcess}
            onKillProcess={handleKillProcess}
          />
        )}

        {activeTab === 'security' && (
          <SecurityView
            stats={stats}
            iconMap={iconMap}
            isTauri={isTauri}
            canRestoreDemo={hasKilledDemoThreats()}
            onKillProcess={handleKillProcess}
            onKillProcessTree={handleKillProcessTree}
            onOpenLocation={handleOpenLocation}
            onInspectProcess={handleInspectProcess}
            onRestoreDemo={handleRestoreDemo}
            onRescan={handleRescan}
            onExportReport={handleExportReport}
          />
        )}

        {activeTab === 'startup' && (
          <StartupView
            entries={persistence}
            iconMap={iconMap}
            loading={persistenceLoading}
            onRefresh={() => void loadPersistence()}
            onToggleEnabled={handleToggleStartup}
            onAddTask={handleAddStartupTask}
            onPickExecutable={handlePickExecutable}
            onDelete={handleDeletePersistence}
            onOpenLocation={(path) => void handleOpenPath(path)}
            onOpenProperties={(path) => void handleOpenProperties(path)}
            onCopyText={handleCopyText}
          />
        )}
        </main>

        <ProcessInspector
          process={selectedProcess}
          iconUrl={selectedProcess?.exePath ? iconMap[selectedProcess.exePath] : null}
          cpuHistory={selectedCpuHistory}
          onClose={() => setSelectedPid(null)}
          onKillProcess={handleKillProcess}
          onKillProcessTree={handleKillProcessTree}
          onOpenLocation={handleOpenLocation}
          onCopyPath={handleCopyPath}
        />
      </div>

      <ProcessContextMenu
        process={contextMenuProcess}
        position={contextMenu ? { x: contextMenu.x, y: contextMenu.y } : null}
        onClose={() => setContextMenu(null)}
        onInspect={handleInspectProcess}
        onOpenLocation={handleOpenLocation}
        onCopyText={handleCopyText}
        onKillProcess={handleKillProcess}
        onKillProcessTree={handleKillProcessTree}
      />

      <SettingsModal
        open={settingsOpen}
        isTauri={isTauri}
        isElevated={stats.isElevated}
        windowStyle={windowStyle}
        glassBlur={glassBlur}
        refreshMs={refreshMs}
        status={taskManagerStatus}
        loading={taskManagerLoading}
        busy={taskManagerBusy}
        notificationSettings={notificationSettings}
        monitors={monitors}
        monitorsLoading={monitorsLoading}
        onClose={() => setSettingsOpen(false)}
        onChangeWindowStyle={setWindowStyle}
        onChangeGlassBlur={setGlassBlur}
        onChangeRefreshMs={setRefreshMs}
        onRefreshStatus={() => void refreshTaskManagerStatus()}
        onSetDefault={() => void handleSetDefaultTaskManager()}
        onRestoreDefault={() => void handleRestoreDefaultTaskManager()}
        onChangeNotificationSettings={setNotificationSettings}
        onRefreshMonitors={() => void refreshMonitors()}
        onTestNotification={(kind) => void handleTestNotification(kind)}
      />

      <ToastStack toasts={toasts} onDismiss={dismissToast} />

      {!isTauri && webOverlayToasts.length > 0 && (
        <div className="fixed bottom-4 right-4 z-[60] w-[404px] max-w-[calc(100vw-2rem)]">
          <ToastCardList
            items={webOverlayToasts}
            windowStyle={windowStyle}
            isWebPreview
            onDismiss={(id) =>
              setWebOverlayToasts((prev) => prev.filter((item) => item.id !== id))
            }
            onOpenTab={(tab, id) => {
              setWebOverlayToasts((prev) => prev.filter((item) => item.id !== id));
              if (tab) {
                setActiveTab(tab);
              }
            }}
          />
        </div>
      )}
    </div>
  );
}
