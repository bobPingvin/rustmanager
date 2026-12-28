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
  StartupTaskInput,
  SystemStats,
  TaskManagerStatus,
  ToastOverlaySnapshot,
  WindowStyle,
} from '../types/system';
import { simulator } from './simulator';

interface TauriInternals {
  invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
}

declare global {
  interface Window {
    __TAURI_INTERNALS__?: TauriInternals;
  }
}

export function isTauriRuntime(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.__TAURI_INTERNALS__?.invoke === 'function'
  );
}

async function tauriInvoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (!window.__TAURI_INTERNALS__?.invoke) {
    throw new Error('Tauri IPC не обнаружен');
  }
  return window.__TAURI_INTERNALS__.invoke<T>(cmd, args);
}

export async function getSystemStats(): Promise<SystemStats> {
  if (isTauriRuntime()) {
    return tauriInvoke<SystemStats>('get_system_stats');
  }
  return simulator.sample();
}

export async function killProcessByPid(pid: number): Promise<{ ok: boolean; message: string }> {
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('kill_process', { pid });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return simulator.killProcess(pid);
}

export async function killProcessTreeByPid(pid: number): Promise<{ ok: boolean; message: string }> {
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('kill_process_tree', { pid });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return simulator.killProcessTree(pid);
}

export async function openFileLocation(path: string): Promise<{ ok: boolean; message: string }> {
  if (!path) {
    return { ok: false, message: 'Путь к исполняемому файлу недоступен' };
  }
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('open_file_location', { path });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return {
    ok: true,
    message: `В desktop-версии откроется системный файловый менеджер для папки: "${path}"`,
  };
}

export async function getPersistenceEntries(): Promise<PersistenceEntry[]> {
  if (isTauriRuntime()) {
    return tauriInvoke<PersistenceEntry[]>('get_persistence_entries');
  }
  return simulator.getPersistenceEntries();
}

export async function deletePersistenceEntry(id: string): Promise<{ ok: boolean; message: string }> {
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('delete_persistence_entry', { id });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return simulator.deletePersistenceEntry(id);
}

export async function setStartupEnabled(
  id: string,
  enabled: boolean
): Promise<{ ok: boolean; message: string }> {
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('set_startup_enabled', { id, enabled });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return simulator.setStartupEnabled(id, enabled);
}

export async function addStartupEntry(
  input: StartupTaskInput
): Promise<{ ok: boolean; message: string }> {
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('add_startup_entry', {
        name: input.name,
        exePath: input.exePath,
        args: input.args,
        scope: input.scope,
        runOnce: input.runOnce,
      });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return simulator.addStartupEntry(input);
}

export async function openFileProperties(
  path: string
): Promise<{ ok: boolean; message: string }> {
  if (!path) {
    return { ok: false, message: 'Путь к файлу недоступен' };
  }
  if (isTauriRuntime()) {
    try {
      const message = await tauriInvoke<string>('open_file_properties', { path });
      return { ok: true, message };
    } catch (err) {
      return { ok: false, message: String(err) };
    }
  }
  return {
    ok: true,
    message: `В desktop-версии откроется системное окно свойств Windows для: "${path}"`,
  };
}

export function getSeededHistory(count = 60): SystemStats[] {
  if (isTauriRuntime()) {
    return [];
  }
  return simulator.getInitialHistory(count);
}

export function restoreDemoProcesses(): void {
  if (!isTauriRuntime()) {
    simulator.resetProcesses();
    simulator.resetPersistence();
  }
}

export function hasKilledDemoThreats(): boolean {
  if (isTauriRuntime()) return false;
  return simulator.hasKilledThreats();
}

export async function setWindowStyle(style: WindowStyle): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('set_window_style', { style });
    } catch {
      // Игнорируем на неподдерживаемых ОС
    }
  }
}

export const DEFAULT_GLASS_BLUR = 14;

export function applyGlassBlurVars(blur: number): number {
  const clamped = Math.round(Math.max(0, Math.min(32, Number.isFinite(blur) ? blur : DEFAULT_GLASS_BLUR)));
  if (typeof document !== 'undefined') {
    const root = document.documentElement;
    const frost = clamped / 32;
    const inspectorBlur = Math.round(clamped * 1.15);
    const sat = Math.round(110 + frost * 85);
    root.style.setProperty('--rm-glass-blur', `${clamped}px`);
    root.style.setProperty('--rm-glass-inspector-blur', `${inspectorBlur}px`);
    root.style.setProperty('--rm-glass-sat', `${sat}%`);
    root.style.setProperty('--rm-glass-frost', frost.toFixed(4));
  }
  return clamped;
}

export async function setGlassBlur(blur: number): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('set_glass_blur', { blur: Math.round(Math.max(0, Math.min(32, blur))) });
    } catch {
      // Игнорируем, если бэкенд ещё не готов
    }
  }
}

export async function getNetworkSnapshot(): Promise<NetworkSnapshot> {
  if (isTauriRuntime()) {
    return tauriInvoke<NetworkSnapshot>('get_network_snapshot');
  }
  return simulator.sampleNetwork();
}

export function getSeededNetworkHistory(count = 60): NetworkHistoryPoint[] {
  if (isTauriRuntime()) return [];
  return simulator.getInitialNetworkHistory(count);
}

export async function getNetworkDiagnostics(
  includeEventLog = false
): Promise<NetworkDiagnostics> {
  if (isTauriRuntime()) {
    return tauriInvoke<NetworkDiagnostics>('get_network_diagnostics', {
      includeEventLog,
    });
  }
  return simulator.sampleNetworkDiagnostics();
}

export async function getGpuStats(): Promise<GpuSnapshot> {
  if (isTauriRuntime()) {
    return tauriInvoke<GpuSnapshot>('get_gpu_stats');
  }
  return simulator.sampleGpu();
}

export function getSeededGpuHistory(count = 60): GpuHistoryPoint[] {
  if (isTauriRuntime()) return [];
  return simulator.getInitialGpuHistory(count);
}

export async function getDiskStats(): Promise<DiskSnapshot> {
  if (isTauriRuntime()) {
    return tauriInvoke<DiskSnapshot>('get_disk_stats');
  }
  return simulator.sampleDisk();
}

export async function scanDirectoryUsage(path: string): Promise<DiskScanResult> {
  if (isTauriRuntime()) {
    return tauriInvoke<DiskScanResult>('scan_directory_usage', { path });
  }
  await new Promise((r) => window.setTimeout(r, 180));
  return simulator.scanDirectory(path);
}

export async function pickFolder(initialPath?: string): Promise<string | null> {
  if (isTauriRuntime()) {
    return tauriInvoke<string | null>('pick_folder', {
      initialPath: initialPath ?? null,
    });
  }
  return null;
}

export async function pickExecutable(initialPath?: string): Promise<string | null> {
  if (isTauriRuntime()) {
    return tauriInvoke<string | null>('pick_executable', {
      initialPath: initialPath ?? null,
    });
  }
  return null;
}

export async function getProcessIcons(
  paths: string[]
): Promise<Record<string, string | null>> {
  if (paths.length === 0) return {};
  if (isTauriRuntime()) {
    try {
      return await tauriInvoke<Record<string, string | null>>('get_process_icons', { paths });
    } catch {
      return {};
    }
  }
  return {};
}

const DEMO_DEFAULT_TASKMGR_KEY = 'rm-demo-default-taskmgr';
const DEMO_EXE_PATH = 'C:\\Program Files\\Rust Manager\\rust-manager.exe';

function getDemoTaskManagerStatus(): TaskManagerStatus {
  let isDefault = false;
  try {
    isDefault = window.localStorage.getItem(DEMO_DEFAULT_TASKMGR_KEY) === '1';
  } catch {
    isDefault = false;
  }
  return {
    supported: true,
    isDefault,
    currentDebugger: isDefault ? `"${DEMO_EXE_PATH}"` : null,
    currentExePath: DEMO_EXE_PATH,
  };
}

export async function getTaskManagerStatus(): Promise<TaskManagerStatus> {
  if (isTauriRuntime()) {
    return tauriInvoke<TaskManagerStatus>('get_task_manager_status');
  }
  return getDemoTaskManagerStatus();
}

export async function setAsDefaultTaskManager(): Promise<TaskManagerStatus> {
  if (isTauriRuntime()) {
    return tauriInvoke<TaskManagerStatus>('set_default_task_manager');
  }
  try {
    window.localStorage.setItem(DEMO_DEFAULT_TASKMGR_KEY, '1');
  } catch {
    // ignore storage errors
  }
  return getDemoTaskManagerStatus();
}

export async function restoreDefaultTaskManager(): Promise<TaskManagerStatus> {
  if (isTauriRuntime()) {
    return tauriInvoke<TaskManagerStatus>('restore_default_task_manager');
  }
  try {
    window.localStorage.removeItem(DEMO_DEFAULT_TASKMGR_KEY);
  } catch {
    // ignore storage errors
  }
  return getDemoTaskManagerStatus();
}

export async function getAvailableMonitors(): Promise<MonitorOption[]> {
  if (isTauriRuntime()) {
    try {
      return await tauriInvoke<MonitorOption[]>('get_available_monitors');
    } catch {
      return [];
    }
  }
  return [
    {
      name: '\\\\.\\DISPLAY1',
      label: 'Экран 1 · 1920×1080 (Основной)',
      width: 1920,
      height: 1080,
      isPrimary: true,
    },
    {
      name: '\\\\.\\DISPLAY2',
      label: 'Экран 2 · 2560×1440',
      width: 2560,
      height: 1440,
      isPrimary: false,
    },
  ];
}

export async function updateNotificationSettings(
  settings: NotificationSettings
): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('update_notification_settings', { settings });
    } catch {
      // ignore if backend not ready
    }
  }
}

export async function sendTestNotification(
  kind: 'outage' | 'recovery' | 'info' = 'info'
): Promise<void> {
  if (isTauriRuntime()) {
    await tauriInvoke<void>('send_test_notification', { kind });
    return;
  }
  const sample: NativeNotificationItem =
    kind === 'outage'
      ? {
          id: Date.now(),
          kind: 'danger',
          category: 'Сеть',
          title: 'Пропал интернет: Роутер не отвечает',
          detail: 'Проверка: локальный шлюз 192.168.1.1 перестал отвечать (пример уведомления)',
          targetTab: 'network',
          createdAtMs: Date.now(),
          durationMs: 7000,
        }
      : kind === 'recovery'
        ? {
            id: Date.now(),
            kind: 'success',
            category: 'Сеть',
            title: 'Интернет восстановлен',
            detail: 'Соединение снова стабильно · простой 34 сек (пример уведомления)',
            targetTab: 'network',
            createdAtMs: Date.now(),
            durationMs: 7000,
          }
        : {
            id: Date.now(),
            kind: 'info',
            category: 'Уведомления',
            title: 'Уведомления Rust Manager настроены',
            detail: 'Отображается поверх всех окон на выбранном экране в стиле приложения.',
            targetTab: 'network',
            createdAtMs: Date.now(),
            durationMs: 7000,
          };
  window.dispatchEvent(new CustomEvent('rm-web-toast', { detail: sample }));
}

export async function getToastOverlay(): Promise<ToastOverlaySnapshot> {
  if (isTauriRuntime()) {
    return tauriInvoke<ToastOverlaySnapshot>('get_toast_overlay');
  }
  return { windowStyle: 'obsidian', glassBlur: DEFAULT_GLASS_BLUR, items: [] };
}

export async function dismissToastNotification(id: number): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('dismiss_toast_notification', { id });
    } catch {
      // ignore
    }
  }
}

export async function openMainFromToast(
  tab: ActiveTab | null,
  dismissId: number | null
): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('open_main_from_toast', { tab, dismissId });
    } catch {
      // ignore
    }
  }
}

export async function startWindowDragging(): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('window_start_dragging');
    } catch {
      // ignore
    }
  }
}

export async function minimizeWindow(): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('window_minimize');
    } catch {
      // ignore
    }
  }
}

export async function toggleMaximizeWindow(): Promise<boolean> {
  if (isTauriRuntime()) {
    try {
      return await tauriInvoke<boolean>('window_toggle_maximize');
    } catch {
      return false;
    }
  }
  return false;
}

export async function isWindowMaximized(): Promise<boolean> {
  if (isTauriRuntime()) {
    try {
      return await tauriInvoke<boolean>('window_is_maximized');
    } catch {
      return false;
    }
  }
  return false;
}

export async function hideWindowToTray(): Promise<void> {
  if (isTauriRuntime()) {
    try {
      await tauriInvoke<void>('window_hide_to_tray');
    } catch {
      // ignore
    }
  }
}

