mod analyzer;
mod disk_probe;
mod gpu_probe;
mod icon_probe;
mod models;
mod net_diag;
mod notify;
mod win_probe;

use analyzer::{analyze_persistence, analyze_static, combine_threat_signals, StaticAnalysis, CRITICAL_SYSTEM_NAMES};
use disk_probe::{
    collect_disk_snapshot, pick_executable as run_pick_executable,
    pick_folder as run_pick_folder, scan_directory_usage as run_directory_scan,
};
use gpu_probe::collect_gpu_snapshot;
use icon_probe::extract_icon_data_url;
use models::{
    DiskScanResult, DiskSnapshot, GpuSnapshot, MonitorOption, NetworkDiagnostics,
    NetworkInterfaceStat, NetworkSnapshot, NetworkSocket, NotificationSettings, PersistenceEntry,
    ProcessInfo, ProcessNetworkSummary, SignatureStatus, SystemStats, TaskManagerStatus,
    ThreatLevel, ToastOverlaySnapshot,
};
use net_diag::{collect_network_diagnostics, NetworkDiagState};
use notify::NotificationCenter;
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(not(target_os = "windows"))]
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System, UpdateKind};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, State, WindowEvent};
use win_probe::{
    add_startup_entry_raw, delete_persistence_raw, get_all_sockets_raw,
    get_task_manager_status_raw, get_tcp_connections_by_pid, get_thread_counts,
    get_visible_window_pids, is_elevated, restore_default_task_manager_raw, scan_persistence_raw,
    set_default_task_manager_raw, set_startup_enabled_raw, verify_authenticode_native,
    CachedSignature,
};

struct CachedStaticKey {
    exe_path: String,
    cmd_line: String,
    analysis: StaticAnalysis,
}

/// Общее состояние системы с кэшированием статического анализа, иконок и подписей Authenticode.
/// Все тяжёлые опросы выполняются в пуле `spawn_blocking`, не блокируя перетаскивание окна.
pub struct AppState {
    sys: Arc<Mutex<System>>,
    networks: Arc<Mutex<Networks>>,
    last_refresh: Arc<Mutex<Instant>>,
    last_net_refresh: Arc<Mutex<Instant>>,
    sig_cache: Arc<Mutex<HashMap<String, CachedSignature>>>,
    sig_queue: Arc<Mutex<VecDeque<String>>>,
    sig_queued: Arc<Mutex<HashSet<String>>>,
    static_cache: Arc<Mutex<HashMap<u32, CachedStaticKey>>>,
    icon_cache: Arc<Mutex<HashMap<String, Option<String>>>>,
    net_diag: Arc<Mutex<NetworkDiagState>>,
    notify_center: Arc<Mutex<NotificationCenter>>,
    os_name: String,
    host_name: String,
    is_elevated: bool,
    self_pid: u32,
}

fn format_publisher(exe_path: &str, sig: SignatureStatus, threat: ThreatLevel) -> String {
    match sig {
        SignatureStatus::Valid => {
            if exe_path.to_lowercase().starts_with("c:\\windows\\") {
                "Microsoft Windows (проверено)".to_string()
            } else {
                "Проверенная подпись".to_string()
            }
        }
        SignatureStatus::Invalid => "Подпись недействительна!".to_string(),
        SignatureStatus::Unsigned => "Не подписан".to_string(),
        SignatureStatus::Unknown => {
            if exe_path.is_empty() {
                "Ограниченный доступ".to_string()
            } else if matches!(threat, ThreatLevel::Danger) {
                "Неизвестно".to_string()
            } else {
                "Проверка...".to_string()
            }
        }
    }
}

fn spawn_signature_worker(
    sig_cache: Arc<Mutex<HashMap<String, CachedSignature>>>,
    sig_queue: Arc<Mutex<VecDeque<String>>>,
    sig_queued: Arc<Mutex<HashSet<String>>>,
) {
    std::thread::Builder::new()
        .name("rm-sig-worker".to_string())
        .spawn(move || loop {
            let next_path = sig_queue.lock().ok().and_then(|mut q| q.pop_front());
            let Some(path) = next_path else {
                std::thread::sleep(Duration::from_millis(450));
                continue;
            };

            let fp = std::fs::metadata(&path).ok().map(|m| {
                let modified = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (m.len(), modified)
            });

            if let Some((size, mtime)) = fp {
                let already_valid = sig_cache
                    .lock()
                    .ok()
                    .and_then(|c| c.get(&path).cloned())
                    .map(|c| c.file_size == size && c.modified_sec == mtime)
                    .unwrap_or(false);

                if !already_valid {
                    // WinVerifyTrust выполняется полностью вне блокировок и вне UI-потока
                    let status = verify_authenticode_native(&path);
                    if let Ok(mut cache) = sig_cache.lock() {
                        cache.insert(
                            path.clone(),
                            CachedSignature {
                                file_size: size,
                                modified_sec: mtime,
                                status,
                            },
                        );
                    }
                }
            } else if let Ok(mut cache) = sig_cache.lock() {
                cache.insert(
                    path.clone(),
                    CachedSignature {
                        file_size: 0,
                        modified_sec: 0,
                        status: SignatureStatus::Unknown,
                    },
                );
            }

            if let Ok(mut queued) = sig_queued.lock() {
                queued.remove(&path);
            }

            std::thread::sleep(Duration::from_millis(25));
        })
        .ok();
}

#[tauri::command]
async fn get_system_stats(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<SystemStats, String> {
    let sys_arc = Arc::clone(&state.sys);
    let last_refresh_arc = Arc::clone(&state.last_refresh);
    let sig_cache_arc = Arc::clone(&state.sig_cache);
    let sig_queue_arc = Arc::clone(&state.sig_queue);
    let sig_queued_arc = Arc::clone(&state.sig_queued);
    let static_cache_arc = Arc::clone(&state.static_cache);
    let notify_arc = Arc::clone(&state.notify_center);
    let os_name = state.os_name.clone();
    let host_name = state.host_name.clone();
    let elevated = state.is_elevated;
    let self_pid = state.self_pid;

    tauri::async_runtime::spawn_blocking(move || {
        let mut sys = sys_arc
            .lock()
            .map_err(|_| "Не удалось получить блокировку состояния системы".to_string())?;

        let dt_sec = {
            let mut last_refresh = last_refresh_arc
                .lock()
                .map_err(|_| "Не удалось получить блокировку таймера".to_string())?;
            let now = Instant::now();
            let dt = now.duration_since(*last_refresh).as_secs_f64().clamp(0.15, 60.0);
            *last_refresh = now;
            dt
        };

        sys.refresh_cpu_all();
        sys.refresh_memory();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_user(UpdateKind::OnlyIfNotSet),
        );

        let thread_counts = get_thread_counts();
        let tcp_by_pid = get_tcp_connections_by_pid();
        let visible_window_pids = get_visible_window_pids();

        // Снимок кэша подписей без долгих блокировок: НИКАКИХ вызовов WinVerifyTrust/fs::metadata на тике
        let sig_snapshot: HashMap<String, SignatureStatus> = sig_cache_arc
            .lock()
            .map(|c| c.iter().map(|(k, v)| (k.clone(), v.status)).collect())
            .unwrap_or_default();

        let mut static_cache = static_cache_arc
            .lock()
            .map_err(|_| "Не удалось получить блокировку кэша анализа".to_string())?;

        let cpu_total = sys.global_cpu_usage();
        let cpu_cores: Vec<f32> = sys.cpus().iter().map(|c| c.cpu_usage()).collect();
        let cpu_brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().to_string())
            .unwrap_or_else(|| "Unknown CPU".to_string());
        let cpu_freq_mhz = sys.cpus().first().map(|c| c.frequency()).unwrap_or(0);

        let bytes_to_gb = |b: u64| (b as f64) / (1024.0 * 1024.0 * 1024.0);
        let ram_total_gb = bytes_to_gb(sys.total_memory());
        let ram_used_gb = bytes_to_gb(sys.used_memory());
        let ram_cached_gb = bytes_to_gb(sys.available_memory().saturating_sub(sys.free_memory()));
        let ram_percent = if ram_total_gb > 0.0 {
            ((ram_used_gb / ram_total_gb) * 100.0) as f32
        } else {
            0.0
        };

        let swap_total_gb = bytes_to_gb(sys.total_swap());
        let swap_used_gb = bytes_to_gb(sys.used_swap());

        let logical_core_count = cpu_cores.len().max(1) as f32;
        let proc_len = sys.processes().len();
        let mut total_disk_read: f64 = 0.0;
        let mut total_disk_write: f64 = 0.0;
        let mut threat_count = 0usize;
        let mut warning_count = 0usize;
        let mut network_conn_count = 0usize;
        let mut self_cpu_usage: f32 = 0.0;
        let mut self_memory_mb: f64 = 0.0;

        let mut child_counts: HashMap<u32, u32> = HashMap::with_capacity(proc_len);
        for proc_info in sys.processes().values() {
            if let Some(ppid) = proc_info.parent() {
                *child_counts.entry(ppid.as_u32()).or_insert(0) += 1;
            }
        }

        let mut alive_pids: HashSet<u32> = HashSet::with_capacity(proc_len);
        let mut processes: Vec<ProcessInfo> = Vec::with_capacity(proc_len);
        let mut pending_sigs: Vec<String> = Vec::with_capacity(12);

        for (pid, proc_info) in sys.processes() {
            let pid_u32 = pid.as_u32();
            alive_pids.insert(pid_u32);

            let name = proc_info.name().to_string_lossy().to_string();
            let exe_path = proc_info
                .exe()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let cmd_line = proc_info
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");

            let cpu_usage = (proc_info.cpu_usage() / logical_core_count).clamp(0.0, 100.0);
            let memory_mb = (proc_info.memory() as f64) / (1024.0 * 1024.0);

            if pid_u32 == self_pid {
                self_cpu_usage = cpu_usage;
                self_memory_mb = memory_mb;
            }

            let disk = proc_info.disk_usage();
            let disk_read_mb_s = (disk.read_bytes as f64) / dt_sec / (1024.0 * 1024.0);
            let disk_write_mb_s = (disk.written_bytes as f64) / dt_sec / (1024.0 * 1024.0);
            total_disk_read += disk_read_mb_s;
            total_disk_write += disk_write_mb_s;

            let tcp_connections = tcp_by_pid.get(&pid_u32).cloned().unwrap_or_default();
            network_conn_count += tcp_connections.len();

            let needs_recompute = match static_cache.get(&pid_u32) {
                Some(c) => c.exe_path != exe_path || c.cmd_line != cmd_line,
                None => true,
            };
            if needs_recompute {
                let analysis = analyze_static(&name, &exe_path, &cmd_line);
                static_cache.insert(
                    pid_u32,
                    CachedStaticKey {
                        exe_path: exe_path.clone(),
                        cmd_line: cmd_line.clone(),
                        analysis,
                    },
                );
            }

            let sig_status = if let Some(&cached_sig) = sig_snapshot.get(&exe_path) {
                cached_sig
            } else {
                if !exe_path.is_empty() && pending_sigs.len() < 12 {
                    pending_sigs.push(exe_path.clone());
                }
                SignatureStatus::Unknown
            };

            let (threat_level, threat_score, threat_reasons) = if pid_u32 == self_pid {
                (ThreatLevel::Safe, 0, Vec::new())
            } else if let Some(cached) = static_cache.get(&pid_u32) {
                combine_threat_signals(&cached.analysis, cpu_usage, sig_status, &tcp_connections)
            } else {
                (ThreatLevel::Safe, 0, Vec::new())
            };

            match threat_level {
                ThreatLevel::Danger => threat_count += 1,
                ThreatLevel::Warning => warning_count += 1,
                ThreatLevel::Safe => {}
            }

            let lower_name = name.to_lowercase();
            let is_system_critical = CRITICAL_SYSTEM_NAMES.contains(&lower_name.as_str());
            let threads = thread_counts.get(&pid_u32).copied().unwrap_or(1);
            let child_count = child_counts.get(&pid_u32).copied().unwrap_or(0);
            let matched_flags = static_cache
                .get(&pid_u32)
                .map(|c| c.analysis.matched_flags.clone())
                .unwrap_or_default();

            processes.push(ProcessInfo {
                pid: pid_u32,
                parent_pid: proc_info.parent().map(|p| p.as_u32()),
                name,
                publisher: format_publisher(&exe_path, sig_status, threat_level),
                exe_path,
                cmd_line,
                cpu_usage,
                memory_mb,
                disk_read_mb_s,
                disk_write_mb_s,
                status: format!("{:?}", proc_info.status()),
                user: proc_info
                    .user_id()
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| "—".to_string()),
                threads,
                uptime_sec: proc_info.run_time(),
                is_system_critical,
                threat_level,
                threat_score,
                threat_reasons,
                matched_flags,
                signature_status: sig_status,
                tcp_connections,
                child_count,
                has_visible_window: visible_window_pids.contains(&pid_u32),
            });
        }

        // O(N) очистка кэша завершившихся процессов
        static_cache.retain(|pid, _| alive_pids.contains(pid));
        drop(static_cache);
        drop(sys);

        if !pending_sigs.is_empty() {
            if let (Ok(mut queue), Ok(mut queued)) = (sig_queue_arc.lock(), sig_queued_arc.lock()) {
                for p in pending_sigs {
                    if queue.len() < 128 && queued.insert(p.clone()) {
                        queue.push_back(p);
                    }
                }
            }
        }

        notify::evaluate_system_alerts(
            &app,
            &notify_arc,
            &processes,
            cpu_total,
            ram_percent,
            self_pid,
        );

        let process_count = processes.len();
        let thread_count = processes.iter().map(|p| p.threads).sum::<u32>();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        Ok(SystemStats {
            timestamp,
            cpu_total,
            cpu_cores,
            cpu_brand,
            cpu_freq_mhz,
            ram_used_gb,
            ram_total_gb,
            ram_cached_gb,
            ram_percent,
            swap_used_gb,
            swap_total_gb,
            disk_read_mb_s: total_disk_read,
            disk_write_mb_s: total_disk_write,
            uptime_sec: System::uptime(),
            process_count,
            thread_count,
            threat_count,
            warning_count,
            network_conn_count,
            os_name,
            host_name,
            is_elevated: elevated,
            self_cpu_usage,
            self_memory_mb,
            processes,
        })
    })
    .await
    .map_err(|e| format!("Ошибка фонового сбора телеметрии: {}", e))?
}

#[tauri::command]
async fn kill_process(state: State<'_, AppState>, pid: u32) -> Result<String, String> {
    let sys_arc = Arc::clone(&state.sys);
    tauri::async_runtime::spawn_blocking(move || {
        let sys = sys_arc
            .lock()
            .map_err(|_| "Не удалось получить блокировку состояния системы".to_string())?;

        let target_pid = Pid::from_u32(pid);
        if let Some(process) = sys.process(target_pid) {
            let name = process.name().to_string_lossy().to_string();
            if process.kill() {
                Ok(format!("Процесс {} (PID {}) успешно завершён", name, pid))
            } else {
                Err(format!(
                    "Не удалось завершить {} (PID {}): недостаточно прав или защита процесса",
                    name, pid
                ))
            }
        } else {
            Err(format!("Процесс с PID {} не найден или уже завершён", pid))
        }
    })
    .await
    .map_err(|e| format!("Ошибка завершения процесса: {}", e))?
}

/// Рекурсивное завершение дерева процессов (убивает майнер вместе с дочерними watchdog-ами).
#[tauri::command]
async fn kill_process_tree(state: State<'_, AppState>, pid: u32) -> Result<String, String> {
    let sys_arc = Arc::clone(&state.sys);
    tauri::async_runtime::spawn_blocking(move || {
        let sys = sys_arc
            .lock()
            .map_err(|_| "Не удалось получить блокировку состояния системы".to_string())?;

        let mut to_kill: Vec<u32> = Vec::new();
        let mut stack: Vec<u32> = vec![pid];

        while let Some(curr) = stack.pop() {
            if to_kill.contains(&curr) {
                continue;
            }
            to_kill.push(curr);
            for (p_id, proc_info) in sys.processes() {
                if proc_info.parent().map(|p| p.as_u32()) == Some(curr) {
                    stack.push(p_id.as_u32());
                }
            }
        }

        to_kill.reverse();
        let mut killed = 0usize;
        let mut failed = 0usize;

        for target in to_kill {
            if let Some(process) = sys.process(Pid::from_u32(target)) {
                if process.kill() {
                    killed += 1;
                } else {
                    failed += 1;
                }
            }
        }

        if killed > 0 {
            Ok(format!(
                "Завершено процессов в дереве: {}{}",
                killed,
                if failed > 0 {
                    format!(" (ошибок доступа: {})", failed)
                } else {
                    String::new()
                }
            ))
        } else {
            Err(format!(
                "Не удалось завершить дерево PID {} (ошибок: {})",
                pid, failed
            ))
        }
    })
    .await
    .map_err(|e| format!("Ошибка завершения дерева: {}", e))?
}

#[tauri::command]
async fn open_file_location(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || open_file_location_blocking(&path))
        .await
        .map_err(|e| format!("Ошибка открытия расположения: {}", e))?
}

fn open_file_location_blocking(path: &str) -> Result<String, String> {
    let cleaned = path.trim().trim_matches('"');
    if cleaned.is_empty() {
        return Err("Путь к исполняемому файлу недоступен".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use std::path::Path;
        use std::ptr;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut std::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }

        const SW_SHOWNORMAL: i32 = 1;

        let raw_path = Path::new(cleaned);
        let target_dir = if raw_path.is_dir() {
            raw_path
        } else {
            raw_path.parent().unwrap_or(raw_path)
        };

        if !target_dir.exists() {
            return Err(format!("Папка не найдена: {}", target_dir.display()));
        }

        let target_str = target_dir.to_string_lossy().to_string();
        let wide_dir: Vec<u16> = OsStr::new(&target_str)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // Передаём NULL в lpOperation, чтобы Windows выполнила глагол по умолчанию
        // для директории (уважая RustyFiles, Files, Directory Opus и другие менеджеры).
        let mut res = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                ptr::null(),
                wide_dir.as_ptr(),
                ptr::null(),
                ptr::null(),
                SW_SHOWNORMAL,
            )
        };

        // Запасной вариант: явно пробуем глагол "open", если у ассоциации не задан (Default).
        if res <= 32 {
            let wide_open: Vec<u16> = OsStr::new("open")
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            res = unsafe {
                ShellExecuteW(
                    ptr::null_mut(),
                    wide_open.as_ptr(),
                    wide_dir.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    SW_SHOWNORMAL,
                )
            };
        }

        if res <= 32 {
            return Err(format!(
                "Не удалось открыть системный файловый менеджер (код {})",
                res
            ));
        }

        return Ok(format!("Открыто в системном файловом менеджере: {}", target_str));
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .args(["-R", &path])
            .spawn()
            .map_err(|e| format!("Ошибка открытия Finder: {}", e))?;
        return Ok(format!("Открыто в Finder: {}", path));
    }

    #[cfg(target_os = "linux")]
    {
        let file_path = std::path::Path::new(&path);
        let dir = file_path.parent().unwrap_or_else(|| std::path::Path::new("/"));
        Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("Ошибка открытия файлового менеджера: {}", e))?;
        return Ok(format!("Открыта папка: {}", dir.display()));
    }
}

#[tauri::command]
async fn open_file_properties(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || open_file_properties_blocking(&path))
        .await
        .map_err(|e| format!("Ошибка открытия свойств: {}", e))?
}

fn open_file_properties_blocking(path: &str) -> Result<String, String> {
    let cleaned = path.trim().trim_matches('"');
    if cleaned.is_empty() {
        return Err("Путь к файлу недоступен".to_string());
    }

    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::mem::{size_of, zeroed};
        use std::os::windows::ffi::OsStrExt;
        use std::path::Path;

        if !Path::new(cleaned).exists() {
            return Err(format!("Файл не найден: {}", cleaned));
        }

        #[repr(C)]
        struct ShellExecuteInfoW {
            cb_size: u32,
            f_mask: u32,
            hwnd: *mut std::ffi::c_void,
            lp_verb: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show: i32,
            h_inst_app: *mut std::ffi::c_void,
            lp_id_list: *mut std::ffi::c_void,
            lp_class: *const u16,
            hkey_class: *mut std::ffi::c_void,
            dw_hot_key: u32,
            h_icon_or_monitor: *mut std::ffi::c_void,
            h_process: *mut std::ffi::c_void,
        }

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
        }

        const SEE_MASK_INVOKEIDLIST: u32 = 0x0000_000C;
        const SW_SHOW: i32 = 5;

        let wide_verb: Vec<u16> = OsStr::new("properties")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let wide_file: Vec<u16> = OsStr::new(cleaned)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut info: ShellExecuteInfoW = unsafe { zeroed() };
        info.cb_size = size_of::<ShellExecuteInfoW>() as u32;
        info.f_mask = SEE_MASK_INVOKEIDLIST;
        info.lp_verb = wide_verb.as_ptr();
        info.lp_file = wide_file.as_ptr();
        info.n_show = SW_SHOW;

        let ok = unsafe { ShellExecuteExW(&mut info) };
        if ok == 0 {
            return Err(format!("Не удалось открыть свойства файла: {}", cleaned));
        }

        return Ok(format!("Открыты свойства: {}", cleaned));
    }

    #[cfg(not(target_os = "windows"))]
    {
        Err("Системное окно свойств файла поддерживается только на Windows".to_string())
    }
}

#[tauri::command]
async fn get_persistence_entries(state: State<'_, AppState>) -> Result<Vec<PersistenceEntry>, String> {
    let sig_cache_arc = Arc::clone(&state.sig_cache);
    tauri::async_runtime::spawn_blocking(move || {
        let mut sig_cache = sig_cache_arc
            .lock()
            .map_err(|_| "Не удалось получить блокировку кэша подписей".to_string())?;

        let mut entries = scan_persistence_raw(&mut sig_cache);
        drop(sig_cache);

        for entry in &mut entries {
            analyze_persistence(entry);
        }

        entries.sort_by_key(|e| (match e.threat_level {
            ThreatLevel::Danger => 0,
            ThreatLevel::Warning => 1,
            ThreatLevel::Safe => 2,
        }, !e.enabled));
        Ok(entries)
    })
    .await
    .map_err(|e| format!("Ошибка чтения автозагрузки: {}", e))?
}

#[tauri::command]
async fn delete_persistence_entry(id: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || delete_persistence_raw(&id))
        .await
        .map_err(|e| format!("Ошибка удаления записи автозагрузки: {}", e))?
}

#[tauri::command]
async fn set_startup_enabled(id: String, enabled: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || set_startup_enabled_raw(&id, enabled))
        .await
        .map_err(|e| format!("Ошибка изменения статуса автозагрузки: {}", e))?
}

#[tauri::command]
async fn add_startup_entry(
    name: String,
    exe_path: String,
    args: String,
    scope: String,
    run_once: bool,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        add_startup_entry_raw(&name, &exe_path, &args, &scope, run_once)
    })
    .await
    .map_err(|e| format!("Ошибка добавления задачи автозагрузки: {}", e))?
}

#[tauri::command]
async fn get_task_manager_status() -> Result<TaskManagerStatus, String> {
    tauri::async_runtime::spawn_blocking(get_task_manager_status_raw)
        .await
        .map_err(|e| format!("Ошибка проверки статуса системного диспетчера: {}", e))
}

#[tauri::command]
async fn set_default_task_manager() -> Result<TaskManagerStatus, String> {
    tauri::async_runtime::spawn_blocking(set_default_task_manager_raw)
        .await
        .map_err(|e| format!("Ошибка регистрации системного диспетчера: {}", e))?
}

#[tauri::command]
async fn restore_default_task_manager() -> Result<TaskManagerStatus, String> {
    tauri::async_runtime::spawn_blocking(restore_default_task_manager_raw)
        .await
        .map_err(|e| format!("Ошибка восстановления Taskmgr.exe: {}", e))?
}

#[tauri::command]
async fn set_window_style(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
    style: String,
) -> Result<(), String> {
    let mut current_blur: u32 = 14;
    if let Ok(mut guard) = state.notify_center.lock() {
        // Сохраняем выбранный стиль, чтобы уведомления поверх окон оформлялись в том же стиле
        let normalized = if style == "liquid-glass" || style == "hyper-glass" {
            "liquid-glass"
        } else {
            "obsidian"
        };
        guard.set_window_style(normalized.to_string());
        current_blur = guard.glass_blur();
    }

    #[cfg(target_os = "windows")]
    {
        let hwnd = window
            .hwnd()
            .map(|h| h.0 as isize)
            .map_err(|e| format!("Не удалось получить HWND окна: {}", e))?;

        if style == "liquid-glass" || style == "hyper-glass" {
            let _ = window_vibrancy::clear_acrylic(&window);
            let _ = window_vibrancy::clear_mica(&window);
            // Нативный GPU Liquid Glass на базе rf-glass (rustyfiles): захват фона позади окна,
            // пирамида размытия и оптическая рефракция линзы по краям через D3D11 + DirectComposition.
            if !rf_glass::attach(hwnd, true) {
                let alpha = (72 + current_blur.min(32) * 3) as u8;
                if window_vibrancy::apply_acrylic(&window, Some((18, 22, 30, alpha))).is_err() {
                    window_vibrancy::apply_mica(&window, Some(true))
                        .map_err(|e| format!("Не удалось применить эффект Liquid Glass: {}", e))?;
                }
            }
        } else {
            rf_glass::detach(hwnd);
            let _ = window_vibrancy::clear_acrylic(&window);
            let _ = window_vibrancy::clear_mica(&window);
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (window, style, current_blur);
    }

    if app.get_webview_window("toast").is_some() {
        let notify_arc = Arc::clone(&state.notify_center);
        let _ = tauri::async_runtime::spawn_blocking(move || {
            notify::sync_toast_overlay(&app, &notify_arc);
        })
        .await;
    }

    Ok(())
}

#[tauri::command]
async fn set_glass_blur(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    blur: u32,
) -> Result<(), String> {
    let clamped = blur.min(32);
    if let Ok(mut guard) = state.notify_center.lock() {
        guard.set_glass_blur(clamped);
    }

    if app.get_webview_window("toast").is_some() {
        let notify_arc = Arc::clone(&state.notify_center);
        let _ = tauri::async_runtime::spawn_blocking(move || {
            notify::sync_toast_overlay(&app, &notify_arc);
        })
        .await;
    }

    Ok(())
}

#[tauri::command]
async fn window_start_dragging(window: tauri::WebviewWindow) -> Result<(), String> {
    window
        .start_dragging()
        .map_err(|e| format!("Не удалось переместить окно: {}", e))
}

#[tauri::command]
async fn window_minimize(window: tauri::WebviewWindow) -> Result<(), String> {
    window
        .minimize()
        .map_err(|e| format!("Не удалось свернуть окно: {}", e))
}

#[tauri::command]
async fn window_toggle_maximize(window: tauri::WebviewWindow) -> Result<bool, String> {
    let currently_max = window.is_maximized().unwrap_or(false);
    if currently_max {
        window
            .unmaximize()
            .map_err(|e| format!("Не удалось восстановить размер окна: {}", e))?;
        Ok(false)
    } else {
        window
            .maximize()
            .map_err(|e| format!("Не удалось развернуть окно: {}", e))?;
        Ok(true)
    }
}

#[tauri::command]
async fn window_is_maximized(window: tauri::WebviewWindow) -> bool {
    window.is_maximized().unwrap_or(false)
}

#[tauri::command]
async fn window_hide_to_tray(window: tauri::WebviewWindow) -> Result<(), String> {
    window
        .hide()
        .map_err(|e| format!("Не удалось скрыть окно в трей: {}", e))
}

#[tauri::command]
async fn get_available_monitors(app: tauri::AppHandle) -> Vec<MonitorOption> {
    tauri::async_runtime::spawn_blocking(move || notify::list_monitors_info(&app))
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn update_notification_settings(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    settings: NotificationSettings,
) -> Result<(), String> {
    let should_sync = {
        let mut guard = state
            .notify_center
            .lock()
            .map_err(|_| "Не удалось обновить настройки уведомлений".to_string())?;
        guard.update_settings(settings)
    };
    if should_sync || app.get_webview_window("toast").is_some() {
        let notify_arc = Arc::clone(&state.notify_center);
        let _ = tauri::async_runtime::spawn_blocking(move || {
            notify::sync_toast_overlay(&app, &notify_arc);
        })
        .await;
    }
    Ok(())
}

#[tauri::command]
async fn send_test_notification(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    kind: Option<String>,
) -> Result<(), String> {
    {
        let mut guard = state
            .notify_center
            .lock()
            .map_err(|_| "Не удалось отправить тестовое уведомление".to_string())?;
        match kind.as_deref() {
            Some("outage") => {
                guard.push(
                    "danger",
                    "Сеть",
                    "Пропал интернет: Роутер не отвечает".to_string(),
                    "Проверка: локальный шлюз 192.168.1.1 перестал отвечать (пример уведомления)".to_string(),
                    Some("network"),
                );
            }
            Some("recovery") => {
                guard.push(
                    "success",
                    "Сеть",
                    "Интернет восстановлен".to_string(),
                    "Соединение снова стабильно · простой 34 сек (пример уведомления)".to_string(),
                    Some("network"),
                );
            }
            _ => {
                guard.push(
                    "info",
                    "Уведомления",
                    "Уведомления Rust Manager настроены".to_string(),
                    "Отображается поверх всех окон и игр на выбранном экране в стиле приложения.".to_string(),
                    Some("network"),
                );
            }
        }
    }
    // Создание и показ WebView2-окна обязательно выполняем асинхронно вне синхронного IPC,
    // иначе на Windows происходит взаимная блокировка цикла сообщений WebView2.
    let notify_arc = Arc::clone(&state.notify_center);
    tauri::async_runtime::spawn_blocking(move || {
        notify::sync_toast_overlay(&app, &notify_arc);
    })
    .await
    .map_err(|e| format!("Ошибка показа уведомления: {}", e))?;
    Ok(())
}

#[tauri::command]
async fn get_toast_overlay(state: State<'_, AppState>) -> Result<ToastOverlaySnapshot, String> {
    let mut guard = state
        .notify_center
        .lock()
        .map_err(|_| "Не удалось прочитать очередь уведомлений".to_string())?;
    Ok(guard.snapshot())
}

#[tauri::command]
async fn dismiss_toast_notification(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    id: u64,
) -> Result<(), String> {
    if let Ok(mut guard) = state.notify_center.lock() {
        guard.dismiss(id);
    }
    let notify_arc = Arc::clone(&state.notify_center);
    let _ = tauri::async_runtime::spawn_blocking(move || {
        notify::sync_toast_overlay(&app, &notify_arc);
    })
    .await;
    Ok(())
}

#[tauri::command]
async fn open_main_from_toast(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    tab: Option<String>,
    dismiss_id: Option<u64>,
) -> Result<(), String> {
    let notify_arc = Arc::clone(&state.notify_center);
    let _ = tauri::async_runtime::spawn_blocking(move || {
        if let Some(id) = dismiss_id {
            if let Ok(mut guard) = notify_arc.lock() {
                guard.dismiss(id);
            }
            notify::sync_toast_overlay(&app, &notify_arc);
        }
        show_and_navigate(&app, tab.as_deref());
    })
    .await;
    Ok(())
}

#[tauri::command]
async fn get_network_snapshot(state: State<'_, AppState>) -> Result<NetworkSnapshot, String> {
    let networks_arc = Arc::clone(&state.networks);
    let last_net_arc = Arc::clone(&state.last_net_refresh);
    let sys_arc = Arc::clone(&state.sys);

    tauri::async_runtime::spawn_blocking(move || {
        let (interfaces, total_rx_kb_s, total_tx_kb_s, total_rx_mb, total_tx_mb) = {
            let mut networks = networks_arc
                .lock()
                .map_err(|_| "Не удалось получить блокировку сетевых адаптеров".to_string())?;
            let dt_sec = {
                let mut last_net = last_net_arc
                    .lock()
                    .map_err(|_| "Не удалось получить блокировку таймера сети".to_string())?;
                let now = Instant::now();
                let dt = now.duration_since(*last_net).as_secs_f64().clamp(0.15, 60.0);
                *last_net = now;
                dt
            };

            networks.refresh(true);

            let mut list = Vec::new();
            let mut sum_rx_kb = 0.0;
            let mut sum_tx_kb = 0.0;
            let mut sum_rx_mb = 0.0;
            let mut sum_tx_mb = 0.0;

            for (name, data) in networks.iter() {
                let rx_kb_s = (data.received() as f64) / dt_sec / 1024.0;
                let tx_kb_s = (data.transmitted() as f64) / dt_sec / 1024.0;
                let rx_mb = (data.total_received() as f64) / (1024.0 * 1024.0);
                let tx_mb = (data.total_transmitted() as f64) / (1024.0 * 1024.0);

                sum_rx_kb += rx_kb_s;
                sum_tx_kb += tx_kb_s;
                sum_rx_mb += rx_mb;
                sum_tx_mb += tx_mb;

                list.push(NetworkInterfaceStat {
                    name: name.to_string(),
                    rx_kb_s,
                    tx_kb_s,
                    total_rx_mb: rx_mb,
                    total_tx_mb: tx_mb,
                });
            }

            list.sort_by(|a, b| {
                (b.rx_kb_s + b.tx_kb_s)
                    .partial_cmp(&(a.rx_kb_s + a.tx_kb_s))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.total_rx_mb.partial_cmp(&a.total_rx_mb).unwrap_or(std::cmp::Ordering::Equal))
            });

            (list, sum_rx_kb, sum_tx_kb, sum_rx_mb, sum_tx_mb)
        };

        let pid_names: HashMap<u32, String> = {
            let sys = sys_arc
                .lock()
                .map_err(|_| "Не удалось получить блокировку списка процессов".to_string())?;
            sys.processes()
                .iter()
                .map(|(pid, p)| (pid.as_u32(), p.name().to_string_lossy().to_string()))
                .collect()
        };

        let raw_sockets = get_all_sockets_raw();
        let mut sockets = Vec::with_capacity(raw_sockets.len());
        let mut proc_map: HashMap<u32, ProcessNetworkSummary> = HashMap::new();

        let mut tcp_count = 0usize;
        let mut udp_count = 0usize;
        let mut established_count = 0usize;
        let mut listen_count = 0usize;
        let mut external_count = 0usize;
        let mut suspicious_count = 0usize;

        for (protocol, local_ip, local_port, remote_ip, remote_port, state_name, pid, is_external, is_suspicious_port) in raw_sockets {
            let is_tcp = protocol == "TCP";
            if is_tcp {
                tcp_count += 1;
                if state_name == "ESTABLISHED" {
                    established_count += 1;
                } else if state_name == "LISTEN" {
                    listen_count += 1;
                }
            } else {
                udp_count += 1;
            }
            if is_external {
                external_count += 1;
            }
            if is_suspicious_port {
                suspicious_count += 1;
            }

            let process_name = if pid == 0 {
                "System Idle".to_string()
            } else {
                pid_names
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| format!("PID {}", pid))
            };

            let entry = proc_map.entry(pid).or_insert_with(|| ProcessNetworkSummary {
                pid,
                process_name: process_name.clone(),
                tcp_count: 0,
                udp_count: 0,
                external_count: 0,
                listen_count: 0,
                has_suspicious_port: false,
                rx_kb_s: None,
                tx_kb_s: None,
            });

            if is_tcp {
                entry.tcp_count += 1;
                if state_name == "LISTEN" {
                    entry.listen_count += 1;
                }
            } else {
                entry.udp_count += 1;
            }
            if is_external {
                entry.external_count += 1;
            }
            if is_suspicious_port {
                entry.has_suspicious_port = true;
            }

            sockets.push(NetworkSocket {
                protocol,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                state: state_name,
                pid,
                process_name,
                is_external,
                is_suspicious_port,
            });
        }

        sockets.sort_by(|a, b| {
            b.is_suspicious_port
                .cmp(&a.is_suspicious_port)
                .then_with(|| b.is_external.cmp(&a.is_external))
                .then_with(|| (a.state != "ESTABLISHED").cmp(&(b.state != "ESTABLISHED")))
                .then_with(|| a.process_name.to_lowercase().cmp(&b.process_name.to_lowercase()))
        });

        let mut per_process: Vec<ProcessNetworkSummary> = proc_map.into_values().collect();
        per_process.sort_by(|a, b| {
            b.has_suspicious_port
                .cmp(&a.has_suspicious_port)
                .then_with(|| b.external_count.cmp(&a.external_count))
                .then_with(|| (b.tcp_count + b.udp_count).cmp(&(a.tcp_count + a.udp_count)))
        });

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        Ok(NetworkSnapshot {
            timestamp,
            total_rx_kb_s,
            total_tx_kb_s,
            total_rx_mb,
            total_tx_mb,
            tcp_count,
            udp_count,
            established_count,
            listen_count,
            external_count,
            suspicious_count,
            per_process_traffic_supported: false,
            interfaces,
            sockets,
            per_process,
        })
    })
    .await
    .map_err(|e| format!("Ошибка фонового опроса сети: {}", e))?
}

#[tauri::command]
async fn get_network_diagnostics(
    state: State<'_, AppState>,
    include_event_log: bool,
) -> Result<NetworkDiagnostics, String> {
    let diag_arc = Arc::clone(&state.net_diag);
    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = diag_arc
            .lock()
            .map_err(|_| "Не удалось получить блокировку диагностики сети".to_string())?;
        Ok(collect_network_diagnostics(&mut guard, include_event_log))
    })
    .await
    .map_err(|e| format!("Ошибка фоновой диагностики сети: {}", e))?
}

#[tauri::command]
async fn get_gpu_stats() -> Result<GpuSnapshot, String> {
    tauri::async_runtime::spawn_blocking(collect_gpu_snapshot)
        .await
        .map_err(|e| format!("Ошибка фонового опроса GPU: {}", e))
}

#[tauri::command]
async fn get_disk_stats() -> Result<DiskSnapshot, String> {
    tauri::async_runtime::spawn_blocking(collect_disk_snapshot)
        .await
        .map_err(|e| format!("Ошибка фонового опроса дисков: {}", e))
}

#[tauri::command]
async fn scan_directory_usage(path: String) -> Result<DiskScanResult, String> {
    tauri::async_runtime::spawn_blocking(move || run_directory_scan(&path))
        .await
        .map_err(|e| format!("Ошибка фонового сканирования папки: {}", e))?
}

#[tauri::command]
async fn pick_folder(initial_path: Option<String>) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || run_pick_folder(initial_path.as_deref()))
        .await
        .map_err(|e| format!("Ошибка диалога выбора папки: {}", e))?
}

#[tauri::command]
async fn pick_executable(initial_path: Option<String>) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || run_pick_executable(initial_path.as_deref()))
        .await
        .map_err(|e| format!("Ошибка диалога выбора файла: {}", e))?
}

#[tauri::command]
async fn get_process_icons(
    state: State<'_, AppState>,
    paths: Vec<String>,
) -> Result<HashMap<String, Option<String>>, String> {
    let cache = Arc::clone(&state.icon_cache);
    tauri::async_runtime::spawn_blocking(move || {
        let mut out = HashMap::with_capacity(paths.len());
        let mut to_extract = Vec::new();
        {
            let guard = cache
                .lock()
                .map_err(|_| "Не удалось получить блокировку кэша иконок".to_string())?;
            for p in paths.into_iter().take(40) {
                if p.trim().is_empty() {
                    continue;
                }
                if let Some(cached) = guard.get(&p) {
                    out.insert(p, cached.clone());
                } else {
                    to_extract.push(p);
                }
            }
        }

        let mut freshly = Vec::with_capacity(to_extract.len());
        for p in to_extract {
            let icon = extract_icon_data_url(&p);
            out.insert(p.clone(), icon.clone());
            freshly.push((p, icon));
        }

        if !freshly.is_empty() {
            if let Ok(mut guard) = cache.lock() {
                for (p, icon) in freshly {
                    guard.insert(p, icon);
                }
            }
        }

        Ok(out)
    })
    .await
    .map_err(|e| format!("Ошибка извлечения иконок: {}", e))?
}

fn show_and_navigate(app: &tauri::AppHandle, tab: Option<&str>) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        #[cfg(target_os = "windows")]
        if let Ok(hwnd) = win.hwnd() {
            rf_glass::shown(hwnd.0 as isize);
        }
        if let Some(target_tab) = tab {
            let js = format!(
                "window.dispatchEvent(new CustomEvent('rm-navigate', {{ detail: '{}' }}));",
                target_tab
            );
            let _ = win.eval(&js);
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // 1. Если экземпляр уже запущен (в том числе от администратора в трее) — будим его и сразу выходим без UAC.
    if win_probe::try_signal_existing_instance() {
        return;
    }

    // 2. В релизе запрашиваем права администратора (пока мьютекс ещё не занят).
    if win_probe::try_relaunch_elevated() {
        return;
    }

    // 3. Атомарно удерживаем мьютекс единственного экземпляра на всё время работы приложения.
    let single_instance = match win_probe::acquire_single_instance() {
        Some(guard) => guard,
        None => return,
    };
    let show_event_handle = single_instance.event_handle();

    let mut sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(sysinfo::CpuRefreshKind::everything())
            .with_memory(sysinfo::MemoryRefreshKind::everything())
            .with_processes(
                ProcessRefreshKind::nothing()
                    .with_cpu()
                    .with_memory()
                    .with_disk_usage()
                    .with_exe(UpdateKind::OnlyIfNotSet)
                    .with_cmd(UpdateKind::OnlyIfNotSet)
                    .with_user(UpdateKind::OnlyIfNotSet),
            ),
    );
    sys.refresh_cpu_all();
    sys.refresh_memory();

    let now = Instant::now();
    let sys_arc = Arc::new(Mutex::new(sys));
    let sig_cache = Arc::new(Mutex::new(HashMap::new()));
    let sig_queue = Arc::new(Mutex::new(VecDeque::new()));
    let sig_queued = Arc::new(Mutex::new(HashSet::new()));
    let net_diag_arc = Arc::new(Mutex::new(NetworkDiagState::new()));
    let notify_center_arc = Arc::new(Mutex::new(NotificationCenter::new()));
    let self_pid = std::process::id();

    spawn_signature_worker(
        Arc::clone(&sig_cache),
        Arc::clone(&sig_queue),
        Arc::clone(&sig_queued),
    );

    let bg_sys = Arc::clone(&sys_arc);
    let bg_sig = Arc::clone(&sig_cache);
    let bg_net = Arc::clone(&net_diag_arc);
    let bg_notify = Arc::clone(&notify_center_arc);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(AppState {
            sys: sys_arc,
            networks: Arc::new(Mutex::new(Networks::new_with_refreshed_list())),
            last_refresh: Arc::new(Mutex::new(now)),
            last_net_refresh: Arc::new(Mutex::new(now)),
            sig_cache,
            sig_queue,
            sig_queued,
            static_cache: Arc::new(Mutex::new(HashMap::new())),
            icon_cache: Arc::new(Mutex::new(HashMap::new())),
            net_diag: net_diag_arc,
            notify_center: notify_center_arc,
            os_name: System::long_os_version().unwrap_or_else(|| "Windows".to_string()),
            host_name: System::host_name().unwrap_or_else(|| "WORKSTATION".to_string()),
            is_elevated: is_elevated(),
            self_pid,
        })
        .setup(move |app| {
            let app_handle = app.handle().clone();
            win_probe::spawn_show_listener(show_event_handle, move || {
                show_and_navigate(&app_handle, None);
            });

            notify::spawn_notification_worker(
                app.handle().clone(),
                bg_notify,
                bg_net,
                bg_sys,
                bg_sig,
                self_pid,
            );

            let show_item =
                MenuItem::with_id(app, "show", "Открыть Rust Manager", true, None::<&str>)?;
            let sep1 = PredefinedMenuItem::separator(app)?;
            let proc_item = MenuItem::with_id(app, "tab_processes", "Процессы", true, None::<&str>)?;
            let perf_item =
                MenuItem::with_id(app, "tab_performance", "Производительность", true, None::<&str>)?;
            let disk_item = MenuItem::with_id(app, "tab_disk", "Диск", true, None::<&str>)?;
            let net_item = MenuItem::with_id(app, "tab_network", "Сеть", true, None::<&str>)?;
            let gpu_item = MenuItem::with_id(app, "tab_gpu", "Видеокарта", true, None::<&str>)?;
            let sec_item =
                MenuItem::with_id(app, "tab_security", "Щит и Угрозы", true, None::<&str>)?;
            let start_item =
                MenuItem::with_id(app, "tab_startup", "Автозагрузка", true, None::<&str>)?;
            let sep2 = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;

            let tray_menu = Menu::with_items(
                app,
                &[
                    &show_item,
                    &sep1,
                    &proc_item,
                    &perf_item,
                    &disk_item,
                    &net_item,
                    &gpu_item,
                    &sec_item,
                    &start_item,
                    &sep2,
                    &quit_item,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("Rust Manager")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "show" => show_and_navigate(app, None),
                    "tab_processes" => show_and_navigate(app, Some("processes")),
                    "tab_performance" => show_and_navigate(app, Some("performance")),
                    "tab_disk" => show_and_navigate(app, Some("disk")),
                    "tab_network" => show_and_navigate(app, Some("network")),
                    "tab_gpu" => show_and_navigate(app, Some("gpu")),
                    "tab_security" => show_and_navigate(app, Some("security")),
                    "tab_startup" => show_and_navigate(app, Some("startup")),
                    "quit" => {
                        #[cfg(target_os = "windows")]
                        {
                            if let Some(win) = app.get_webview_window("main") {
                                if let Ok(hwnd) = win.hwnd() {
                                    rf_glass::detach(hwnd.0 as isize);
                                }
                            }
                            if let Some(toast_win) = app.get_webview_window("toast") {
                                notify::detach_toast_glass(&toast_win);
                            }
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_and_navigate(tray.app_handle(), None);
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event({
            let last_maximized = std::sync::atomic::AtomicBool::new(false);
            move |window, event| {
                // При нажатии «Закрыть» сворачиваем главное окно в трей, а окно уведомлений просто скрываем
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    if window.label() == "toast" {
                        if let Some(toast_win) = window.app_handle().get_webview_window("toast") {
                            notify::detach_toast_glass(&toast_win);
                        }
                    }
                    let _ = window.hide();
                } else if let WindowEvent::Resized(_) = event {
                    if window.label() == "main" {
                        if let Some(main_win) = window.app_handle().get_webview_window("main") {
                            let is_max = main_win.is_maximized().unwrap_or(false);
                            let prev = last_maximized
                                .swap(is_max, std::sync::atomic::Ordering::Relaxed);
                            if prev != is_max {
                                let _ = main_win.eval(&format!(
                                    "window.dispatchEvent(new CustomEvent('rm-window-maximized', {{ detail: {} }}));",
                                    is_max
                                ));
                            }
                        }
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_system_stats,
            get_network_snapshot,
            get_network_diagnostics,
            get_gpu_stats,
            get_disk_stats,
            scan_directory_usage,
            pick_folder,
            pick_executable,
            get_process_icons,
            kill_process,
            kill_process_tree,
            open_file_location,
            open_file_properties,
            get_persistence_entries,
            delete_persistence_entry,
            set_startup_enabled,
            add_startup_entry,
            get_task_manager_status,
            set_default_task_manager,
            restore_default_task_manager,
            set_window_style,
            set_glass_blur,
            window_start_dragging,
            window_minimize,
            window_toggle_maximize,
            window_is_maximized,
            window_hide_to_tray,
            get_available_monitors,
            update_notification_settings,
            send_test_notification,
            get_toast_overlay,
            dismiss_toast_notification,
            open_main_from_toast
        ])
        .run(tauri::generate_context!())
        .expect("Ошибка запуска Rust Manager");
}
