use crate::models::{
    MonitorOption, NativeNotificationItem, NetworkDiagnostics, NetworkHealthStatus,
    NotificationSettings, ProcessInfo, ThreatLevel, ToastOverlaySnapshot,
};
use crate::net_diag::{collect_network_diagnostics, NetworkDiagState};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, Monitor, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

const TOAST_LABEL: &str = "toast";
const TOAST_WIDTH_LOGICAL: f64 = 408.0;
const TOAST_SINGLE_HEIGHT_LOGICAL: f64 = 122.0;
const TOAST_EXTRA_ITEM_HEIGHT_LOGICAL: f64 = 116.0;
const TOAST_MARGIN_LOGICAL: f64 = 16.0;
const MAX_ACTIVE_TOASTS: usize = 3;

struct ActiveToast {
    item: NativeNotificationItem,
    expires_at: Instant,
}

pub struct NotificationCenter {
    settings: NotificationSettings,
    window_style: String,
    glass_blur: u32,
    items: Vec<ActiveToast>,
    next_id: u64,
    overlay_gen: u64,
    started_at: Instant,
    seen_online_once: bool,
    offline_streak: u8,
    online_streak: u8,
    outage_active: bool,
    outage_started_at: Option<Instant>,
    last_outage_notify_at: Option<Instant>,
    notified_threats: HashSet<(u32, String)>,
    last_threat_notify_at: Option<Instant>,
    high_cpu_streak: u8,
    high_ram_streak: u8,
    last_cpu_notify_at: Option<Instant>,
    last_ram_notify_at: Option<Instant>,
}

impl NotificationCenter {
    pub fn new() -> Self {
        Self {
            settings: NotificationSettings::default(),
            window_style: "obsidian".to_string(),
            glass_blur: 14,
            items: Vec::new(),
            next_id: 1,
            overlay_gen: 0,
            started_at: Instant::now(),
            seen_online_once: false,
            offline_streak: 0,
            online_streak: 0,
            outage_active: false,
            outage_started_at: None,
            last_outage_notify_at: None,
            notified_threats: HashSet::new(),
            last_threat_notify_at: None,
            high_cpu_streak: 0,
            high_ram_streak: 0,
            last_cpu_notify_at: None,
            last_ram_notify_at: None,
        }
    }

    pub fn set_window_style(&mut self, style: String) {
        self.window_style = style;
    }

    pub fn set_glass_blur(&mut self, blur: u32) {
        self.glass_blur = blur.min(32);
    }

    pub fn glass_blur(&self) -> u32 {
        self.glass_blur
    }

    pub fn update_settings(&mut self, mut settings: NotificationSettings) -> bool {
        settings.duration_sec = settings.duration_sec.clamp(4, 15);
        let monitor_changed = self.settings.monitor_name != settings.monitor_name;
        let disabled = !settings.enabled || settings.quiet_mode;
        self.settings = settings;
        if disabled {
            return self.clear();
        }
        monitor_changed && !self.items.is_empty()
    }

    pub fn prune_expired(&mut self, now: Instant) -> bool {
        let before = self.items.len();
        self.items.retain(|t| t.expires_at > now);
        self.items.len() != before
    }

    pub fn push(
        &mut self,
        kind: &str,
        category: &str,
        title: String,
        detail: String,
        target_tab: Option<&str>,
    ) {
        let now = Instant::now();
        self.prune_expired(now);

        let duration_sec = self.settings.duration_sec.clamp(4, 15);
        let duration_ms = (duration_sec as u64) * 1000;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let entry = ActiveToast {
            item: NativeNotificationItem {
                id,
                kind: kind.to_string(),
                category: category.to_string(),
                title,
                detail,
                target_tab: target_tab.map(|s| s.to_string()),
                created_at_ms,
                duration_ms,
            },
            expires_at: now + Duration::from_secs(duration_sec as u64),
        };

        self.overlay_gen = self.overlay_gen.wrapping_add(1);
        self.items.insert(0, entry);
        if self.items.len() > MAX_ACTIVE_TOASTS {
            self.items.truncate(MAX_ACTIVE_TOASTS);
        }
    }

    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|t| t.id() != id);
        self.items.len() != before
    }

    pub fn clear(&mut self) -> bool {
        let had = !self.items.is_empty();
        self.items.clear();
        had
    }

    pub fn snapshot(&mut self) -> ToastOverlaySnapshot {
        self.prune_expired(Instant::now());
        ToastOverlaySnapshot {
            window_style: self.window_style.clone(),
            glass_blur: self.glass_blur,
            items: self.items.iter().map(|t| t.item.clone()).collect(),
        }
    }
}

impl ActiveToast {
    fn id(&self) -> u64 {
        self.item.id
    }
}

fn is_outage_status(status: NetworkHealthStatus) -> bool {
    matches!(
        status,
        NetworkHealthStatus::RouterUnreachable
            | NetworkHealthStatus::IspOutage
            | NetworkHealthStatus::DnsFailure
            | NetworkHealthStatus::AdapterDisconnected
    )
}

fn format_downtime(secs: u64) -> String {
    if secs < 60 {
        format!("{} сек", secs.max(1))
    } else if secs < 3600 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{} мин", m)
        } else {
            format!("{} мин {} сек", m, s)
        }
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        format!("{} ч {} мин", h, m)
    }
}

fn build_outage_detail(diag: &NetworkDiagnostics) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !diag.diagnosis_summary.trim().is_empty() {
        parts.push(diag.diagnosis_summary.trim().to_string());
    }
    if let Some(cause) = diag.probable_causes.first() {
        let trimmed = cause.trim();
        if !trimmed.is_empty() && !diag.diagnosis_summary.contains(trimmed) {
            parts.push(trimmed.to_string());
        }
    }
    if parts.is_empty() {
        "Потеряно подключение к сети или шлюзу".to_string()
    } else {
        parts.join(" · ")
    }
}

pub fn list_monitors_info(app: &AppHandle) -> Vec<MonitorOption> {
    let primary_name = app
        .primary_monitor()
        .ok()
        .flatten()
        .and_then(|m| m.name().cloned());
    let primary_pos = app
        .primary_monitor()
        .ok()
        .flatten()
        .map(|m| *m.position());

    let Ok(monitors) = app.available_monitors() else {
        return Vec::new();
    };

    monitors
        .into_iter()
        .enumerate()
        .map(|(idx, m)| {
            let raw_name = m
                .name()
                .cloned()
                .unwrap_or_else(|| format!("DISPLAY_{}", idx + 1));
            let size = m.size();
            let pos = m.position();
            let is_primary = match (&primary_name, primary_pos) {
                (Some(pn), _) => pn == &raw_name,
                (None, Some(pp)) => pp.x == pos.x && pp.y == pos.y,
                (None, None) => idx == 0,
            };
            let label = if is_primary {
                format!("Экран {} · {}×{} (Основной)", idx + 1, size.width, size.height)
            } else {
                format!("Экран {} · {}×{}", idx + 1, size.width, size.height)
            };
            MonitorOption {
                name: raw_name,
                label,
                width: size.width,
                height: size.height,
                is_primary,
            }
        })
        .collect()
}

fn resolve_target_monitor(app: &AppHandle, preferred_name: Option<&str>) -> Option<Monitor> {
    let monitors = app.available_monitors().ok()?;
    if let Some(target) = preferred_name {
        if let Some(found) = monitors
            .iter()
            .find(|m| m.name().map(|n| n.as_str()) == Some(target))
        {
            return Some(found.clone());
        }
    }
    if let Ok(Some(primary)) = app.primary_monitor() {
        return Some(primary);
    }
    monitors.into_iter().next()
}

#[cfg(target_os = "windows")]
fn apply_toast_window_flags(win: &WebviewWindow) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowLongW, SetWindowLongW, GWL_EXSTYLE, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        WS_EX_TOPMOST,
    };

    if let Ok(hwnd) = win.hwnd() {
        unsafe {
            let h = hwnd.0 as windows_sys::Win32::Foundation::HWND;
            let ex = GetWindowLongW(h, GWL_EXSTYLE);
            let desired = ex | (WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_TOPMOST) as i32;
            if desired != ex {
                SetWindowLongW(h, GWL_EXSTYLE, desired);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn apply_toast_geometry_and_show(win: &WebviewWindow, x: i32, y: i32, w: i32, h: i32) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, ShowWindow, HWND_TOPMOST, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_SHOWNOACTIVATE,
    };

    apply_toast_window_flags(win);
    if let Ok(hwnd) = win.hwnd() {
        unsafe {
            let raw = hwnd.0 as windows_sys::Win32::Foundation::HWND;
            SetWindowPos(
                raw,
                HWND_TOPMOST,
                x,
                y,
                w,
                h,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            ShowWindow(raw, SW_SHOWNOACTIVATE);
        }
    } else {
        let _ = win.set_size(tauri::PhysicalSize::new(w.max(1) as u32, h.max(1) as u32));
        let _ = win.set_position(tauri::PhysicalPosition::new(x, y));
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_toast_geometry_and_show(win: &WebviewWindow, x: i32, y: i32, w: i32, h: i32) {
    let _ = win.set_size(tauri::PhysicalSize::new(w.max(1) as u32, h.max(1) as u32));
    let _ = win.set_position(tauri::PhysicalPosition::new(x, y));
    let _ = win.show();
}

#[cfg(target_os = "windows")]
pub fn apply_toast_visual_style(win: &WebviewWindow, style: &str, scale_factor: f64, just_shown: bool) {
    let Ok(hwnd_val) = win.hwnd() else {
        return;
    };
    let hwnd = hwnd_val.0 as isize;
    if style == "liquid-glass" || style == "hyper-glass" {
        let _ = window_vibrancy::clear_acrylic(win);
        let _ = window_vibrancy::clear_mica(win);
        let radius_px = (12.0 * scale_factor as f32).max(8.0);
        rf_glass::set_rim_cap(hwnd, Some(18.0));
        let ok = rf_glass::attach_with(
            hwnd,
            rf_glass::GlassOptions {
                dark: true,
                radius_px: Some(radius_px),
                cut_corners: true,
                shape: None,
                shadow: None,
                notch_ear: None,
            },
        );
        if ok {
            if just_shown {
                rf_glass::shown(hwnd);
            }
        } else {
            let _ = window_vibrancy::apply_acrylic(win, Some((18, 22, 30, 145)));
        }
    } else {
        rf_glass::detach(hwnd);
        let _ = window_vibrancy::clear_acrylic(win);
        let _ = window_vibrancy::clear_mica(win);
    }
}

#[cfg(not(target_os = "windows"))]
pub fn apply_toast_visual_style(_win: &WebviewWindow, _style: &str, _scale_factor: f64, _just_shown: bool) {}

#[cfg(target_os = "windows")]
pub fn detach_toast_glass(win: &WebviewWindow) {
    if let Ok(hwnd_val) = win.hwnd() {
        rf_glass::detach(hwnd_val.0 as isize);
    }
    let _ = window_vibrancy::clear_acrylic(win);
    let _ = window_vibrancy::clear_mica(win);
}

#[cfg(not(target_os = "windows"))]
pub fn detach_toast_glass(_win: &WebviewWindow) {}

#[cfg(target_os = "windows")]
fn hide_toast_window_immediate(win: &WebviewWindow) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, ShowWindow, SWP_HIDEWINDOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
        SWP_NOZORDER, SW_HIDE,
    };

    if let Ok(hwnd) = win.hwnd() {
        unsafe {
            let raw = hwnd.0 as windows_sys::Win32::Foundation::HWND;
            SetWindowPos(
                raw,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_HIDEWINDOW | SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOZORDER,
            );
            ShowWindow(raw, SW_HIDE);
        }
    }
    let _ = win.hide();
}

#[cfg(not(target_os = "windows"))]
fn hide_toast_window_immediate(win: &WebviewWindow) {
    let _ = win.hide();
}

fn get_or_create_toast_window(app: &AppHandle) -> Option<WebviewWindow> {
    if let Some(existing) = app.get_webview_window(TOAST_LABEL) {
        return Some(existing);
    }

    let win = WebviewWindowBuilder::new(
        app,
        TOAST_LABEL,
        WebviewUrl::App("index.html?view=toast".into()),
    )
    .title("Rust Manager Уведомления")
    .inner_size(TOAST_WIDTH_LOGICAL, TOAST_SINGLE_HEIGHT_LOGICAL)
    .focused(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .resizable(false)
    .visible(false)
    .build()
    .ok()?;

    #[cfg(target_os = "windows")]
    apply_toast_window_flags(&win);

    Some(win)
}

static OVERLAY_SYNC_LOCK: Mutex<()> = Mutex::new(());

pub fn sync_toast_overlay(app: &AppHandle, center_arc: &Arc<Mutex<NotificationCenter>>) {
    let Ok(_sync_guard) = OVERLAY_SYNC_LOCK.lock() else {
        return;
    };

    let (snapshot, monitor_name, overlay_gen) = {
        let Ok(mut guard) = center_arc.lock() else {
            return;
        };
        let snap = guard.snapshot();
        let mon = guard.settings.monitor_name.clone();
        let gen = guard.overlay_gen;
        (snap, mon, gen)
    };

    if snapshot.items.is_empty() {
        if let Some(win) = app.get_webview_window(TOAST_LABEL) {
            detach_toast_glass(&win);
            hide_toast_window_immediate(&win);
            if let Ok(json) = serde_json::to_string(&snapshot) {
                let _ = win.eval(&format!(
                    "window.dispatchEvent(new CustomEvent('rm-toast-sync', {{ detail: {} }}));",
                    json
                ));
            }

            // Полностью уничтожаем неактивное окно оверлея спустя небольшую паузу
            // (после завершения IPC-ответа и снятия DirectComposition-слоя), чтобы
            // на рабочем столе гарантированно не оставалось тёмных следов от DWM/WebView2.
            let app_clone = app.clone();
            let center_clone = Arc::clone(center_arc);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(180));
                let Ok(_destroy_sync_guard) = OVERLAY_SYNC_LOCK.lock() else {
                    return;
                };
                let still_empty = center_clone
                    .lock()
                    .map(|mut g| {
                        g.prune_expired(Instant::now());
                        g.overlay_gen == overlay_gen && g.items.is_empty()
                    })
                    .unwrap_or(false);
                if still_empty {
                    if let Some(w) = app_clone.get_webview_window(TOAST_LABEL) {
                        detach_toast_glass(&w);
                        hide_toast_window_immediate(&w);
                        let _ = w.destroy();
                    }
                }
            });
        }
        return;
    }

    let Some(win) = get_or_create_toast_window(app) else {
        return;
    };

    let was_visible = win.is_visible().unwrap_or(false);
    let count = snapshot.items.len().min(MAX_ACTIVE_TOASTS);
    let logical_h =
        TOAST_SINGLE_HEIGHT_LOGICAL + (count.saturating_sub(1) as f64) * TOAST_EXTRA_ITEM_HEIGHT_LOGICAL;

    let (x, y, phys_w, phys_h, scale) = if let Some(mon) =
        resolve_target_monitor(app, monitor_name.as_deref())
    {
        let work = mon.work_area();
        let s = mon.scale_factor().max(1.0);
        let w = (TOAST_WIDTH_LOGICAL * s).round() as i32;
        let h = (logical_h * s).round() as i32;
        let margin = (TOAST_MARGIN_LOGICAL * s).round() as i32;
        let px = (work.position.x + (work.size.width as i32) - w - margin).max(work.position.x);
        let py = (work.position.y + (work.size.height as i32) - h - margin).max(work.position.y);
        (px, py, w, h, s)
    } else {
        (40, 40, TOAST_WIDTH_LOGICAL as i32, logical_h as i32, 1.0)
    };

    apply_toast_geometry_and_show(&win, x, y, phys_w, phys_h);
    apply_toast_visual_style(&win, &snapshot.window_style, scale, !was_visible);

    if let Ok(json) = serde_json::to_string(&snapshot) {
        let _ = win.eval(&format!(
            "window.dispatchEvent(new CustomEvent('rm-toast-sync', {{ detail: {} }}));",
            json
        ));
    }
}

/// Обрабатывает новые угрозы безопасности и перегрузку CPU/RAM с жёсткой защитой от флуда.
pub fn evaluate_system_alerts(
    app: &AppHandle,
    center_arc: &Arc<Mutex<NotificationCenter>>,
    processes: &[ProcessInfo],
    cpu_total: f32,
    ram_percent: f32,
    self_pid: u32,
) {
    let mut should_sync = false;
    let now = Instant::now();

    if let Ok(mut guard) = center_arc.lock() {
        if !guard.settings.enabled || guard.settings.quiet_mode {
            return;
        }

        // Очищаем уже завершившиеся процессы из истории уведомлений об угрозах
        let alive: HashSet<u32> = processes.iter().map(|p| p.pid).collect();
        guard
            .notified_threats
            .retain(|(pid, _)| alive.contains(pid));

        if guard.settings.security_threat {
            let cooldown_ok = guard
                .last_threat_notify_at
                .map(|t| now.duration_since(t) >= Duration::from_secs(30))
                .unwrap_or(true);

            if cooldown_ok {
                let candidate = processes
                    .iter()
                    .filter(|p| p.pid != self_pid && p.threat_level == ThreatLevel::Danger)
                    .max_by_key(|p| p.threat_score)
                    .cloned();

                if let Some(proc_info) = candidate {
                    let key = (proc_info.pid, proc_info.exe_path.clone());
                    if guard.notified_threats.insert(key) {
                        let reason = proc_info
                            .threat_reasons
                            .first()
                            .cloned()
                            .unwrap_or_else(|| "Высокий риск по эвристике безопасности".to_string());
                        guard.push(
                            "danger",
                            "Безопасность",
                            format!("Обнаружен подозрительный процесс: {}", proc_info.name),
                            format!("PID {} · {}", proc_info.pid, reason),
                            Some("security"),
                        );
                        guard.last_threat_notify_at = Some(now);
                        should_sync = true;
                    }
                }
            }
        }

        if guard.settings.resource_spike {
            if cpu_total >= 95.0 {
                guard.high_cpu_streak = guard.high_cpu_streak.saturating_add(1);
                let cooldown_ok = guard
                    .last_cpu_notify_at
                    .map(|t| now.duration_since(t) >= Duration::from_secs(300))
                    .unwrap_or(true);

                if guard.high_cpu_streak >= 4 && cooldown_ok {
                    let top_cpu = processes
                        .iter()
                        .filter(|p| p.pid != self_pid)
                        .max_by(|a, b| {
                            a.cpu_usage
                                .partial_cmp(&b.cpu_usage)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        });
                    let detail = if let Some(top) = top_cpu {
                        format!(
                            "Загрузка {:.0}% держится более 15 сек · лидер: {} ({:.0}%)",
                            cpu_total, top.name, top.cpu_usage
                        )
                    } else {
                        format!("Загрузка процессора держится на уровне {:.0}%", cpu_total)
                    };
                    guard.push(
                        "warning",
                        "Нагрузка",
                        "Длительная перегрузка процессора".to_string(),
                        detail,
                        Some("performance"),
                    );
                    guard.last_cpu_notify_at = Some(now);
                    guard.high_cpu_streak = 0;
                    should_sync = true;
                }
            } else {
                guard.high_cpu_streak = 0;
            }

            if ram_percent >= 92.0 {
                guard.high_ram_streak = guard.high_ram_streak.saturating_add(1);
                let cooldown_ok = guard
                    .last_ram_notify_at
                    .map(|t| now.duration_since(t) >= Duration::from_secs(300))
                    .unwrap_or(true);

                if guard.high_ram_streak >= 4 && cooldown_ok {
                    let top_ram = processes
                        .iter()
                        .max_by(|a, b| {
                            a.memory_mb
                                .partial_cmp(&b.memory_mb)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        });
                    let detail = if let Some(top) = top_ram {
                        format!(
                            "Занято {:.0}% ОЗУ · максимум у {} ({:.0} МБ)",
                            ram_percent, top.name, top.memory_mb
                        )
                    } else {
                        format!("Занято {:.0}% оперативной памяти", ram_percent)
                    };
                    guard.push(
                        "warning",
                        "Память",
                        "Почти вся оперативная память занята".to_string(),
                        detail,
                        Some("performance"),
                    );
                    guard.last_ram_notify_at = Some(now);
                    guard.high_ram_streak = 0;
                    should_sync = true;
                }
            } else {
                guard.high_ram_streak = 0;
            }
        } else {
            guard.high_cpu_streak = 0;
            guard.high_ram_streak = 0;
        }
    }

    if should_sync {
        sync_toast_overlay(app, center_arc);
    }
}

/// Запускает сверхлёгкий фоновый поток мониторинга сети (и угроз, когда окно скрыто в трей).
pub fn spawn_notification_worker(
    app: AppHandle,
    center_arc: Arc<Mutex<NotificationCenter>>,
    net_diag_arc: Arc<Mutex<NetworkDiagState>>,
    sys_arc: Arc<Mutex<sysinfo::System>>,
    sig_cache_arc: Arc<Mutex<HashMap<String, crate::win_probe::CachedSignature>>>,
    self_pid: u32,
) {
    std::thread::Builder::new()
        .name("rm-notify-worker".to_string())
        .spawn(move || {
            let mut last_bg_proc_scan = Instant::now() - Duration::from_secs(15);

            loop {
                std::thread::sleep(Duration::from_secs(4));

                let (enabled, quiet_mode, watch_net, watch_sys, expired_changed) = {
                    let Ok(mut guard) = center_arc.lock() else {
                        continue;
                    };
                    let expired_changed = guard.prune_expired(Instant::now());
                    (
                        guard.settings.enabled,
                        guard.settings.quiet_mode,
                        guard.settings.network_outage || guard.settings.network_recovery,
                        guard.settings.security_threat || guard.settings.resource_spike,
                        expired_changed,
                    )
                };

                if !enabled || quiet_mode {
                    if expired_changed {
                        sync_toast_overlay(&app, &center_arc);
                    }
                    continue;
                }

                let mut need_sync = expired_changed;

                if watch_net {
                    let fast_diag = net_diag_arc
                        .lock()
                        .ok()
                        .map(|mut d| collect_network_diagnostics(&mut d, false));

                    if let Some(diag) = fast_diag {
                        let outage = is_outage_status(diag.overall_status);
                        let (should_confirm_outage, recovered_downtime, want_outage_toast, want_recovery_toast) = {
                            let Ok(mut guard) = center_arc.lock() else {
                                continue;
                            };
                            let now = Instant::now();
                            if !outage {
                                guard.seen_online_once = true;
                                guard.offline_streak = 0;
                                if guard.outage_active {
                                    guard.online_streak = guard.online_streak.saturating_add(1);
                                    if guard.online_streak >= 1 {
                                        guard.outage_active = false;
                                        guard.online_streak = 0;
                                        let downtime = guard
                                            .outage_started_at
                                            .take()
                                            .map(|t| now.duration_since(t).as_secs())
                                            .unwrap_or(4);
                                        (
                                            false,
                                            Some(downtime),
                                            false,
                                            guard.settings.network_recovery,
                                        )
                                    } else {
                                        (false, None, false, false)
                                    }
                                } else {
                                    (false, None, false, false)
                                }
                            } else {
                                guard.online_streak = 0;
                                let boot_grace_passed = guard.seen_online_once
                                    || guard.started_at.elapsed() >= Duration::from_secs(12);
                                if boot_grace_passed {
                                    guard.offline_streak = guard.offline_streak.saturating_add(1);
                                }
                                let cooldown_ok = guard
                                    .last_outage_notify_at
                                    .map(|t| now.duration_since(t) >= Duration::from_secs(20))
                                    .unwrap_or(true);
                                if !guard.outage_active && guard.offline_streak >= 2 && cooldown_ok {
                                    guard.outage_active = true;
                                    guard.outage_started_at = Some(now);
                                    guard.last_outage_notify_at = Some(now);
                                    (true, None, guard.settings.network_outage, false)
                                } else {
                                    (false, None, false, false)
                                }
                            }
                        };

                        if should_confirm_outage && want_outage_toast {
                            // При подтверждённом обрыве 1 раз подтягиваем Event Log, чтобы показать точную причину
                            let rich_diag = net_diag_arc
                                .lock()
                                .ok()
                                .map(|mut d| collect_network_diagnostics(&mut d, true))
                                .unwrap_or(diag);

                            let title = format!("Пропал интернет: {}", rich_diag.diagnosis_title);
                            let detail = build_outage_detail(&rich_diag);
                            if let Ok(mut guard) = center_arc.lock() {
                                guard.push("danger", "Сеть", title, detail, Some("network"));
                                need_sync = true;
                            }
                        } else if let Some(downtime_sec) = recovered_downtime {
                            if want_recovery_toast {
                                let detail = format!(
                                    "Соединение снова стабильно · простой {}",
                                    format_downtime(downtime_sec)
                                );
                                if let Ok(mut guard) = center_arc.lock() {
                                    guard.push(
                                        "success",
                                        "Сеть",
                                        "Интернет восстановлен".to_string(),
                                        detail,
                                        Some("network"),
                                    );
                                    need_sync = true;
                                }
                            }
                        }
                    }
                }

                // Когда главное окно свёрнуто в трей, проверяем процессы/ресурсы не чаще раза в 10 сек и только если включены
                let main_visible = app
                    .get_webview_window("main")
                    .and_then(|w| w.is_visible().ok())
                    .unwrap_or(false);

                if watch_sys && !main_visible && last_bg_proc_scan.elapsed() >= Duration::from_secs(10) {
                    last_bg_proc_scan = Instant::now();
                    if let Ok(mut sys) = sys_arc.lock() {
                        sys.refresh_cpu_all();
                        sys.refresh_memory();
                        sys.refresh_processes_specifics(
                            sysinfo::ProcessesToUpdate::All,
                            true,
                            sysinfo::ProcessRefreshKind::nothing()
                                .with_cpu()
                                .with_memory()
                                .with_exe(sysinfo::UpdateKind::OnlyIfNotSet)
                                .with_cmd(sysinfo::UpdateKind::OnlyIfNotSet),
                        );

                        let cpu_total = sys.global_cpu_usage();
                        let ram_percent = if sys.total_memory() > 0 {
                            ((sys.used_memory() as f64 / sys.total_memory() as f64) * 100.0) as f32
                        } else {
                            0.0
                        };
                        let cores = sys.cpus().len().max(1) as f32;
                        let sig_snap: HashMap<String, crate::models::SignatureStatus> = sig_cache_arc
                            .lock()
                            .map(|c| c.iter().map(|(k, v)| (k.clone(), v.status)).collect())
                            .unwrap_or_default();

                        let mut mini_procs: Vec<ProcessInfo> = Vec::with_capacity(sys.processes().len());
                        for (pid, proc_info) in sys.processes() {
                            let pid_u32 = pid.as_u32();
                            if pid_u32 == self_pid {
                                continue;
                            }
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
                            let cpu_usage = (proc_info.cpu_usage() / cores).clamp(0.0, 100.0);
                            let memory_mb = (proc_info.memory() as f64) / (1024.0 * 1024.0);
                            let sig_status = sig_snap
                                .get(&exe_path)
                                .copied()
                                .unwrap_or(crate::models::SignatureStatus::Unknown);
                            let analysis = crate::analyzer::analyze_static(&name, &exe_path, &cmd_line);
                            let (threat_level, threat_score, threat_reasons) =
                                crate::analyzer::combine_threat_signals(
                                    &analysis,
                                    cpu_usage,
                                    sig_status,
                                    &[],
                                );
                            mini_procs.push(ProcessInfo {
                                pid: pid_u32,
                                parent_pid: None,
                                name,
                                publisher: String::new(),
                                exe_path,
                                cmd_line,
                                cpu_usage,
                                memory_mb,
                                disk_read_mb_s: 0.0,
                                disk_write_mb_s: 0.0,
                                status: String::new(),
                                user: String::new(),
                                threads: 1,
                                uptime_sec: 0,
                                is_system_critical: false,
                                threat_level,
                                threat_score,
                                threat_reasons,
                                matched_flags: Vec::new(),
                                signature_status: sig_status,
                                tcp_connections: Vec::new(),
                                child_count: 0,
                                has_visible_window: false,
                            });
                        }
                        drop(sys);
                        evaluate_system_alerts(
                            &app,
                            &center_arc,
                            &mini_procs,
                            cpu_total,
                            ram_percent,
                            self_pid,
                        );
                    }
                }

                if need_sync {
                    sync_toast_overlay(&app, &center_arc);
                }
            }
        })
        .ok();
}
