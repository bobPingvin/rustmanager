//! Реальный анализ разделов, физических дисков (SMART / NVMe) и сканер занятого пространства папок.

use crate::models::{DiskEntryUsage, DiskPartitionInfo, DiskScanResult, DiskSnapshot, PhysicalDiskInfo};
use std::collections::BinaryHeap;
use std::cmp::Reverse;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use sysinfo::{DiskKind, Disks};

const MAX_SCAN_ITEMS: u64 = 120_000;
const TOP_LARGE_FILES: usize = 15;

#[cfg(target_os = "windows")]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(target_os = "windows"))]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(target_os = "windows")]
fn query_physical_disks_windows() -> (Vec<PhysicalDiskInfo>, Option<String>) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let script = r#"Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
        $rel = Get-StorageReliabilityCounter -PhysicalDisk $_ -ErrorAction SilentlyContinue
        $sizeGb = if ($_.Size) { [math]::Round($_.Size / 1GB, 1) } else { 0 }
        $bus = [string]$_.BusType
        $media = [string]$_.MediaType
        $isVirtualBus = ($bus -eq 'File Backed Virtual' -or $bus -eq 'Virtual' -or $bus -eq 'Spaces' -or $bus -eq 'Unknown' -or [string]::IsNullOrWhiteSpace($bus))
        $temp = ""
        if (-not $isVirtualBus -and $rel -and $null -ne $rel.Temperature) {
            $tv = [double]$rel.Temperature
            if ($tv -ge 10 -and $tv -le 110) {
                $temp = [math]::Round($tv)
            }
        }
        $wear = ""
        if (-not $isVirtualBus -and $media -ne 'HDD' -and $rel -and $null -ne $rel.Wear) {
            $wv = [double]$rel.Wear
            if ($wv -ge 0 -and $wv -le 100) {
                $wear = [math]::Round($wv)
            }
        }
        $poh = if (-not $isVirtualBus -and $rel -and $null -ne $rel.PowerOnHours -and $rel.PowerOnHours -gt 0) { $rel.PowerOnHours } else { "" }
        $re = if (-not $isVirtualBus -and $rel -and $null -ne $rel.ReadErrorsTotal) { $rel.ReadErrorsTotal } else { "" }
        $we = if (-not $isVirtualBus -and $rel -and $null -ne $rel.WriteErrorsTotal) { $rel.WriteErrorsTotal } else { "" }
        "$($_.FriendlyName)|$media|$bus|$($_.HealthStatus)|$($_.OperationalStatus)|$sizeGb|$temp|$wear|$poh|$re|$we"
    }"#;

    let Ok(out) = Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    else {
        return (
            Vec::new(),
            Some("Не удалось опросить физические диски (PowerShell Storage модуль).".to_string()),
        );
    };

    if !out.status.success() {
        return (
            Vec::new(),
            Some("Модуль Storage/SMART недоступен или требует прав администратора.".to_string()),
        );
    }

    let parse_f32 = |s: &str| {
        let t = s.trim().replace(',', ".");
        if t.is_empty() { None } else { t.parse::<f32>().ok() }
    };
    let parse_f64 = |s: &str| {
        let t = s.trim().replace(',', ".");
        if t.is_empty() { 0.0 } else { t.parse::<f64>().unwrap_or(0.0) }
    };
    let parse_u64 = |s: &str| {
        let t = s.trim();
        if t.is_empty() { None } else { t.parse::<u64>().ok() }
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut disks = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        if cols.len() < 11 {
            continue;
        }
        let friendly_name = cols[0].trim().to_string();
        if friendly_name.is_empty() {
            continue;
        }
        disks.push(PhysicalDiskInfo {
            friendly_name,
            media_type: cols[1].trim().to_string(),
            bus_type: cols[2].trim().to_string(),
            health_status: cols[3].trim().to_string(),
            operational_status: cols[4].trim().to_string(),
            size_gb: parse_f64(cols[5]),
            temperature_c: parse_f32(cols[6]),
            wear_pct: parse_f32(cols[7]),
            power_on_hours: parse_u64(cols[8]),
            read_errors: parse_u64(cols[9]),
            write_errors: parse_u64(cols[10]),
        });
    }

    (disks, None)
}

pub fn collect_disk_snapshot() -> DiskSnapshot {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let sys_disks = Disks::new_with_refreshed_list();
    let bytes_to_gb = |b: u64| (b as f64) / (1024.0 * 1024.0 * 1024.0);

    let mut partitions: Vec<DiskPartitionInfo> = sys_disks
        .iter()
        .map(|d| {
            let total_b = d.total_space();
            let avail_b = d.available_space();
            let used_b = total_b.saturating_sub(avail_b);
            let total_gb = bytes_to_gb(total_b);
            let available_gb = bytes_to_gb(avail_b);
            let used_gb = bytes_to_gb(used_b);
            let used_percent = if total_b > 0 {
                ((used_b as f64 / total_b as f64) * 100.0) as f32
            } else {
                0.0
            };
            let kind = match d.kind() {
                DiskKind::SSD => "SSD".to_string(),
                DiskKind::HDD => "HDD".to_string(),
                DiskKind::Unknown(_) => "Диск".to_string(),
            };
            let fs_name = d.file_system().to_string_lossy().to_string();
            let mount = d.mount_point().to_string_lossy().to_string();
            let label = d.name().to_string_lossy().to_string();

            DiskPartitionInfo {
                name: if label.is_empty() {
                    mount.clone()
                } else {
                    label
                },
                mount_point: mount,
                file_system: if fs_name.is_empty() { "—".to_string() } else { fs_name },
                kind,
                total_gb,
                available_gb,
                used_gb,
                used_percent,
                is_removable: d.is_removable(),
                is_read_only: d.is_read_only(),
            }
        })
        .collect();

    partitions.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));

    #[cfg(target_os = "windows")]
    let (physical_disks, note) = query_physical_disks_windows();

    #[cfg(not(target_os = "windows"))]
    let (physical_disks, note) = (
        Vec::new(),
        Some("Чтение SMART / NVMe-датчиков физических дисков поддерживается на Windows.".to_string()),
    );

    DiskSnapshot {
        timestamp,
        partitions,
        physical_disks,
        note,
    }
}

/// Нерекурсивный обход подкаталога (защита от переполнения стека и symlink-циклов).
fn scan_subtree(
    dir: &Path,
    scanned_files: &mut u64,
    scanned_dirs: &mut u64,
    truncated: &mut bool,
    largest_heap: &mut BinaryHeap<Reverse<(u64, String, String)>>,
) -> (u64, u64) {
    let mut size_sum: u64 = 0;
    let mut item_count: u64 = 0;
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];

    while let Some(curr) = stack.pop() {
        let Ok(rd) = fs::read_dir(&curr) else {
            continue;
        };
        for entry_res in rd {
            if *scanned_files + *scanned_dirs >= MAX_SCAN_ITEMS {
                *truncated = true;
                return (size_sum, item_count);
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                continue;
            }
            if meta.is_dir() {
                *scanned_dirs += 1;
                item_count += 1;
                stack.push(path);
            } else if meta.is_file() {
                let len = meta.len();
                *scanned_files += 1;
                item_count += 1;
                size_sum = size_sum.saturating_add(len);

                if len > 0 {
                    let file_name = entry.file_name().to_string_lossy().to_string();
                    let full = path.to_string_lossy().to_string();
                    if largest_heap.len() < TOP_LARGE_FILES {
                        largest_heap.push(Reverse((len, file_name, full)));
                    } else if let Some(Reverse((min_len, _, _))) = largest_heap.peek() {
                        if len > *min_len {
                            largest_heap.pop();
                            largest_heap.push(Reverse((len, file_name, full)));
                        }
                    }
                }
            }
        }
    }

    (size_sum, item_count)
}

pub fn scan_directory_usage(raw_path: &str) -> Result<DiskScanResult, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Не указан путь для сканирования".to_string());
    }
    let root = Path::new(trimmed);
    if !root.exists() || !root.is_dir() {
        return Err(format!("Папка недоступна или не существует: {}", trimmed));
    }

    let started = Instant::now();
    let rd = fs::read_dir(root)
        .map_err(|e| format!("Нет доступа к папке {}: {}", trimmed, e))?;

    let mut scanned_files: u64 = 0;
    let mut scanned_dirs: u64 = 0;
    let mut truncated = false;
    let mut total_bytes: u64 = 0;
    let mut entries: Vec<DiskEntryUsage> = Vec::new();
    let mut largest_heap: BinaryHeap<Reverse<(u64, String, String)>> =
        BinaryHeap::with_capacity(TOP_LARGE_FILES + 1);

    for entry_res in rd {
        if scanned_files + scanned_dirs >= MAX_SCAN_ITEMS {
            truncated = true;
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let full_path = path.to_string_lossy().to_string();

        if meta.is_dir() {
            scanned_dirs += 1;
            let (dir_bytes, item_count) = scan_subtree(
                &path,
                &mut scanned_files,
                &mut scanned_dirs,
                &mut truncated,
                &mut largest_heap,
            );
            total_bytes = total_bytes.saturating_add(dir_bytes);
            entries.push(DiskEntryUsage {
                name,
                path: full_path,
                is_dir: true,
                size_bytes: dir_bytes,
                item_count,
                share_pct: 0.0,
            });
        } else if meta.is_file() {
            let len = meta.len();
            scanned_files += 1;
            total_bytes = total_bytes.saturating_add(len);
            if len > 0 {
                if largest_heap.len() < TOP_LARGE_FILES {
                    largest_heap.push(Reverse((len, name.clone(), full_path.clone())));
                } else if let Some(Reverse((min_len, _, _))) = largest_heap.peek() {
                    if len > *min_len {
                        largest_heap.pop();
                        largest_heap.push(Reverse((len, name.clone(), full_path.clone())));
                    }
                }
            }
            entries.push(DiskEntryUsage {
                name,
                path: full_path,
                is_dir: false,
                size_bytes: len,
                item_count: 1,
                share_pct: 0.0,
            });
        }
    }

    let denom = total_bytes.max(1) as f64;
    for e in &mut entries {
        e.share_pct = ((e.size_bytes as f64 / denom) * 100.0) as f32;
    }
    entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    if entries.len() > 80 {
        entries.truncate(80);
    }

    let mut largest_files: Vec<DiskEntryUsage> = largest_heap
        .into_vec()
        .into_iter()
        .map(|Reverse((len, name, path))| DiskEntryUsage {
            name,
            path,
            is_dir: false,
            size_bytes: len,
            item_count: 1,
            share_pct: ((len as f64 / denom) * 100.0) as f32,
        })
        .collect();
    largest_files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

    let parent_path = root.parent().and_then(|p| {
        let s = p.to_string_lossy().to_string();
        if s.is_empty() || s == trimmed {
            None
        } else {
            Some(s)
        }
    });

    Ok(DiskScanResult {
        root_path: trimmed.to_string(),
        parent_path,
        total_bytes,
        scanned_files,
        scanned_dirs,
        truncated,
        duration_ms: started.elapsed().as_millis() as u64,
        entries,
        largest_files,
    })
}

/// Открывает системный диалог выбора папки (через Windows PowerShell в STA-режиме).
pub fn pick_folder(initial_path: Option<&str>) -> Result<Option<String>, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$owner.Width = 1
$owner.Height = 1
$owner.Opacity = 0
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Выберите папку для анализа'
$dlg.ShowNewFolderButton = $false
if ($env:RM_INITIAL_DIR -and (Test-Path -LiteralPath $env:RM_INITIAL_DIR)) {
    $dlg.SelectedPath = $env:RM_INITIAL_DIR
}
$result = $dlg.ShowDialog($owner)
$owner.Dispose()
if ($result -eq [System.Windows.Forms.DialogResult]::OK -and $dlg.SelectedPath) {
    [Console]::Out.Write($dlg.SelectedPath)
}"#;

        let mut cmd = Command::new("powershell");
        cmd.creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Sta", "-Command", script]);

        if let Some(dir) = initial_path {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                cmd.env("RM_INITIAL_DIR", trimmed);
            }
        }

        let out = cmd
            .output()
            .map_err(|e| format!("Не удалось открыть диалог выбора папки: {}", e))?;

        if !out.status.success() {
            let err_text = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err_text.is_empty() {
                "Диалог выбора папки завершился с ошибкой".to_string()
            } else {
                format!("Ошибка диалога выбора папки: {}", err_text)
            });
        }

        let selected = String::from_utf8_lossy(&out.stdout)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();

        if selected.is_empty() {
            Ok(None)
        } else {
            Ok(Some(selected))
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = initial_path;
        Err("Диалог выбора папки поддерживается на Windows".to_string())
    }
}

/// Открывает системный диалог выбора исполняемого файла или скрипта для добавления в автозагрузку.
pub fn pick_executable(initial_path: Option<&str>) -> Result<Option<String>, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Application]::EnableVisualStyles()
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$owner.Width = 1
$owner.Height = 1
$owner.Opacity = 0
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = 'Выберите программу для автозагрузки'
$dlg.Filter = 'Программы и скрипты (*.exe;*.bat;*.cmd;*.lnk;*.ps1;*.vbs)|*.exe;*.bat;*.cmd;*.lnk;*.ps1;*.vbs|Все файлы (*.*)|*.*'
$dlg.CheckFileExists = $true
if ($env:RM_INITIAL_FILE -and (Test-Path -LiteralPath $env:RM_INITIAL_FILE)) {
    $parent = Split-Path -Parent $env:RM_INITIAL_FILE
    if ($parent -and (Test-Path -LiteralPath $parent)) {
        $dlg.InitialDirectory = $parent
    }
}
$result = $dlg.ShowDialog($owner)
$owner.Dispose()
if ($result -eq [System.Windows.Forms.DialogResult]::OK -and $dlg.FileName) {
    [Console]::Out.Write($dlg.FileName)
}"#;

        let mut cmd = Command::new("powershell");
        cmd.creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Sta", "-Command", script]);

        if let Some(p) = initial_path {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                cmd.env("RM_INITIAL_FILE", trimmed);
            }
        }

        let out = cmd
            .output()
            .map_err(|e| format!("Не удалось открыть диалог выбора файла: {}", e))?;

        if !out.status.success() {
            let err_text = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err_text.is_empty() {
                "Диалог выбора файла завершился с ошибкой".to_string()
            } else {
                format!("Ошибка диалога выбора файла: {}", err_text)
            });
        }

        let selected = String::from_utf8_lossy(&out.stdout)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();

        if selected.is_empty() {
            Ok(None)
        } else {
            Ok(Some(selected))
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = initial_path;
        Err("Диалог выбора файла поддерживается на Windows".to_string())
    }
}


