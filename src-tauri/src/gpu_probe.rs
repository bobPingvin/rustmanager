use crate::models::{GpuDeviceInfo, GpuProcessUsage, GpuSnapshot};

#[cfg(target_os = "windows")]
mod win_gpu {
    use super::*;
    use std::collections::HashMap;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DISPLAY_MODE_CACHE_TTL: Duration = Duration::from_secs(10);

    #[derive(Clone)]
    struct CachedDisplayMode {
        fetched_at: Instant,
        modes: Vec<(String, Option<String>, Option<u32>)>,
        primary_resolution: Option<String>,
        primary_refresh_hz: Option<u32>,
    }

    static DISPLAY_MODE_CACHE: OnceLock<Mutex<Option<CachedDisplayMode>>> = OnceLock::new();

    fn parse_opt_f32(s: &str) -> Option<f32> {
        let t = s.trim().replace(',', ".");
        if t.is_empty() || t.eq_ignore_ascii_case("[N/A]") || t.eq_ignore_ascii_case("N/A") {
            return None;
        }
        t.parse::<f32>().ok()
    }

    fn parse_opt_f64(s: &str) -> Option<f64> {
        let t = s.trim().replace(',', ".");
        if t.is_empty() || t.eq_ignore_ascii_case("[N/A]") || t.eq_ignore_ascii_case("N/A") {
            return None;
        }
        t.parse::<f64>().ok()
    }

    fn parse_opt_u32(s: &str) -> Option<u32> {
        let t = s.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("[N/A]") || t.eq_ignore_ascii_case("N/A") {
            return None;
        }
        t.parse::<u32>().ok().filter(|&v| v > 0)
    }

    fn parse_opt_str(s: &str) -> Option<String> {
        let t = s.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("[N/A]") || t.eq_ignore_ascii_case("N/A") {
            return None;
        }
        Some(t.to_string())
    }

    fn detect_vendor(name: &str) -> String {
        let l = name.to_lowercase();
        if l.contains("nvidia")
            || l.contains("geforce")
            || l.contains("rtx")
            || l.contains("gtx")
            || l.contains("quadro")
            || l.contains("tesla")
        {
            "NVIDIA".to_string()
        } else if l.contains("amd") || l.contains("radeon") || l.contains("ati ") {
            "AMD".to_string()
        } else if l.contains("intel")
            || l.contains("arc")
            || l.contains("iris")
            || l.contains("uhd")
            || l.contains("hd graphics")
        {
            "Intel".to_string()
        } else {
            "GPU".to_string()
        }
    }

    /// Читает текущие разрешение и частоту обновления экранов с кэшем на 10 секунд
    /// (исправляет прочерк в «Разрешение / Гц» на NVIDIA и не нагружает PowerShell каждый тик).
    fn get_cached_display_modes() -> CachedDisplayMode {
        let mutex = DISPLAY_MODE_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = mutex.lock() {
            if let Some(ref cached) = *guard {
                if cached.fetched_at.elapsed() < DISPLAY_MODE_CACHE_TTL {
                    return cached.clone();
                }
            }
        }

        let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object {
    $res = if ($_.CurrentHorizontalResolution -and $_.CurrentVerticalResolution) { "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" } else { "" }
    $hz = if ($_.CurrentRefreshRate -and $_.CurrentRefreshRate -gt 0) { $_.CurrentRefreshRate } else { "" }
    "$($_.Name)|$res|$hz"
}
Write-Output "__RM_PRIMARY__"
try {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    if ($b -and $b.Width -gt 0 -and $b.Height -gt 0) {
        Write-Output "$($b.Width)x$($b.Height)"
    }
} catch {}"#;

        let mut modes: Vec<(String, Option<String>, Option<u32>)> = Vec::new();
        let mut primary_resolution: Option<String> = None;
        let mut primary_refresh_hz: Option<u32> = None;

        if let Ok(out) = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut in_primary = false;
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed == "__RM_PRIMARY__" {
                        in_primary = true;
                        continue;
                    }
                    if in_primary {
                        if primary_resolution.is_none() {
                            primary_resolution = parse_opt_str(trimmed);
                        }
                    } else {
                        let cols: Vec<&str> = trimmed.split('|').collect();
                        if cols.len() >= 3 {
                            let name = cols[0].trim().to_string();
                            let res = parse_opt_str(cols[1]);
                            let hz = parse_opt_u32(cols[2]);
                            if primary_resolution.is_none() && res.is_some() {
                                primary_resolution = res.clone();
                            }
                            if primary_refresh_hz.is_none() && hz.is_some() {
                                primary_refresh_hz = hz;
                            }
                            modes.push((name, res, hz));
                        }
                    }
                }
            }
        }

        let fresh = CachedDisplayMode {
            fetched_at: Instant::now(),
            modes,
            primary_resolution,
            primary_refresh_hz,
        };

        if let Ok(mut guard) = mutex.lock() {
            *guard = Some(fresh.clone());
        }

        fresh
    }

    fn apply_display_mode(device: &mut GpuDeviceInfo, cache: &CachedDisplayMode) {
        if device.resolution.is_none() || device.refresh_hz.is_none() {
            let lower_name = device.name.to_lowercase();
            if let Some((_, res, hz)) = cache.modes.iter().find(|(n, _, _)| {
                let ln = n.to_lowercase();
                ln == lower_name || ln.contains(&lower_name) || lower_name.contains(&ln)
            }) {
                if device.resolution.is_none() {
                    device.resolution = res.clone();
                }
                if device.refresh_hz.is_none() {
                    device.refresh_hz = *hz;
                }
            }
        }
        if device.resolution.is_none() {
            device.resolution = cache.primary_resolution.clone();
        }
        if device.refresh_hz.is_none() {
            device.refresh_hz = cache.primary_refresh_hz;
        }
    }

    /// Быстрый прямой опрос NVIDIA через nvidia-smi без всплывающего окна консоли.
    fn query_nvidia_smi() -> Option<(Vec<GpuDeviceInfo>, Vec<GpuProcessUsage>)> {
        let out = Command::new("nvidia-smi")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "--query-gpu=index,name,driver_version,temperature.gpu,utilization.gpu,utilization.memory,memory.used,memory.total,power.draw,power.limit,clocks.current.graphics,clocks.current.memory,fan.speed,pstate,pcie.link.gen.current,pcie.link.width.current",
                "--format=csv,noheader,nounits",
            ])
            .output()
            .ok()?;

        if !out.status.success() {
            return None;
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut devices = Vec::new();

        for line in stdout.lines() {
            let cols: Vec<&str> = line.split(',').collect();
            if cols.len() < 16 {
                continue;
            }
            let name = cols[1].trim().to_string();
            devices.push(GpuDeviceInfo {
                index: parse_opt_u32(cols[0]).unwrap_or(devices.len() as u32),
                vendor: detect_vendor(&name),
                name,
                driver_version: cols[2].trim().to_string(),
                temperature_c: parse_opt_f32(cols[3]),
                utilization_gpu: parse_opt_f32(cols[4]),
                utilization_mem: parse_opt_f32(cols[5]),
                vram_used_mb: parse_opt_f64(cols[6]),
                vram_total_mb: parse_opt_f64(cols[7]),
                power_draw_w: parse_opt_f32(cols[8]),
                power_limit_w: parse_opt_f32(cols[9]),
                clock_core_mhz: parse_opt_u32(cols[10]),
                clock_mem_mhz: parse_opt_u32(cols[11]),
                fan_speed_pct: parse_opt_f32(cols[12]),
                pstate: parse_opt_str(cols[13]),
                pcie_gen: parse_opt_str(cols[14]),
                pcie_width: parse_opt_str(cols[15]),
                resolution: None,
                refresh_hz: None,
                sensors_source: "nvidia-smi".to_string(),
            });
        }

        if devices.is_empty() {
            return None;
        }

        // Опрос процессов на GPU (compute + graphics)
        let mut processes = Vec::new();
        if let Ok(p_out) = Command::new("nvidia-smi")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "--query-compute-apps=pid,process_name,used_memory",
                "--format=csv,noheader,nounits",
            ])
            .output()
        {
            if p_out.status.success() {
                let text = String::from_utf8_lossy(&p_out.stdout);
                for line in text.lines() {
                    let cols: Vec<&str> = line.split(',').collect();
                    if cols.len() < 3 {
                        continue;
                    }
                    let Some(pid) = parse_opt_u32(cols[0]) else {
                        continue;
                    };
                    let raw_name = cols[1].trim();
                    let short_name = raw_name
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(raw_name)
                        .to_string();
                    processes.push(GpuProcessUsage {
                        pid,
                        process_name: short_name,
                        vram_mb: parse_opt_f64(cols[2]).unwrap_or(0.0),
                        engine: "Compute".to_string(),
                    });
                }
            }
        }

        // Подтягиваем разрешение и частоту экрана (кэшировано на 10 сек)
        let disp = get_cached_display_modes();
        for d in &mut devices {
            apply_display_mode(d, &disp);
        }

        Some((devices, processes))
    }

    /// Универсальный опрос для AMD / Intel / систем без nvidia-smi:
    /// читает 64-битный объём VRAM из реестра (HardwareInformation.qwMemorySize / MemorySize),
    /// обходя ограничение 4 ГБ (uint32) в Win32_VideoController.AdapterRAM.
    fn query_wmi_video_controllers() -> Vec<GpuDeviceInfo> {
        let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$regAdapters = @()
$classPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'
Get-ChildItem -Path $classPath -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d{4}$' } | ForEach-Object {
    try {
        $p = Get-ItemProperty -Path $_.PSPath -ErrorAction Stop
        $desc = if ($p.DriverDesc) { [string]$p.DriverDesc } else { "" }
        $matchId = if ($p.MatchingDeviceId) { [string]$p.MatchingDeviceId } else { "" }
        [uint64]$memBytes = 0
        if ($null -ne $p.'HardwareInformation.qwMemorySize') {
            $raw = $p.'HardwareInformation.qwMemorySize'
            if ($raw -is [byte[]]) {
                if ($raw.Length -ge 8) { $memBytes = [System.BitConverter]::ToUInt64($raw, 0) }
                elseif ($raw.Length -ge 4) { $memBytes = [uint64][System.BitConverter]::ToUInt32($raw, 0) }
            } else {
                try { $memBytes = [uint64]$raw } catch {}
            }
        }
        if ($memBytes -eq 0 -and $null -ne $p.'HardwareInformation.MemorySize') {
            $raw = $p.'HardwareInformation.MemorySize'
            if ($raw -is [byte[]]) {
                if ($raw.Length -ge 8) { $memBytes = [System.BitConverter]::ToUInt64($raw, 0) }
                elseif ($raw.Length -ge 4) { $memBytes = [uint64][System.BitConverter]::ToUInt32($raw, 0) }
            } else {
                try { $memBytes = [uint64]$raw } catch {}
            }
        }
        if ($desc -or $matchId) {
            $regAdapters += [PSCustomObject]@{ Desc = $desc; MatchId = $matchId; MemBytes = $memBytes }
        }
    } catch {}
}

$usedReg = @{}
Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object {
    $name = if ($_.Name) { [string]$_.Name } else { "" }
    $pnp = if ($_.PNPDeviceID) { [string]$_.PNPDeviceID } else { "" }
    [uint64]$vramBytes = 0
    $idxMatch = -1
    for ($i = 0; $i -lt $regAdapters.Count; $i++) {
        if ($usedReg.ContainsKey($i)) { continue }
        $ra = $regAdapters[$i]
        if ($ra.MatchId -and $pnp -and $pnp.StartsWith($ra.MatchId, [System.StringComparison]::OrdinalIgnoreCase)) {
            $idxMatch = $i
            break
        }
    }
    if ($idxMatch -lt 0) {
        for ($i = 0; $i -lt $regAdapters.Count; $i++) {
            if ($usedReg.ContainsKey($i)) { continue }
            $ra = $regAdapters[$i]
            if ($ra.Desc -and $name -and $ra.Desc.Equals($name, [System.StringComparison]::OrdinalIgnoreCase)) {
                $idxMatch = $i
                break
            }
        }
    }
    if ($idxMatch -ge 0) {
        $usedReg[$idxMatch] = $true
        $vramBytes = $regAdapters[$idxMatch].MemBytes
    }
    if ($vramBytes -eq 0 -and $_.AdapterRAM) {
        $vramBytes = [uint64]$_.AdapterRAM
    }
    $ramMb = if ($vramBytes -gt 0) { [math]::Round($vramBytes / 1MB) } else { "" }
    $res = if ($_.CurrentHorizontalResolution -and $_.CurrentVerticalResolution) { "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" } else { "" }
    $hz = if ($_.CurrentRefreshRate -and $_.CurrentRefreshRate -gt 0) { $_.CurrentRefreshRate } else { "" }
    "$name|$($_.DriverVersion)|$ramMb|$res|$hz"
}"#;

        let Ok(out) = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
        else {
            return Vec::new();
        };

        if !out.status.success() {
            return Vec::new();
        }

        let text = String::from_utf8_lossy(&out.stdout);
        let mut devices = Vec::new();

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cols: Vec<&str> = trimmed.split('|').collect();
            if cols.len() < 5 {
                continue;
            }
            let name = cols[0].trim().to_string();
            if name.is_empty() {
                continue;
            }
            devices.push(GpuDeviceInfo {
                index: devices.len() as u32,
                vendor: detect_vendor(&name),
                name,
                driver_version: cols[1].trim().to_string(),
                utilization_gpu: None,
                utilization_mem: None,
                vram_used_mb: None,
                vram_total_mb: parse_opt_f64(cols[2]),
                temperature_c: None,
                power_draw_w: None,
                power_limit_w: None,
                clock_core_mhz: None,
                clock_mem_mhz: None,
                fan_speed_pct: None,
                pstate: None,
                pcie_gen: None,
                pcie_width: None,
                resolution: parse_opt_str(cols[3]),
                refresh_hz: parse_opt_u32(cols[4]),
                sensors_source: "Windows Registry / WMI".to_string(),
            });
        }

        // Дискретная видеокарта (с большим объёмом VRAM) отображается первой
        devices.sort_by(|a, b| {
            let va = a.vram_total_mb.unwrap_or(0.0);
            let vb = b.vram_total_mb.unwrap_or(0.0);
            vb.partial_cmp(&va).unwrap_or(std::cmp::Ordering::Equal)
        });
        for (idx, d) in devices.iter_mut().enumerate() {
            d.index = idx as u32;
        }

        if let Some(first) = devices.first_mut() {
            if first.resolution.is_none() || first.refresh_hz.is_none() {
                let disp = get_cached_display_modes();
                apply_display_mode(first, &disp);
            }
        }

        devices
    }

    /// Единый вызов языконезависимых CIM-счётчиков Windows для AMD / Intel / NVIDIA
    /// (работает на русской и любой другой локали Windows, в отличие от Get-Counter):
    /// возвращает (общая загрузка GPU %, занятая VRAM МБ, список процессов по VRAM).
    fn query_windows_gpu_counters() -> (Option<f32>, Option<f64>, Vec<GpuProcessUsage>) {
        let script = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$util = ""
try {
    $eng = Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -ErrorAction SilentlyContinue
    if ($eng) {
        $groups = @{}
        foreach ($s in $eng) {
            if ($s.Name -match 'engtype_([A-Za-z0-9_]+)') {
                $t = $matches[1]
                $v = [double]$s.UtilizationPercentage
                if ($groups.ContainsKey($t)) { $groups[$t] += $v } else { $groups[$t] = $v }
            }
        }
        $maxVal = 0.0
        foreach ($v in $groups.Values) {
            if ($v -gt $maxVal) { $maxVal = $v }
        }
        $util = [math]::Round([math]::Min(100.0, [math]::Max(0.0, $maxVal)), 1)
    }
} catch {}

$usedMb = ""
try {
    $mem = Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory -ErrorAction SilentlyContinue
    if ($mem) {
        $best = ($mem | Measure-Object DedicatedUsage -Maximum).Maximum
        if ($best -gt 0) {
            $usedMb = [math]::Round($best / 1MB, 1)
        }
    }
} catch {}

Write-Output "META|$util|$usedMb"

try {
    $pm = Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory -ErrorAction SilentlyContinue
    if ($pm) {
        $byPid = @{}
        foreach ($s in $pm) {
            $bytes = [double]$s.DedicatedUsage
            if ($bytes -le 0) { continue }
            if ($s.Name -match 'pid_(\d+)_') {
                $id = [int]$matches[1]
                if ($id -le 0) { continue }
                if ($byPid.ContainsKey($id)) { $byPid[$id] += $bytes } else { $byPid[$id] = $bytes }
            }
        }
        $byPid.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 25 | ForEach-Object {
            $mb = [math]::Round($_.Value / 1MB, 1)
            if ($mb -ge 1) {
                $pname = (Get-Process -Id $_.Key -ErrorAction SilentlyContinue).ProcessName
                if ($pname) {
                    Write-Output "PROC|$($_.Key)|$pname.exe|$mb"
                }
            }
        }
    }
} catch {}"#;

        let Ok(out) = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
        else {
            return (None, None, Vec::new());
        };

        if !out.status.success() {
            return (None, None, Vec::new());
        }

        let mut util: Option<f32> = None;
        let mut used_mb: Option<f64> = None;
        let mut proc_map: HashMap<u32, GpuProcessUsage> = HashMap::new();

        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("META|") {
                let cols: Vec<&str> = rest.split('|').collect();
                if cols.len() >= 2 {
                    util = parse_opt_f32(cols[0]).map(|v| v.clamp(0.0, 100.0));
                    used_mb = parse_opt_f64(cols[1]);
                }
            } else if let Some(rest) = trimmed.strip_prefix("PROC|") {
                let cols: Vec<&str> = rest.split('|').collect();
                if cols.len() >= 3 {
                    if let (Some(pid), Some(mb)) = (parse_opt_u32(cols[0]), parse_opt_f64(cols[2])) {
                        let name = cols[1].trim().to_string();
                        proc_map.insert(
                            pid,
                            GpuProcessUsage {
                                pid,
                                process_name: name,
                                vram_mb: mb,
                                engine: "3D / Video".to_string(),
                            },
                        );
                    }
                }
            }
        }

        let mut processes: Vec<GpuProcessUsage> = proc_map.into_values().collect();
        processes.sort_by(|a, b| {
            b.vram_mb
                .partial_cmp(&a.vram_mb)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        (util, used_mb, processes)
    }

    pub fn collect_gpu_snapshot() -> GpuSnapshot {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        if let Some((devices, processes)) = query_nvidia_smi() {
            return GpuSnapshot {
                timestamp,
                devices,
                processes,
                note: None,
            };
        }

        let mut devices = query_wmi_video_controllers();
        let (util, used_mb, processes) = query_windows_gpu_counters();

        if let Some(first) = devices.first_mut() {
            if let Some(u) = util {
                first.utilization_gpu = Some(u);
            }
            if let Some(used) = used_mb {
                // Ограничиваем, чтобы занятая VRAM не превышала общий объём из-за shared-сегментов
                if let Some(total) = first.vram_total_mb {
                    if total > 0.0 {
                        first.vram_used_mb = Some(used.min(total));
                    } else {
                        first.vram_used_mb = Some(used);
                    }
                } else {
                    first.vram_used_mb = Some(used);
                }
            }
        }

        let note = if devices.is_empty() {
            Some("Видеокарты не обнаружены через nvidia-smi или Win32_VideoController.".to_string())
        } else {
            let vendor = devices[0].vendor.as_str();
            if vendor == "AMD" {
                Some(
                    "Режим AMD / Windows GPU Counters: объём VRAM читается из 64-битного реестра (без лимита 4 ГБ), загрузка, занятая VRAM и процессы — из счётчиков Windows. Температура, частоты, питание и обороты вентилятора для AMD доступны только через драйвер Adrenalin / ADL SDK."
                        .to_string(),
                )
            } else {
                Some(
                    "Показаны данные Windows Registry (64-bit VRAM) и счётчиков GPU Engine. Для температуры, частот, питания и оборотов вентилятора требуется утилита производителя (nvidia-smi / ADL / IGCL)."
                        .to_string(),
                )
            }
        };

        GpuSnapshot {
            timestamp,
            devices,
            processes,
            note,
        }
    }
}

pub fn collect_gpu_snapshot() -> GpuSnapshot {
    #[cfg(target_os = "windows")]
    {
        win_gpu::collect_gpu_snapshot()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        GpuSnapshot {
            timestamp,
            devices: Vec::new(),
            processes: Vec::new(),
            note: Some("Аппаратный опрос GPU поддерживается на Windows.".to_string()),
        }
    }
}
