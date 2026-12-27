use crate::models::{GpuDeviceInfo, GpuProcessUsage, GpuSnapshot};

#[cfg(target_os = "windows")]
mod win_gpu {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn parse_opt_f32(s: &str) -> Option<f32> {
        let t = s.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("[N/A]") || t.eq_ignore_ascii_case("N/A") {
            return None;
        }
        t.parse::<f32>().ok()
    }

    fn parse_opt_f64(s: &str) -> Option<f64> {
        let t = s.trim();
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
        t.parse::<u32>().ok()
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
        if l.contains("nvidia") || l.contains("geforce") || l.contains("rtx") || l.contains("gtx") || l.contains("quadro") {
            "NVIDIA".to_string()
        } else if l.contains("amd") || l.contains("radeon") {
            "AMD".to_string()
        } else if l.contains("intel") || l.contains("arc") || l.contains("iris") || l.contains("uhd") {
            "Intel".to_string()
        } else {
            "GPU".to_string()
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

        Some((devices, processes))
    }

    /// Универсальный fallback для AMD / Intel / систем без nvidia-smi через Win32_VideoController (CIM).
    fn query_wmi_video_controllers() -> Vec<GpuDeviceInfo> {
        let script = r#"Get-CimInstance Win32_VideoController | ForEach-Object {
            $ram = if ($_.AdapterRAM) { [math]::Round($_.AdapterRAM / 1MB) } else { "" };
            $res = if ($_.CurrentHorizontalResolution -and $_.CurrentVerticalResolution) { "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" } else { "" };
            "$($_.Name)|$($_.DriverVersion)|$ram|$res|$($_.CurrentRefreshRate)"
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
                sensors_source: "Win32_VideoController".to_string(),
            });
        }

        devices
    }

    /// Общая загрузка GPU (работает для AMD, Intel и NVIDIA) через Windows Performance Counter.
    fn query_windows_gpu_utilization() -> Option<f32> {
        let script = r#"$s = (Get-Counter '\GPU Engine(*engtype_3D)\Utilization Percentage' -ErrorAction SilentlyContinue).CounterSamples; if ($s) { [math]::Round(($s | Measure-Object CookedValue -Sum).Sum, 1) }"#;
        let out = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .ok()?;

        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout).trim().replace(',', ".");
        text.parse::<f32>().ok().map(|v| v.clamp(0.0, 100.0))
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
        if let Some(util) = query_windows_gpu_utilization() {
            if let Some(first) = devices.first_mut() {
                first.utilization_gpu = Some(util);
            }
        }

        let note = if devices.is_empty() {
            Some("Видеокарты не обнаружены через nvidia-smi или Win32_VideoController.".to_string())
        } else {
            Some(
                "Показаны данные Windows WMI / GPU Engine. Для температуры, частот, питания и VRAM по процессам на NVIDIA требуется nvidia-smi."
                    .to_string(),
            )
        };

        GpuSnapshot {
            timestamp,
            devices,
            processes: Vec::new(),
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
