use crate::models::{
    NetworkDiagnostics, NetworkHealthStatus, NetworkIncident, ProbeHopStatus, WifiLinkInfo,
};
use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SESSION_INCIDENTS: usize = 30;
const EVENT_CACHE_TTL: Duration = Duration::from_secs(15);

pub struct NetworkDiagState {
    last_status: Option<NetworkHealthStatus>,
    active_outage_start_ms: Option<u64>,
    active_outage_title: Option<String>,
    active_outage_detail: Option<String>,
    last_ssid: Option<String>,
    session_incidents: VecDeque<NetworkIncident>,
    cached_events: Vec<NetworkIncident>,
    last_event_fetch: Option<Instant>,
    event_log_supported: bool,
    incident_seq: u64,
}

impl NetworkDiagState {
    pub fn new() -> Self {
        Self {
            last_status: None,
            active_outage_start_ms: None,
            active_outage_title: None,
            active_outage_detail: None,
            last_ssid: None,
            session_incidents: VecDeque::with_capacity(MAX_SESSION_INCIDENTS),
            cached_events: Vec::new(),
            last_event_fetch: None,
            event_log_supported: cfg!(target_os = "windows"),
            incident_seq: 1,
        }
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
mod win_diag {
    use super::*;
    use std::ffi::OsStr;
    use std::mem::{size_of, transmute_copy, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

    const PROBE_TIMEOUT_MS: u32 = 1000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemTimeWin {
        w_year: u16,
        w_month: u16,
        w_day_of_week: u16,
        w_day: u16,
        w_hour: u16,
        w_minute: u16,
        w_second: u16,
        w_milliseconds: u16,
    }

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut core::ffi::c_void,
        options: IpOptionInformation,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }

    #[repr(C)]
    struct MibIfRow {
        wsz_name: [u16; 256],
        dw_index: u32,
        dw_type: u32,
        dw_mtu: u32,
        dw_speed: u32,
        dw_phys_addr_len: u32,
        b_phys_addr: [u8; 8],
        dw_admin_status: u32,
        dw_oper_status: u32,
        dw_last_change: u32,
        dw_in_octets: u32,
        dw_in_ucast_pkts: u32,
        dw_in_nucast_pkts: u32,
        dw_in_discards: u32,
        dw_in_errors: u32,
        dw_in_unknown_protos: u32,
        dw_out_octets: u32,
        dw_out_ucast_pkts: u32,
        dw_out_nucast_pkts: u32,
        dw_out_discards: u32,
        dw_out_errors: u32,
        dw_out_qlen: u32,
        dw_descr_len: u32,
        b_descr: [u8; 256],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut core::ffi::c_void;
        fn FreeLibrary(h_lib_module: *mut core::ffi::c_void) -> i32;
        fn GetProcAddress(
            h_module: *mut core::ffi::c_void,
            lp_proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
        fn GetLocalTime(lp_system_time: *mut SystemTimeWin);
        fn SystemTimeToTzSpecificLocalTime(
            lp_time_zone_information: *const core::ffi::c_void,
            lp_universal_time: *const SystemTimeWin,
            lp_local_time: *mut SystemTimeWin,
        ) -> i32;
        fn SystemTimeToFileTime(
            lp_system_time: *const SystemTimeWin,
            lp_file_time: *mut u64,
        ) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> *mut core::ffi::c_void;
        fn IcmpCloseHandle(icmp_handle: *mut core::ffi::c_void) -> i32;
        fn IcmpSendEcho(
            icmp_handle: *mut core::ffi::c_void,
            destination_address: u32,
            request_data: *mut core::ffi::c_void,
            request_size: u16,
            request_options: *const core::ffi::c_void,
            reply_buffer: *mut core::ffi::c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn GetBestRoute(
            dw_dest_addr: u32,
            dw_source_addr: u32,
            p_best_route: *mut MibIpForwardRow,
        ) -> u32;
        fn GetIpForwardTable(
            p_ip_forward_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
        ) -> u32;
        fn GetIfEntry(p_if_row: *mut MibIfRow) -> u32;
        fn GetIfTable(p_if_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn wide_buf_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    }

    unsafe fn get_proc<T: Copy>(module: *mut core::ffi::c_void, name: &'static [u8]) -> Option<T> {
        let p = GetProcAddress(module, name.as_ptr());
        if p.is_null() {
            None
        } else {
            Some(transmute_copy::<*mut core::ffi::c_void, T>(&p))
        }
    }

    struct LibGuard(*mut core::ffi::c_void);
    impl Drop for LibGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    pub fn local_time_hhmmss() -> String {
        unsafe {
            let mut st: SystemTimeWin = zeroed();
            GetLocalTime(&mut st);
            format!("{:02}:{:02}:{:02}", st.w_hour, st.w_minute, st.w_second)
        }
    }

    fn parse_iso_utc_to_local_and_ms(iso: &str) -> (u64, String) {
        // Формат Windows XML: "2026-12-27T18:45:12.1234567Z"
        let trimmed = iso.trim();
        let date_part = trimmed.get(0..10).unwrap_or("");
        let time_part = trimmed.get(11..19).unwrap_or("");
        let mut dp = date_part.split('-');
        let mut tp = time_part.split(':');
        let year = dp.next().and_then(|v| v.parse::<u16>().ok());
        let month = dp.next().and_then(|v| v.parse::<u16>().ok());
        let day = dp.next().and_then(|v| v.parse::<u16>().ok());
        let hour = tp.next().and_then(|v| v.parse::<u16>().ok());
        let min = tp.next().and_then(|v| v.parse::<u16>().ok());
        let sec = tp.next().and_then(|v| v.parse::<u16>().ok());

        if let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) =
            (year, month, day, hour, min, sec)
        {
            unsafe {
                let utc = SystemTimeWin {
                    w_year: y,
                    w_month: mo,
                    w_day_of_week: 0,
                    w_day: d,
                    w_hour: h,
                    w_minute: mi,
                    w_second: s,
                    w_milliseconds: 0,
                };
                let mut local: SystemTimeWin = zeroed();
                let label = if SystemTimeToTzSpecificLocalTime(null(), &utc, &mut local) != 0 {
                    format!(
                        "{:02}.{:02} {:02}:{:02}:{:02}",
                        local.w_day, local.w_month, local.w_hour, local.w_minute, local.w_second
                    )
                } else {
                    format!("{:02}.{:02} {:02}:{:02}:{:02}", d, mo, h, mi, s)
                };

                let mut ft: u64 = 0;
                let epoch_ms = if SystemTimeToFileTime(&utc, &mut ft) != 0 {
                    // FILETIME = 100-ns интервалы с 1601-01-01; до 1970-01-01 = 11644473600 сек
                    let unix_100ns = ft.saturating_sub(116_444_736_000_000_000);
                    unix_100ns / 10_000
                } else {
                    now_epoch_ms()
                };
                return (epoch_ms, label);
            }
        }
        (now_epoch_ms(), local_time_hhmmss())
    }

    fn format_ipv4(raw: u32) -> String {
        let b = raw.to_ne_bytes();
        format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
    }

    struct ActiveRouteInfo {
        gateway_ip: Option<String>,
        gateway_raw: Option<u32>,
        adapter_name: Option<String>,
        if_type: Option<u32>,
        link_speed_mbps: Option<u32>,
        oper_up: bool,
        vpn_active: bool,
        vpn_name: Option<String>,
    }

    #[derive(Clone)]
    struct IfMeta {
        index: u32,
        if_type: u32,
        speed_mbps: Option<u32>,
        oper_up: bool,
        descr: String,
        is_vpn: bool,
        is_vm_or_loopback: bool,
    }

    fn is_vpn_descr(descr: &str) -> bool {
        let d = descr.to_lowercase();
        if d.contains("wan miniport") && d.contains("pppoe") {
            return false;
        }
        const VPN_PATTERNS: &[&str] = &[
            "cloudflare",
            "warp",
            "wintun",
            "wireguard",
            "tap-windows",
            "tap-",
            "openvpn",
            "amnezia",
            "sing-box",
            "singbox",
            "nekoray",
            "nekobox",
            "v2ray",
            "xray",
            "clash",
            "mihomo",
            "tailscale",
            "zerotier",
            "radmin",
            "hamachi",
            "nordlynx",
            "protonvpn",
            "mullvad",
            "adguard",
            "outline",
            "shadowsocks",
            "softether",
            "fortinet",
            "anyconnect",
            "globalprotect",
            "juniper",
            "pulse secure",
            "pritunl",
            "psiphon",
            "windscribe",
            "kaspersky vpn",
            "wan miniport",
            "tunnel",
            "utun",
            "tun0",
            "tun-",
            "vpn",
        ];
        VPN_PATTERNS.iter().any(|p| d.contains(p))
    }

    fn is_vm_or_loopback_descr(descr: &str) -> bool {
        let d = descr.to_lowercase();
        const VIRTUAL_PATTERNS: &[&str] = &[
            "loopback",
            "hyper-v",
            "vethernet",
            "virtualbox",
            "vbox",
            "vmware",
            "wsl",
            "wi-fi direct",
            "teredo",
            "6to4",
            "isatap",
            "kernel debug",
            "km-test",
            "npcap",
            "lightweight filter",
            "qos packet scheduler",
        ];
        VIRTUAL_PATTERNS.iter().any(|p| d.contains(p))
    }

    fn meta_from_if_row(row: &MibIfRow) -> IfMeta {
        let dlen = (row.dw_descr_len as usize).min(row.b_descr.len());
        let descr = String::from_utf8_lossy(&row.b_descr[..dlen])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        let speed_mbps = if row.dw_speed > 0 && row.dw_speed < u32::MAX {
            Some((row.dw_speed / 1_000_000).max(1))
        } else {
            None
        };
        let oper_up = row.dw_oper_status == 4 || row.dw_oper_status == 5;
        let is_vpn = row.dw_type == 53 || row.dw_type == 131 || is_vpn_descr(&descr);
        let is_vm_or_loopback = row.dw_type == 24 || is_vm_or_loopback_descr(&descr);
        IfMeta {
            index: row.dw_index,
            if_type: row.dw_type,
            speed_mbps,
            oper_up,
            descr,
            is_vpn,
            is_vm_or_loopback,
        }
    }

    fn is_bad_gateway_ip(ip_raw: u32) -> bool {
        if ip_raw == 0 {
            return true;
        }
        let b = ip_raw.to_ne_bytes();
        b[0] == 127 || (b[0] == 169 && b[1] == 254)
    }

    fn if_type_prio(if_type: u32) -> u8 {
        match if_type {
            6 | 71 => 0,     // Ethernet / Wi-Fi
            243 | 244 => 1,  // WWAN / LTE
            23 => 2,         // PPP / PPPoE
            _ => 3,
        }
    }

    fn query_active_route() -> ActiveRouteInfo {
        unsafe {
            // 1. Читаем все сетевые интерфейсы Windows одним вызовом
            let mut ifaces: Vec<IfMeta> = Vec::new();
            let mut if_size: u32 = 0;
            let _ = GetIfTable(null_mut(), &mut if_size, 1);
            if if_size >= 4 && if_size <= 2 * 1024 * 1024 {
                let mut if_buf = vec![0u8; if_size as usize];
                if GetIfTable(if_buf.as_mut_ptr(), &mut if_size, 1) == 0 {
                    let row_size = size_of::<MibIfRow>();
                    let max_entries = (if_buf.len().saturating_sub(4)) / row_size;
                    let count = (*(if_buf.as_ptr() as *const u32) as usize).min(max_entries);
                    let rows_ptr = if_buf.as_ptr().add(4) as *const MibIfRow;
                    ifaces.reserve(count);
                    for i in 0..count {
                        let row = std::ptr::read_unaligned(rows_ptr.add(i));
                        ifaces.push(meta_from_if_row(&row));
                    }
                }
            }

            let lookup_if = |idx: u32| -> Option<IfMeta> {
                if let Some(found) = ifaces.iter().find(|m| m.index == idx) {
                    return Some(found.clone());
                }
                let mut if_row: MibIfRow = zeroed();
                if_row.dw_index = idx;
                if GetIfEntry(&mut if_row) == 0 {
                    Some(meta_from_if_row(&if_row))
                } else {
                    None
                }
            };

            // 2. Определяем, куда сейчас идёт интернет-трафик (часто на VPN-туннель вроде Cloudflare WARP)
            let mut vpn_name: Option<String> = None;
            let mut best: MibIpForwardRow = zeroed();
            let probe_dest = u32::from_ne_bytes([77, 88, 8, 8]);
            let best_row = if GetBestRoute(probe_dest, 0, &mut best) == 0 && best.dw_forward_if_index != 0 {
                if let Some(meta) = lookup_if(best.dw_forward_if_index) {
                    if meta.is_vpn && meta.oper_up {
                        vpn_name = Some(if meta.descr.is_empty() {
                            "VPN / Туннель".to_string()
                        } else {
                            meta.descr.clone()
                        });
                    }
                    Some((best, meta))
                } else {
                    None
                }
            } else {
                None
            };

            // 3. Сканируем таблицу маршрутизации в поиске РЕАЛЬНОГО физического шлюза (роутера)
            let mut phys_route_cand: Option<((u8, u8, u8, u32), MibIpForwardRow, IfMeta)> = None;
            let mut fwd_size: u32 = 0;
            let _ = GetIpForwardTable(null_mut(), &mut fwd_size, 1);
            if fwd_size >= 4 && fwd_size <= 1024 * 1024 {
                let mut fwd_buf = vec![0u8; fwd_size as usize];
                if GetIpForwardTable(fwd_buf.as_mut_ptr(), &mut fwd_size, 1) == 0 {
                    let row_size = size_of::<MibIpForwardRow>();
                    let max_rows = (fwd_buf.len().saturating_sub(4)) / row_size;
                    let count = (*(fwd_buf.as_ptr() as *const u32) as usize).min(max_rows);
                    let rows_ptr = fwd_buf.as_ptr().add(4) as *const MibIpForwardRow;
                    let split_half_dest = u32::from_ne_bytes([128, 0, 0, 0]);

                    for i in 0..count {
                        let r = std::ptr::read_unaligned(rows_ptr.add(i));
                        if r.dw_forward_if_index == 0 {
                            continue;
                        }
                        let Some(meta) = lookup_if(r.dw_forward_if_index) else {
                            continue;
                        };

                        // Отслеживаем активные VPN/туннели (0.0.0.0/0, 0.0.0.0/1 или 128.0.0.0/1)
                        if meta.is_vpn
                            && meta.oper_up
                            && (r.dw_forward_dest == 0 || r.dw_forward_dest == split_half_dest)
                            && vpn_name.is_none()
                        {
                            vpn_name = Some(if meta.descr.is_empty() {
                                "VPN / Туннель".to_string()
                            } else {
                                meta.descr.clone()
                            });
                        }

                        // Отбираем реальный физический маршрут по умолчанию 0.0.0.0/0 (без VPN и VM)
                        if r.dw_forward_dest == 0
                            && r.dw_forward_mask == 0
                            && !meta.is_vpn
                            && !meta.is_vm_or_loopback
                        {
                            let rank = (
                                if meta.oper_up { 0u8 } else { 1u8 },
                                if is_bad_gateway_ip(r.dw_forward_next_hop) {
                                    1u8
                                } else {
                                    0u8
                                },
                                if_type_prio(meta.if_type),
                                r.dw_forward_metric1,
                            );
                            let replace = match &phys_route_cand {
                                Some((cur_rank, _, _)) => rank < *cur_rank,
                                None => true,
                            };
                            if replace {
                                phys_route_cand = Some((rank, r, meta));
                            }
                        }
                    }
                }
            }

            if let Some((_, row, meta)) = phys_route_cand {
                let gw_raw = if !is_bad_gateway_ip(row.dw_forward_next_hop) {
                    Some(row.dw_forward_next_hop)
                } else {
                    None
                };
                return ActiveRouteInfo {
                    gateway_ip: gw_raw.map(format_ipv4),
                    gateway_raw: gw_raw,
                    adapter_name: if meta.descr.is_empty() {
                        None
                    } else {
                        Some(meta.descr)
                    },
                    if_type: Some(meta.if_type),
                    link_speed_mbps: meta.speed_mbps,
                    oper_up: meta.oper_up,
                    vpn_active: vpn_name.is_some(),
                    vpn_name,
                };
            }

            // 4. Запасной вариант: если VPN убрал физический 0.0.0.0/0, ищем живой физический адаптер в GetIfTable
            let mut phys_if_cand: Option<((u8, u8), IfMeta)> = None;
            for meta in &ifaces {
                if !meta.is_vpn
                    && !meta.is_vm_or_loopback
                    && matches!(meta.if_type, 6 | 71 | 243 | 244)
                {
                    let rank = (
                        if meta.oper_up { 0u8 } else { 1u8 },
                        if_type_prio(meta.if_type),
                    );
                    let replace = match &phys_if_cand {
                        Some((cur_rank, _)) => rank < *cur_rank,
                        None => true,
                    };
                    if replace {
                        phys_if_cand = Some((rank, meta.clone()));
                    }
                }
            }
            if let Some((_, ref meta)) = phys_if_cand {
                if meta.oper_up {
                    return ActiveRouteInfo {
                        gateway_ip: None,
                        gateway_raw: None,
                        adapter_name: if meta.descr.is_empty() {
                            None
                        } else {
                            Some(meta.descr.clone())
                        },
                        if_type: Some(meta.if_type),
                        link_speed_mbps: meta.speed_mbps,
                        oper_up: true,
                        vpn_active: vpn_name.is_some(),
                        vpn_name,
                    };
                }
            }

            // 5. Последний fallback: маршрут от GetBestRoute (например, внутри виртуальной машины Hyper-V/VMware)
            if let Some((row, meta)) = best_row {
                if !meta.is_vpn && meta.if_type != 24 {
                    let gw_raw = if !is_bad_gateway_ip(row.dw_forward_next_hop) {
                        Some(row.dw_forward_next_hop)
                    } else {
                        None
                    };
                    return ActiveRouteInfo {
                        gateway_ip: gw_raw.map(format_ipv4),
                        gateway_raw: gw_raw,
                        adapter_name: if meta.descr.is_empty() {
                            None
                        } else {
                            Some(meta.descr)
                        },
                        if_type: Some(meta.if_type),
                        link_speed_mbps: meta.speed_mbps,
                        oper_up: meta.oper_up,
                        vpn_active: vpn_name.is_some(),
                        vpn_name,
                    };
                }
            }

            // Если нет ни одного активного маршрута, отдаём информацию об отключённом физическом интерфейсе
            if let Some((_, meta)) = phys_if_cand {
                return ActiveRouteInfo {
                    gateway_ip: None,
                    gateway_raw: None,
                    adapter_name: if meta.descr.is_empty() {
                        None
                    } else {
                        Some(meta.descr)
                    },
                    if_type: Some(meta.if_type),
                    link_speed_mbps: meta.speed_mbps,
                    oper_up: meta.oper_up,
                    vpn_active: vpn_name.is_some(),
                    vpn_name,
                };
            }
        }

        ActiveRouteInfo {
            gateway_ip: None,
            gateway_raw: None,
            adapter_name: None,
            if_type: None,
            link_speed_mbps: None,
            oper_up: false,
            vpn_active: false,
            vpn_name: None,
        }
    }

    fn ping_ipv4(ip_raw: u32, timeout_ms: u32) -> Result<u32, String> {
        unsafe {
            let icmp = IcmpCreateFile();
            if icmp.is_null() || icmp == INVALID_HANDLE_VALUE {
                return Err("Не удалось инициализировать ICMP".to_string());
            }

            let mut payload = *b"RMNETCHK";
            let mut reply_buf = vec![0u8; 256];
            let ret = IcmpSendEcho(
                icmp,
                ip_raw,
                payload.as_mut_ptr() as *mut _,
                payload.len() as u16,
                null(),
                reply_buf.as_mut_ptr() as *mut _,
                reply_buf.len() as u32,
                timeout_ms,
            );
            let _ = IcmpCloseHandle(icmp);

            if ret > 0 {
                let reply = std::ptr::read_unaligned(reply_buf.as_ptr() as *const IcmpEchoReply);
                if reply.status == 0 {
                    return Ok(reply.round_trip_time);
                }
                return Err(match reply.status {
                    11010 => "Таймаут ожидания ответа (Request Timed Out)".to_string(),
                    11002 => "Сеть недоступна (Net Unreachable)".to_string(),
                    11003 => "Узел недоступен (Host Unreachable)".to_string(),
                    11050 => "Общий сбой передачи".to_string(),
                    code => format!("ICMP код {}", code),
                });
            }

            Err("Нет ответа (таймаут)".to_string())
        }
    }

    fn probe_dns_live(domain: &str) -> Result<u32, String> {
        let start = Instant::now();
        let dll_wide = to_wide("dnsapi.dll");
        unsafe {
            let module = LoadLibraryW(dll_wide.as_ptr());
            if module.is_null() {
                return Err("dnsapi.dll недоступна".to_string());
            }
            let _guard = LibGuard(module);

            type FnDnsQueryW = unsafe extern "system" fn(
                *const u16,
                u16,
                u32,
                *mut core::ffi::c_void,
                *mut *mut core::ffi::c_void,
                *mut core::ffi::c_void,
            ) -> i32;
            type FnDnsRecordListFree = unsafe extern "system" fn(*mut core::ffi::c_void, u32);

            let Some(dns_query) = get_proc::<FnDnsQueryW>(module, b"DnsQuery_W\0") else {
                return Err("DnsQuery_W не найдена".to_string());
            };
            let dns_free = get_proc::<FnDnsRecordListFree>(module, b"DnsRecordListFree\0");

            const DNS_TYPE_A: u16 = 1;
            const DNS_QUERY_BYPASS_CACHE: u32 = 0x0000_0008;
            const DNS_QUERY_NO_HOSTS_FILE: u32 = 0x0000_0040;
            const DNS_QUERY_NO_NETBT: u32 = 0x0000_0080;

            let name_wide = to_wide(domain);
            let mut results: *mut core::ffi::c_void = null_mut();
            let status = dns_query(
                name_wide.as_ptr(),
                DNS_TYPE_A,
                DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_HOSTS_FILE | DNS_QUERY_NO_NETBT,
                null_mut(),
                &mut results,
                null_mut(),
            );
            if !results.is_null() {
                if let Some(free_fn) = dns_free {
                    free_fn(results, 1);
                }
            }
            let elapsed = start.elapsed().as_millis() as u32;
            if status == 0 {
                Ok(elapsed)
            } else {
                Err(match status {
                    1460 => "DNS-сервер не ответил вовремя (Timeout)".to_string(),
                    9002 => "Сбой DNS-сервера (SERVFAIL)".to_string(),
                    9501 | 9003 => "Домен не найден (NXDOMAIN)".to_string(),
                    11001 => "Узел не найден / нет связи с DNS".to_string(),
                    code => format!("Ошибка DNS (код {})", code),
                })
            }
        }
    }

    // ---- WLAN API (wlanapi.dll) ----
    #[repr(C)]
    struct WlanInterfaceInfo {
        interface_guid: [u8; 16],
        str_interface_description: [u16; 256],
        is_state: u32,
    }

    #[repr(C)]
    struct WlanInterfaceInfoList {
        dw_number_of_items: u32,
        dw_index: u32,
        interface_info: [WlanInterfaceInfo; 1],
    }

    #[repr(C)]
    struct Dot11Ssid {
        u_ssid_length: u32,
        uc_ssid: [u8; 32],
    }

    #[repr(C)]
    struct WlanAssociationAttributes {
        dot11_ssid: Dot11Ssid,
        dot11_bss_type: u32,
        dot11_bssid: [u8; 6],
        dot11_phy_type: u32,
        u_dot11_phy_index: u32,
        wlan_signal_quality: u32,
        ul_rx_rate: u32,
        ul_tx_rate: u32,
    }

    #[repr(C)]
    struct WlanSecurityAttributes {
        b_security_enabled: i32,
        b_one_x_enabled: i32,
        dot11_auth_algorithm: u32,
        dot11_cipher_algorithm: u32,
    }

    #[repr(C)]
    struct WlanConnectionAttributes {
        is_state: u32,
        wlan_connection_mode: u32,
        str_profile_name: [u16; 256],
        wlan_association_attributes: WlanAssociationAttributes,
        wlan_security_attributes: WlanSecurityAttributes,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WlanPhyRadioState {
        dw_phy_index: u32,
        dot11_software_radio_state: u32,
        dot11_hardware_radio_state: u32,
    }

    #[repr(C)]
    struct WlanRadioState {
        dw_number_of_phys: u32,
        phy_radio_state: [WlanPhyRadioState; 64],
    }

    #[repr(C)]
    struct WlanAvailableNetwork {
        str_profile_name: [u16; 256],
        dot11_ssid: Dot11Ssid,
        dot11_bss_type: u32,
        u_number_of_bssids: u32,
        b_network_connectable: i32,
        wlan_not_connectable_reason: u32,
        u_number_of_phy_types: u32,
        dot11_phy_types: [u32; 8],
        b_more_phy_types: i32,
        wlan_signal_quality: u32,
        b_security_enabled: i32,
        dot11_auth_algorithm: u32,
        dot11_cipher_algorithm: u32,
        dw_flags: u32,
        dw_reserved: u32,
    }

    #[repr(C)]
    struct WlanAvailableNetworkList {
        dw_number_of_items: u32,
        dw_index: u32,
        network: [WlanAvailableNetwork; 1],
    }

    fn wlan_state_label(code: u32) -> &'static str {
        match code {
            0 => "Не готов",
            1 => "Подключён",
            2 => "Ad-Hoc",
            3 => "Отключение...",
            4 => "Отключён",
            5 => "Подключение (ассоциация)",
            6 => "Поиск сетей",
            7 => "Авторизация",
            _ => "Неизвестно",
        }
    }

    fn phy_type_label(phy: u32) -> Option<&'static str> {
        match phy {
            4 => Some("802.11a"),
            5 => Some("802.11b"),
            6 => Some("802.11g"),
            7 => Some("Wi-Fi 4 (802.11n)"),
            8 => Some("Wi-Fi 5 (802.11ac)"),
            9 => Some("WiGig (802.11ad)"),
            10 => Some("Wi-Fi 6 (802.11ax)"),
            11 => Some("Wi-Fi 7 (802.11be)"),
            _ => None,
        }
    }

    fn channel_to_band(ch: u32) -> Option<String> {
        if (1..=14).contains(&ch) {
            Some("2.4 ГГц".to_string())
        } else if (32..=177).contains(&ch) {
            Some("5 ГГц".to_string())
        } else if ch >= 180 {
            Some("6 ГГц".to_string())
        } else {
            None
        }
    }

    fn ssid_to_string(ssid: &Dot11Ssid) -> Option<String> {
        let len = (ssid.u_ssid_length as usize).min(32);
        if len == 0 {
            return None;
        }
        let s = String::from_utf8_lossy(&ssid.uc_ssid[..len]).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn query_wifi_info(last_known_ssid: Option<&str>) -> Option<WifiLinkInfo> {
        let dll_wide = to_wide("wlanapi.dll");
        unsafe {
            let module = LoadLibraryW(dll_wide.as_ptr());
            if module.is_null() {
                return None;
            }
            let _guard = LibGuard(module);

            type FnWlanOpenHandle = unsafe extern "system" fn(
                u32,
                *const core::ffi::c_void,
                *mut u32,
                *mut *mut core::ffi::c_void,
            ) -> u32;
            type FnWlanCloseHandle =
                unsafe extern "system" fn(*mut core::ffi::c_void, *const core::ffi::c_void) -> u32;
            type FnWlanFreeMemory = unsafe extern "system" fn(*mut core::ffi::c_void);
            type FnWlanEnumInterfaces = unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const core::ffi::c_void,
                *mut *mut WlanInterfaceInfoList,
            ) -> u32;
            type FnWlanQueryInterface = unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const [u8; 16],
                u32,
                *const core::ffi::c_void,
                *mut u32,
                *mut *mut core::ffi::c_void,
                *mut u32,
            ) -> u32;
            type FnWlanGetAvailableNetworkList = unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *const [u8; 16],
                u32,
                *const core::ffi::c_void,
                *mut *mut WlanAvailableNetworkList,
            ) -> u32;

            let open_handle = get_proc::<FnWlanOpenHandle>(module, b"WlanOpenHandle\0")?;
            let close_handle = get_proc::<FnWlanCloseHandle>(module, b"WlanCloseHandle\0")?;
            let free_mem = get_proc::<FnWlanFreeMemory>(module, b"WlanFreeMemory\0")?;
            let enum_ifaces = get_proc::<FnWlanEnumInterfaces>(module, b"WlanEnumInterfaces\0")?;
            let query_iface = get_proc::<FnWlanQueryInterface>(module, b"WlanQueryInterface\0")?;
            let get_avail =
                get_proc::<FnWlanGetAvailableNetworkList>(module, b"WlanGetAvailableNetworkList\0");

            let mut neg_ver: u32 = 0;
            let mut client: *mut core::ffi::c_void = null_mut();
            if open_handle(2, null(), &mut neg_ver, &mut client) != 0 || client.is_null() {
                return None;
            }

            let mut list_ptr: *mut WlanInterfaceInfoList = null_mut();
            if enum_ifaces(client, null(), &mut list_ptr) != 0 || list_ptr.is_null() {
                let _ = close_handle(client, null());
                return None;
            }

            let count = (*list_ptr).dw_number_of_items as usize;
            if count == 0 {
                free_mem(list_ptr as *mut _);
                let _ = close_handle(client, null());
                return None;
            }

            // Выбираем подключённый Wi-Fi интерфейс, либо первый найденный
            let mut chosen_idx = 0usize;
            for i in 0..count {
                let info = &*(*list_ptr).interface_info.as_ptr().add(i);
                if info.is_state == 1 {
                    chosen_idx = i;
                    break;
                }
            }

            let iface = std::ptr::read_unaligned((*list_ptr).interface_info.as_ptr().add(chosen_idx));
            let interface_name = wide_buf_to_string(&iface.str_interface_description);
            let state = wlan_state_label(iface.is_state).to_string();
            let guid = iface.interface_guid;
            free_mem(list_ptr as *mut _);

            // Проверка радиомодуля (OpCode 4 = wlan_intf_opcode_radio_state)
            let mut radio_on = true;
            let mut radio_sz: u32 = 0;
            let mut radio_ptr: *mut core::ffi::c_void = null_mut();
            let mut val_type: u32 = 0;
            if query_iface(client, &guid, 4, null(), &mut radio_sz, &mut radio_ptr, &mut val_type)
                == 0
                && !radio_ptr.is_null()
            {
                if radio_sz >= size_of::<u32>() as u32 {
                    let rs_ptr = radio_ptr as *const WlanRadioState;
                    let max_by_size = (radio_sz as usize - size_of::<u32>()) / size_of::<WlanPhyRadioState>();
                    let phys = ((*rs_ptr).dw_number_of_phys as usize).min(64).min(max_by_size);
                    if phys > 0 {
                        radio_on = (0..phys).any(|idx| {
                            let p = std::ptr::read_unaligned((*rs_ptr).phy_radio_state.as_ptr().add(idx));
                            p.dot11_software_radio_state == 1 && p.dot11_hardware_radio_state == 1
                        });
                    }
                }
                free_mem(radio_ptr);
            }

            // Текущее подключение (OpCode 7 = wlan_intf_opcode_current_connection)
            let mut ssid: Option<String> = None;
            let mut bssid: Option<String> = None;
            let mut phy_standard: Option<String> = None;
            let mut signal_pct: Option<u32> = None;
            let mut rx_rate_mbps: Option<u32> = None;
            let mut tx_rate_mbps: Option<u32> = None;

            if iface.is_state == 1 {
                let mut conn_sz: u32 = 0;
                let mut conn_ptr: *mut core::ffi::c_void = null_mut();
                if query_iface(client, &guid, 7, null(), &mut conn_sz, &mut conn_ptr, &mut val_type)
                    == 0
                    && !conn_ptr.is_null()
                {
                    if conn_sz >= size_of::<WlanConnectionAttributes>() as u32 {
                        let ca = std::ptr::read_unaligned(conn_ptr as *const WlanConnectionAttributes);
                        let assoc = &ca.wlan_association_attributes;
                        ssid = ssid_to_string(&assoc.dot11_ssid);
                        let mac = assoc.dot11_bssid;
                        if mac != [0; 6] {
                            bssid = Some(format!(
                                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                            ));
                        }
                        phy_standard = phy_type_label(assoc.dot11_phy_type).map(|s| s.to_string());
                        signal_pct = Some(assoc.wlan_signal_quality.min(100));
                        if assoc.ul_rx_rate > 0 {
                            rx_rate_mbps = Some((assoc.ul_rx_rate / 1000).max(1));
                        }
                        if assoc.ul_tx_rate > 0 {
                            tx_rate_mbps = Some((assoc.ul_tx_rate / 1000).max(1));
                        }
                    }
                    free_mem(conn_ptr);
                }
            }

            // Канал (OpCode 8 = wlan_intf_opcode_channel_number)
            let mut channel: Option<u32> = None;
            let mut band: Option<String> = None;
            if iface.is_state == 1 {
                let mut ch_sz: u32 = 0;
                let mut ch_ptr: *mut core::ffi::c_void = null_mut();
                if query_iface(client, &guid, 8, null(), &mut ch_sz, &mut ch_ptr, &mut val_type)
                    == 0
                    && !ch_ptr.is_null()
                {
                    if ch_sz >= size_of::<u32>() as u32 {
                        let ch = *(ch_ptr as *const u32);
                        if ch > 0 {
                            channel = Some(ch);
                            band = channel_to_band(ch);
                        }
                    }
                    free_mem(ch_ptr);
                }
            }

            // RSSI dBm (OpCode 0x10000102 = wlan_intf_opcode_rssi)
            let mut rssi_dbm: Option<i32> = None;
            if iface.is_state == 1 {
                let mut rssi_sz: u32 = 0;
                let mut rssi_ptr: *mut core::ffi::c_void = null_mut();
                if query_iface(
                    client,
                    &guid,
                    0x1000_0102,
                    null(),
                    &mut rssi_sz,
                    &mut rssi_ptr,
                    &mut val_type,
                ) == 0
                    && !rssi_ptr.is_null()
                {
                    if rssi_sz >= size_of::<i32>() as u32 {
                        let dbm = *(rssi_ptr as *const i32);
                        if (-120..=-5).contains(&dbm) {
                            rssi_dbm = Some(dbm);
                        }
                    }
                    free_mem(rssi_ptr);
                }
            }

            // Кэшированный список видимых сетей в эфире (без активного сканирования = 0 лагов)
            let mut nearby_networks = 0usize;
            let lookup_ssid = ssid.as_deref().or(last_known_ssid);
            let mut target_ssid_visible: Option<bool> = lookup_ssid.map(|_| false);

            if let Some(get_avail_fn) = get_avail {
                let mut net_list: *mut WlanAvailableNetworkList = null_mut();
                if get_avail_fn(client, &guid, 0, null(), &mut net_list) == 0 && !net_list.is_null()
                {
                    let n_count = (*net_list).dw_number_of_items as usize;
                    let mut unique_ssids = std::collections::HashSet::with_capacity(n_count);
                    for i in 0..n_count {
                        let item = std::ptr::read_unaligned((*net_list).network.as_ptr().add(i));
                        if let Some(s) = ssid_to_string(&item.dot11_ssid) {
                            if let Some(target) = lookup_ssid {
                                if s == target {
                                    target_ssid_visible = Some(true);
                                }
                            }
                            unique_ssids.insert(s);
                        }
                    }
                    nearby_networks = unique_ssids.len();
                    free_mem(net_list as *mut _);
                }
            }

            let _ = close_handle(client, null());

            Some(WifiLinkInfo {
                interface_name,
                state,
                radio_on,
                ssid,
                bssid,
                phy_standard,
                band,
                channel,
                signal_pct,
                rssi_dbm,
                rx_rate_mbps,
                tx_rate_mbps,
                nearby_networks,
                target_ssid_visible,
            })
        }
    }

    // ---- Windows Event Log (wevtapi.dll) ----
    fn extract_xml_attr(xml: &str, tag_prefix: &str, attr: &str) -> Option<String> {
        let start = xml.find(tag_prefix)?;
        let slice = &xml[start..];
        let tag_end = slice.find('>')?;
        let tag_header = &slice[..tag_end];
        for quote in ['\'', '"'] {
            let pat = format!("{}={}", attr, quote);
            if let Some(pos) = tag_header.find(&pat) {
                let rest = &tag_header[pos + pat.len()..];
                if let Some(end_q) = rest.find(quote) {
                    return Some(rest[..end_q].to_string());
                }
            }
        }
        None
    }

    fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
        let open = format!("<{}>", tag);
        let close = format!("</{}>", tag);
        let s = xml.find(&open)? + open.len();
        let e = xml[s..].find(&close)?;
        Some(xml[s..s + e].trim().to_string())
    }

    fn extract_event_data(xml: &str, name: &str) -> Option<String> {
        for quote in ['\'', '"'] {
            let pat = format!("<Data Name={}{}{}>", quote, name, quote);
            if let Some(pos) = xml.find(&pat) {
                let rest = &xml[pos + pat.len()..];
                if let Some(end) = rest.find("</Data>") {
                    let val = rest[..end].trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
        None
    }

    fn interpret_wlan_reason(raw_reason: Option<&str>, error_code: Option<&str>) -> String {
        let r = raw_reason.unwrap_or("").to_lowercase();
        let ec = error_code.unwrap_or("").to_lowercase();

        if r.contains("not available") || r.contains("недоступ") || ec == "0x00038001" || r.contains("beacon") {
            return "Сеть пропала из эфира — роутер выключился, перезагрузился или потерян радиосигнал".to_string();
        }
        if r.contains("deauth") || r.contains("disassoc") || ec == "0x00038002" {
            return "Роутер принудительно разорвал соединение (deauth/disassoc)".to_string();
        }
        if r.contains("driver disconnected") || r.contains("драйвер") {
            return "Сетевой адаптер на ПК сбросил подключение".to_string();
        }
        if r.contains("user") || r.contains("пользователь") {
            return "Отключено пользователем или системой".to_string();
        }
        if r.contains("roam") {
            return "Переключение на другую точку / диапазон".to_string();
        }
        if let Some(raw) = raw_reason {
            if let Some(code) = error_code {
                return format!("{} ({})", raw, code);
            }
            return raw.to_string();
        }
        if let Some(code) = error_code {
            return format!("Код причины Windows: {}", code);
        }
        "Причина не указана журналом Windows".to_string()
    }

    fn query_channel_events(
        wevt: *mut core::ffi::c_void,
        channel: &str,
        xpath: &str,
        max_items: usize,
        mapper: impl Fn(u32, &str, u64, &str) -> Option<NetworkIncident>,
    ) -> Option<Vec<NetworkIncident>> {
        type FnEvtQuery = unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *const u16,
            *const u16,
            u32,
        ) -> *mut core::ffi::c_void;
        type FnEvtNext = unsafe extern "system" fn(
            *mut core::ffi::c_void,
            u32,
            *mut *mut core::ffi::c_void,
            u32,
            u32,
            *mut u32,
        ) -> i32;
        type FnEvtRender = unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            u32,
            u32,
            *mut core::ffi::c_void,
            *mut u32,
            *mut u32,
        ) -> i32;
        type FnEvtClose = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;

        unsafe {
            let evt_query = get_proc::<FnEvtQuery>(wevt, b"EvtQuery\0")?;
            let evt_next = get_proc::<FnEvtNext>(wevt, b"EvtNext\0")?;
            let evt_render = get_proc::<FnEvtRender>(wevt, b"EvtRender\0")?;
            let evt_close = get_proc::<FnEvtClose>(wevt, b"EvtClose\0")?;

            const EVT_QUERY_CHANNEL_PATH: u32 = 0x1;
            const EVT_QUERY_REVERSE_DIRECTION: u32 = 0x200;
            const EVT_RENDER_EVENT_XML: u32 = 1;

            let ch_w = to_wide(channel);
            let q_w = to_wide(xpath);
            let query_handle = evt_query(
                null_mut(),
                ch_w.as_ptr(),
                q_w.as_ptr(),
                EVT_QUERY_CHANNEL_PATH | EVT_QUERY_REVERSE_DIRECTION,
            );
            if query_handle.is_null() {
                return Some(Vec::new());
            }

            let mut events: Vec<*mut core::ffi::c_void> = vec![null_mut(); max_items.min(20)];
            let mut returned: u32 = 0;
            let ok = evt_next(
                query_handle,
                events.len() as u32,
                events.as_mut_ptr(),
                1200,
                0,
                &mut returned,
            );

            let mut out = Vec::new();
            if ok != 0 && returned > 0 {
                for &ev in &events[..(returned as usize).min(events.len())] {
                    if ev.is_null() {
                        continue;
                    }
                    let mut used: u32 = 0;
                    let mut prop_count: u32 = 0;
                    let _ = evt_render(
                        null_mut(),
                        ev,
                        EVT_RENDER_EVENT_XML,
                        0,
                        null_mut(),
                        &mut used,
                        &mut prop_count,
                    );
                    if used > 0 && used <= 131_072 {
                        let words = (used as usize + 1) / 2;
                        let mut buf = vec![0u16; words];
                        if evt_render(
                            null_mut(),
                            ev,
                            EVT_RENDER_EVENT_XML,
                            (buf.len() * 2) as u32,
                            buf.as_mut_ptr() as *mut _,
                            &mut used,
                            &mut prop_count,
                        ) != 0
                        {
                            let xml = wide_buf_to_string(&buf);
                            let event_id = extract_xml_tag(&xml, "EventID")
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(0);
                            let sys_time = extract_xml_attr(&xml, "<TimeCreated", "SystemTime")
                                .unwrap_or_default();
                            let (ts, time_label) = parse_iso_utc_to_local_and_ms(&sys_time);
                            if let Some(item) = mapper(event_id, &xml, ts, &time_label) {
                                out.push(item);
                            }
                        }
                    }
                    let _ = evt_close(ev);
                }
            }

            let _ = evt_close(query_handle);
            Some(out)
        }
    }

    pub fn fetch_windows_network_events() -> (bool, Vec<NetworkIncident>) {
        let dll_wide = to_wide("wevtapi.dll");
        unsafe {
            let module = LoadLibraryW(dll_wide.as_ptr());
            if module.is_null() {
                return (false, Vec::new());
            }
            let _guard = LibGuard(module);

            let mut all = Vec::new();

            // 1. Журнал Wi-Fi (WLAN-AutoConfig/Operational) за последние 24 часа
            let wlan_xpath = "*[System[(EventID=8001 or EventID=8002 or EventID=8003 or EventID=11004 or EventID=11005 or EventID=4001 or EventID=4003) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
            if let Some(mut wlan_ev) = query_channel_events(
                module,
                "Microsoft-Windows-WLAN-AutoConfig/Operational",
                wlan_xpath,
                12,
                |id, xml, ts, time_label| {
                    let ssid = extract_event_data(xml, "SSID");
                    let reason = extract_event_data(xml, "Reason");
                    let err_code = extract_event_data(xml, "ErrorCode")
                        .or_else(|| extract_event_data(xml, "ReasonCode"));
                    let ssid_txt = ssid.as_deref().unwrap_or("Wi-Fi");

                    let (severity, title, detail) = match id {
                        8003 => (
                            "danger",
                            format!("Обрыв Wi-Fi ({})", ssid_txt),
                            interpret_wlan_reason(reason.as_deref(), err_code.as_deref()),
                        ),
                        8002 => (
                            "warning",
                            format!("Не удалось подключиться к {}", ssid_txt),
                            interpret_wlan_reason(reason.as_deref(), err_code.as_deref()),
                        ),
                        11004 | 11005 => (
                            "warning",
                            format!("Сбой ассоциации / ключа ({})", ssid_txt),
                            interpret_wlan_reason(reason.as_deref(), err_code.as_deref()),
                        ),
                        4003 => (
                            "danger",
                            "Служба WLAN AutoConfig остановлена".to_string(),
                            "Отключился системный сервис Wi-Fi".to_string(),
                        ),
                        4001 => (
                            "info",
                            "Служба WLAN AutoConfig запущена".to_string(),
                            "Модуль Wi-Fi инициализирован".to_string(),
                        ),
                        8001 => (
                            "info",
                            format!("Подключено к {}", ssid_txt),
                            "Соединение Wi-Fi успешно установлено".to_string(),
                        ),
                        _ => return None,
                    };

                    Some(NetworkIncident {
                        id: format!("wlan-{}-{}", id, ts),
                        timestamp: ts,
                        time_label: time_label.to_string(),
                        source: format!("WLAN {}", id),
                        severity: severity.to_string(),
                        title,
                        detail,
                        duration_sec: None,
                    })
                },
            ) {
                all.append(&mut wlan_ev);
            }

            // 2. Системные события драйвера, DHCP, NDIS, сна (за 24 часа)
            let sys_xpath = "*[System[(Provider[@Name='Tcpip' or @Name='Dhcp-Client' or @Name='Microsoft-Windows-NDIS' or @Name='e1dexpress' or @Name='e1rexpress' or @Name='e2fexpress' or @Name='rt640x64' or @Name='rt68cx21' or @Name='rt25cx21' or @Name='Netwtw08' or @Name='Netwtw10' or @Name='Netwtw12' or @Name='Netwtw14' or @Name='rtwlane' or @Name='Kernel-Power'] and (EventID=4201 or EventID=4202 or EventID=1001 or EventID=1002 or EventID=5002 or EventID=5005 or EventID=27 or EventID=10400 or EventID=42 or EventID=107)) and TimeCreated[timediff(@SystemTime) <= 86400000]]]";
            if let Some(mut sys_ev) = query_channel_events(
                module,
                "System",
                sys_xpath,
                10,
                |id, xml, ts, time_label| {
                    let provider = extract_xml_attr(xml, "<Provider", "Name")
                        .unwrap_or_else(|| "System".to_string());
                    let (severity, title, detail) = match id {
                        4202 | 27 | 10400 => (
                            "danger",
                            "Потерян физический линк / отключение адаптера".to_string(),
                            format!("{} сообщил о разрыве связи с сетью (Event {})", provider, id),
                        ),
                        4201 => (
                            "info",
                            "Линк адаптера восстановлен".to_string(),
                            format!("{} зафиксировал восстановление связи", provider),
                        ),
                        1001 | 1002 => (
                            "warning",
                            "DHCP: роутер не выдал/не продлил IP-адрес".to_string(),
                            "Адаптер не получил ответ от DHCP-сервера роутера".to_string(),
                        ),
                        5002 | 5005 => (
                            "danger",
                            "Сбой или перезапуск сетевого драйвера на ПК".to_string(),
                            format!("Драйвер {} перезагрузился (Event {})", provider, id),
                        ),
                        42 => (
                            "info",
                            "ПК переходил в спящий режим".to_string(),
                            "Сетевые подключения приостанавливались сном Windows".to_string(),
                        ),
                        107 => (
                            "info",
                            "ПК вышел из спящего режима".to_string(),
                            "После пробуждения Wi-Fi переподключается к роутеру".to_string(),
                        ),
                        _ => return None,
                    };

                    Some(NetworkIncident {
                        id: format!("sys-{}-{}-{}", provider, id, ts),
                        timestamp: ts,
                        time_label: time_label.to_string(),
                        source: format!("{} {}", provider, id),
                        severity: severity.to_string(),
                        title,
                        detail,
                        duration_sec: None,
                    })
                },
            ) {
                all.append(&mut sys_ev);
            }

            (true, all)
        }
    }

    pub fn collect_diagnostics_windows(
        state: &mut NetworkDiagState,
        include_event_log: bool,
    ) -> NetworkDiagnostics {
        let route = query_active_route();
        let raw_wifi = query_wifi_info(state.last_ssid.as_deref());

        let wifi_connected = raw_wifi
            .as_ref()
            .is_some_and(|w| w.state == "Подключён");

        // Выбираем активный физический канал: если работает Ethernet-маршрут и Wi-Fi не активен,
        // не подменяем Ethernet отключённым модулем Wi-Fi.
        let use_wifi_as_primary = if route.oper_up && route.if_type == Some(6) {
            false
        } else if route.if_type == Some(71) || wifi_connected {
            true
        } else {
            !route.oper_up && raw_wifi.is_some()
        };

        let wifi = if use_wifi_as_primary { raw_wifi } else { None };

        if let Some(ref w) = wifi {
            if let Some(ref s) = w.ssid {
                state.last_ssid = Some(s.clone());
            }
        }

        let adapter_name = if let Some(ref w) = wifi {
            Some(w.interface_name.clone())
        } else {
            route.adapter_name.clone()
        };

        let connection_type = if wifi.is_some() {
            "Wi-Fi".to_string()
        } else if route.if_type == Some(6) {
            "Ethernet".to_string()
        } else if route.if_type == Some(243) || route.if_type == Some(244) {
            "Сотовый модем (LTE)".to_string()
        } else if route.if_type == Some(23) {
            "PPPoE / Модем".to_string()
        } else if route.adapter_name.is_some() {
            "Сеть".to_string()
        } else {
            "Нет активного подключения".to_string()
        };

        let adapter_up = if let Some(ref w) = wifi {
            w.state == "Подключён" || route.oper_up
        } else {
            route.oper_up
        };

        // Запускаем 4 сетевые проверки параллельно: даже при полном обрыве всё займёт <= 1 сек
        let gw_raw = route.gateway_raw;
        let (gw_res, ru_res, global_res, dns_res) = std::thread::scope(|s| {
            let h_gw = s.spawn(move || match gw_raw {
                Some(ip) => Some(ping_ipv4(ip, PROBE_TIMEOUT_MS)),
                None => None,
            });
            let h_ru = s.spawn(move || {
                ping_ipv4(u32::from_ne_bytes([77, 88, 8, 8]), PROBE_TIMEOUT_MS)
            });
            let h_gl = s.spawn(move || {
                ping_ipv4(u32::from_ne_bytes([1, 1, 1, 1]), PROBE_TIMEOUT_MS)
            });
            let h_dns = s.spawn(move || probe_dns_live("ya.ru"));

            (
                h_gw.join().unwrap_or(None),
                h_ru.join().unwrap_or_else(|_| Err("Сбой проверки".to_string())),
                h_gl.join().unwrap_or_else(|_| Err("Сбой проверки".to_string())),
                h_dns.join().unwrap_or_else(|_| Err("Сбой проверки".to_string())),
            )
        });

        let gw_ok = matches!(gw_res, Some(Ok(_)));
        let ru_ok = ru_res.is_ok();
        let global_ok = global_res.is_ok();
        let internet_ip_ok = ru_ok || global_ok;
        let dns_ok = dns_res.is_ok();
        let link_up = adapter_up || internet_ip_ok || dns_ok || gw_ok;

        let speed_text = route.link_speed_mbps.map(|sp| {
            if sp >= 1000 && sp % 1000 == 0 {
                format!("{} Гбит/с", sp / 1000)
            } else {
                format!("{} Мбит/с", sp)
            }
        });

        let adapter_hop = ProbeHopStatus {
            id: "adapter".to_string(),
            label: if connection_type == "Wi-Fi" {
                "Wi-Fi адаптер".to_string()
            } else if connection_type == "Ethernet" {
                "Ethernet адаптер".to_string()
            } else {
                "Сетевой адаптер".to_string()
            },
            target: wifi
                .as_ref()
                .and_then(|w| w.ssid.clone())
                .or_else(|| adapter_name.clone())
                .unwrap_or_else(|| "Не подключён".to_string()),
            ok: link_up,
            latency_ms: None,
            detail: if let Some(ref w) = wifi {
                if !w.radio_on {
                    "Радиомодуль Wi-Fi отключён".to_string()
                } else if w.state == "Подключён" {
                    let band = w.band.as_deref().unwrap_or("Wi-Fi");
                    let sig = w.signal_pct.map(|p| format!(" · {}%", p)).unwrap_or_default();
                    let rssi = w.rssi_dbm.map(|r| format!(" ({} dBm)", r)).unwrap_or_default();
                    let vpn_tag = route
                        .vpn_name
                        .as_deref()
                        .map(|v| format!(" · VPN: {}", v))
                        .unwrap_or_default();
                    format!("{}{}{}{}", band, sig, rssi, vpn_tag)
                } else if w.target_ssid_visible == Some(false) {
                    format!(
                        "{} · ваша сеть не видна в эфире (видимо сетей: {})",
                        w.state, w.nearby_networks
                    )
                } else {
                    format!("{} (видимо сетей: {})", w.state, w.nearby_networks)
                }
            } else if link_up {
                let mut parts = Vec::new();
                if let Some(ref sp) = speed_text {
                    parts.push(sp.clone());
                } else {
                    parts.push("Активный линк".to_string());
                }
                if let Some(ref vpn) = route.vpn_name {
                    parts.push(format!("VPN: {}", vpn));
                }
                parts.join(" · ")
            } else {
                "Нет физического подключения".to_string()
            },
        };

        let gateway_hop_ok = gw_ok || internet_ip_ok || dns_ok;
        let gateway_hop = ProbeHopStatus {
            id: "gateway".to_string(),
            label: "Роутер (шлюз)".to_string(),
            target: route.gateway_ip.clone().unwrap_or_else(|| {
                if internet_ip_ok || dns_ok {
                    "Прямой / Туннель".to_string()
                } else {
                    "—".to_string()
                }
            }),
            ok: gateway_hop_ok,
            latency_ms: match &gw_res {
                Some(Ok(ms)) => Some(*ms),
                _ => None,
            },
            detail: match &gw_res {
                Some(Ok(ms)) => format!("Отвечает за {} мс", ms),
                Some(Err(e)) => {
                    if internet_ip_ok || dns_ok {
                        if route.vpn_active {
                            "ICMP скрыт роутером/VPN (трафик идёт)".to_string()
                        } else {
                            "ICMP отключён на роутере (трафик идёт)".to_string()
                        }
                    } else {
                        e.clone()
                    }
                }
                None => {
                    if internet_ip_ok || dns_ok {
                        "Интернет-трафик проходит".to_string()
                    } else {
                        "Шлюз по умолчанию не назначен (нет DHCP/линка)".to_string()
                    }
                }
            },
        };

        let best_inet_ms = match (&ru_res, &global_res) {
            (Ok(a), Ok(b)) => Some((*a).min(*b)),
            (Ok(a), Err(_)) => Some(*a),
            (Err(_), Ok(b)) => Some(*b),
            _ => None,
        };

        let internet_hop = ProbeHopStatus {
            id: "internet".to_string(),
            label: "Внешняя сеть (IP)".to_string(),
            target: "77.88.8.8 / 1.1.1.1".to_string(),
            ok: internet_ip_ok,
            latency_ms: best_inet_ms,
            detail: match (&ru_res, &global_res) {
                (Ok(r), Ok(g)) => format!("РФ {} мс · Мир {} мс", r, g),
                (Ok(r), Err(_)) => format!("РФ {} мс · зарубежный узел недоступен", r),
                (Err(_), Ok(g)) => format!("1.1.1.1 {} мс · 77.88.8.8 не отвечает", g),
                (Err(e), Err(_)) => e.clone(),
            },
        };

        let dns_hop = ProbeHopStatus {
            id: "dns".to_string(),
            label: "DNS-резолвинг".to_string(),
            target: "ya.ru".to_string(),
            ok: dns_ok,
            latency_ms: dns_res.as_ref().ok().copied(),
            detail: match &dns_res {
                Ok(ms) => format!("Резолвится без кэша за {} мс", ms),
                Err(e) => e.clone(),
            },
        };

        // Определяем реальную причину на основе того, на каком узле оборвалась цепочка
        let (overall_status, diagnosis_title, diagnosis_summary, probable_causes, recommendations) =
            if !link_up || (!gw_ok && !internet_ip_ok && !dns_ok && route.gateway_ip.is_none()) {
                let mut causes = Vec::new();
                let mut recs = Vec::new();

                if let Some(ref w) = wifi {
                    if !w.radio_on {
                        causes.push("Аппаратный или программный радиомодуль Wi-Fi на ПК выключен.".to_string());
                        recs.push("Включите Wi-Fi на ПК (сочетание клавиш Fn или параметры Windows).".to_string());
                    } else if w.target_ssid_visible == Some(false) {
                        causes.push(format!(
                            "Сеть не обнаружена в эфире (при этом других сетей видно: {}). Это прямой признак того, что сам роутер выключился, перезагружается или у него отключился радиомодуль.",
                            w.nearby_networks
                        ));
                        causes.push("Возможные причины на стороне роутера: просадка/отхождение блока питания, перегрев или сбой прошивки; реже — сильные радиопомехи на текущем канале.".to_string());
                        recs.push("Посмотрите на индикаторы роутера в момент обрыва: если гаснут/мигают все диоды — проблема в питании или перегреве самого роутера.".to_string());
                        recs.push("Если роутер точно работает, а сеть пропадает — переключитесь на диапазон 5 ГГц или проверьте кабель Ethernet (2.4 ГГц сильнее всего глушится помехами).".to_string());
                    } else if w.nearby_networks == 0 {
                        causes.push("Адаптер не видит ни одной Wi-Fi сети вокруг — либо адаптер/драйвер Wi-Fi на ПК завис, либо очень мощная широкополосная помеха в радиусе.".to_string());
                        recs.push("Проверьте журнал событий ниже на ошибки драйвера (5002/5005) и обрыв 8003.".to_string());
                    } else {
                        causes.push("Wi-Fi соединение разорвано; точка доступа видна, но связь не установлена или идёт переподключение.".to_string());
                        recs.push("Если переподключение застревает — проверьте RSSI сигнала и перезагрузите роутер.".to_string());
                    }
                } else {
                    causes.push("На Ethernet/сетевом адаптере потерян физический линк (роутер выключен, перезагружается или отошёл кабель).".to_string());
                    causes.push("Также возможен сбой сетевого драйвера или отсутствие ответа от DHCP-сервера роутера.".to_string());
                    recs.push("Посмотрите на индикаторы питания/LAN на роутере и коннектор кабеля — при отключении роутера Ethernet-линк сразу падает.".to_string());
                    recs.push("Проверьте журнал событий ниже на записи Event 27 / 4202 (разрыв линка) или 1001/1002 (ошибка DHCP).".to_string());
                }

                (
                    NetworkHealthStatus::AdapterDisconnected,
                    "Связь с роутером потеряна".to_string(),
                    "Подключение к локальной сети разорвано — ПК не получает ответ даже от роутера.".to_string(),
                    causes,
                    recs,
                )
            } else if !gw_ok && !internet_ip_ok && !dns_ok {
                let mut causes = vec![
                    "Роутер завис под нагрузкой или ушёл в перезагрузку прямо сейчас.".to_string(),
                    "При Wi-Fi подключении — сильная потеря пакетов/помехи (проверьте RSSI dBm); по Ethernet — зависание порта роутера или фильтрация локального трафика.".to_string(),
                ];
                let mut recs = vec![
                    "Проверьте индикаторы на роутере и попробуйте открыть его веб-панель по IP шлюза.".to_string(),
                ];
                if let Some(ref vpn) = route.vpn_name {
                    causes.push(format!(
                        "Активен VPN/туннель ({}): если включён жёсткий Kill-Switch, он может временно блокировать весь трафик, включая локальный шлюз.",
                        vpn
                    ));
                    recs.push(format!("Попробуйте отключить {} и проверить пинг до роутера напрямую.", vpn));
                }
                (
                    NetworkHealthStatus::RouterUnreachable,
                    "Шлюз (роутер) не отвечает".to_string(),
                    format!(
                        "Адаптер подключён, но роутер {} и внешние узлы не отвечают на ICMP-запросы.",
                        route.gateway_ip.as_deref().unwrap_or("шлюза")
                    ),
                    causes,
                    recs,
                )
            } else if !internet_ip_ok && dns_ok {
                let mut causes = vec![
                    "DNS-запросы проходят (ya.ru резолвится), но внешние узлы 77.88.8.8 и 1.1.1.1 не отвечают на ICMP-пинг.".to_string(),
                    "Вероятно, фаервол, провайдер или активный VPN блокирует/фильтрует ICMP-пакеты.".to_string(),
                ];
                if let Some(ref vpn) = route.vpn_name {
                    causes.push(format!(
                        "Трафик идёт через {} — некоторые туннели не пропускают ICMP Echo до публичных DNS-IP.",
                        vpn
                    ));
                }
                (
                    NetworkHealthStatus::Degraded,
                    "Интернет работает, но ICMP-пинг заблокирован".to_string(),
                    "Доступ по DNS есть, однако внешние тестовые IP не отвечают на ping.".to_string(),
                    causes,
                    vec![
                        "Роутер и разрешение имён работают штатно.".to_string(),
                    ],
                )
            } else if !internet_ip_ok {
                let mut causes = Vec::new();
                let mut recs = Vec::new();
                let vpn_label = route.vpn_name.clone();
                if let Some(ref vpn) = vpn_label {
                    causes.push(format!(
                        "Внешний трафик сейчас идёт через VPN/туннель ({}) — возможен обрыв сервера или блокировка/фильтрация самого VPN-туннеля.",
                        vpn
                    ));
                    recs.push(format!(
                        "Временно отключите {} и нажмите «Проверить канал» — так вы сразу поймёте, проблема в VPN или у провайдера.",
                        vpn
                    ));
                }
                causes.push("Падение линии/канала у интернет-провайдера (WAN/PPPoE) или внешняя фильтрация трафика.".to_string());
                causes.push("Если роутер раздаёт интернет по 4G/LTE-модему — пропала базовая станция или мобильный сигнал.".to_string());
                recs.push("Сам роутер исправен — перезагружать адаптер ПК бессмысленно. Проверьте индикатор WAN/Internet на роутере.".to_string());

                (
                    NetworkHealthStatus::IspOutage,
                    if vpn_label.is_some() {
                        "Роутер работает, но нет интернета (сбой VPN или обрыв у провайдера)".to_string()
                    } else {
                        "Роутер работает, но нет интернета (обрыв на стороне провайдера)".to_string()
                    },
                    format!(
                        "Ваш роутер {} отвечает штатно за {} мс, то есть сам он НЕ выключался — но внешние IP недоступны.",
                        route.gateway_ip.as_deref().unwrap_or(""),
                        match &gw_res {
                            Some(Ok(ms)) => *ms,
                            _ => 0,
                        }
                    ),
                    causes,
                    recs,
                )
            } else if !dns_ok {
                let mut causes = vec![
                    "Завис DNS-сервер провайдера или DNS-резолвер на роутере.".to_string(),
                    "Блокировка/таймаут стандартного DNS или сбой локального DNS-прокси.".to_string(),
                ];
                let mut recs = vec![
                    "Попробуйте временно указать DNS 77.88.8.8 (Яндекс) или 1.1.1.1 на адаптере или роутере.".to_string(),
                ];
                if let Some(ref vpn) = route.vpn_name {
                    causes.push(format!(
                        "Активен {} (часто использует локальный DNS 127.0.2.x / DoH): при зависании клиента сайты по именам не открываются.",
                        vpn
                    ));
                    recs.push(format!("Попробуйте переподключить или временно выключить {}.", vpn));
                }
                (
                    NetworkHealthStatus::DnsFailure,
                    "Интернет по IP есть, но не работает DNS".to_string(),
                    "Пакеты до внешних серверов доходят, но имена сайтов не преобразуются в IP-адреса.".to_string(),
                    causes,
                    recs,
                )
            } else if !ru_ok || !global_ok {
                let mut causes = vec![
                    "Ограничения маршрутизации / DPI-фильтрация у провайдера или временный сбой на магистрали.".to_string(),
                ];
                if let Some(ref vpn) = route.vpn_name {
                    causes.push(format!(
                        "Трафик проходит через {} — один из маршрутов/узлов может блокироваться на пути до сервера туннеля.",
                        vpn
                    ));
                }
                (
                    NetworkHealthStatus::Degraded,
                    "Частичный доступ в сеть".to_string(),
                    if ru_ok && !global_ok {
                        "Российский узел (77.88.8.8) и DNS работают, а зарубежный узел (1.1.1.1) не отвечает."
                            .to_string()
                    } else {
                        "1.1.1.1 отвечает, но 77.88.8.8 не отвечает на ICMP (ограничение маршрута или фильтрация).".to_string()
                    },
                    causes,
                    vec![
                        "Локальная сеть и ваш роутер при этом работают исправно.".to_string(),
                    ],
                )
            } else {
                let mut causes = Vec::new();
                let mut recs = Vec::new();
                if let Some(ref w) = wifi {
                    if let Some(dbm) = w.rssi_dbm {
                        if dbm < -75 {
                            causes.push(format!(
                                "Текущий уровень сигнала слабый ({} dBm) — возможны периодические разрывы и потеря пакетов.",
                                dbm
                            ));
                            recs.push("Приблизьте ПК к роутеру или перейдите на менее зашумлённый канал.".to_string());
                        }
                    }
                    if w.band.as_deref() == Some("2.4 ГГц") {
                        causes.push(format!(
                            "Подключение работает в диапазоне 2.4 ГГц (канал {}, видимых сетей: {}) — этот диапазон чувствителен к радиопомехам и перегрузке эфира.",
                            w.channel.map(|c| c.to_string()).unwrap_or_else(|| "—".to_string()),
                            w.nearby_networks
                        ));
                    }
                }
                let summary = if let Some(ref vpn) = route.vpn_name {
                    format!(
                        "Физический адаптер ({}), роутер ({}), внешний канал через {} и DNS отвечают штатно.",
                        connection_type,
                        route.gateway_ip.as_deref().unwrap_or("шлюз"),
                        vpn
                    )
                } else {
                    "Адаптер, роутер, внешний канал и DNS отвечают в штатном режиме.".to_string()
                };
                (
                    NetworkHealthStatus::Healthy,
                    "Соединение стабильно".to_string(),
                    summary,
                    causes,
                    recs,
                )
            };

        // Фиксируем живые инциденты смены состояния в рамках сессии
        let now_ms = now_epoch_ms();
        let is_problem = !matches!(overall_status, NetworkHealthStatus::Healthy);
        let prev_was_problem = state
            .last_status
            .map(|s| !matches!(s, NetworkHealthStatus::Healthy))
            .unwrap_or(false);

        if is_problem && !prev_was_problem {
            state.active_outage_start_ms = Some(now_ms);
            state.active_outage_title = Some(diagnosis_title.clone());
            state.active_outage_detail = Some(diagnosis_summary.clone());
        } else if !is_problem && prev_was_problem {
            let started = state.active_outage_start_ms.take().unwrap_or(now_ms);
            let dur_sec = ((now_ms.saturating_sub(started)) / 1000).max(1);
            let title = state
                .active_outage_title
                .take()
                .unwrap_or_else(|| "Кратковременный обрыв сети".to_string());
            let detail = state
                .active_outage_detail
                .take()
                .unwrap_or_else(|| "Соединение восстановилось".to_string());

            let id = format!("sess-{}", state.incident_seq);
            state.incident_seq += 1;
            if state.session_incidents.len() >= MAX_SESSION_INCIDENTS {
                state.session_incidents.pop_back();
            }
            state.session_incidents.push_front(NetworkIncident {
                id,
                timestamp: started,
                time_label: local_time_hhmmss(),
                source: "Монитор сессии".to_string(),
                severity: "warning".to_string(),
                title: format!("{} (восстановлено)", title),
                detail,
                duration_sec: Some(dur_sec),
            });
        }
        let state_changed = state.last_status.map(|s| s != overall_status).unwrap_or(true);
        state.last_status = Some(overall_status);

        // Обновляем кэш журнала Windows при первом запросе, смене состояния или раз в 15с
        let cache_stale = state
            .last_event_fetch
            .map(|t| t.elapsed() >= EVENT_CACHE_TTL)
            .unwrap_or(true);
        if include_event_log && (cache_stale || state_changed) {
            let (supported, events) = fetch_windows_network_events();
            state.event_log_supported = supported;
            state.cached_events = events;
            state.last_event_fetch = Some(Instant::now());
        }

        let mut incidents = Vec::new();
        if let Some(started) = state.active_outage_start_ms {
            let dur_sec = (now_ms.saturating_sub(started)) / 1000;
            incidents.push(NetworkIncident {
                id: "sess-active".to_string(),
                timestamp: started,
                time_label: "Сейчас".to_string(),
                source: "Монитор сессии".to_string(),
                severity: "danger".to_string(),
                title: state
                    .active_outage_title
                    .clone()
                    .unwrap_or_else(|| diagnosis_title.clone()),
                detail: state
                    .active_outage_detail
                    .clone()
                    .unwrap_or_else(|| diagnosis_summary.clone()),
                duration_sec: Some(dur_sec),
            });
        }
        incidents.extend(state.session_incidents.iter().cloned());
        incidents.extend(state.cached_events.iter().cloned());
        incidents.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        incidents.truncate(35);

        NetworkDiagnostics {
            checked_at: now_ms,
            overall_status,
            diagnosis_title,
            diagnosis_summary,
            probable_causes,
            recommendations,
            connection_type,
            adapter_name,
            link_speed_mbps: route.link_speed_mbps,
            gateway_ip: route.gateway_ip,
            vpn_active: route.vpn_active,
            vpn_name: route.vpn_name,
            wifi,
            hops: vec![adapter_hop, gateway_hop, internet_hop, dns_hop],
            incidents,
            event_log_supported: state.event_log_supported,
        }
    }
}

pub fn collect_network_diagnostics(
    state: &mut NetworkDiagState,
    include_event_log: bool,
) -> NetworkDiagnostics {
    #[cfg(target_os = "windows")]
    {
        win_diag::collect_diagnostics_windows(state, include_event_log)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, include_event_log);
        NetworkDiagnostics {
            checked_at: now_epoch_ms(),
            overall_status: NetworkHealthStatus::Healthy,
            diagnosis_title: "Диагностика сети поддерживается на Windows".to_string(),
            diagnosis_summary: "Запустите нативную сборку на Windows для проверки Wi-Fi, ICMP и журнала событий.".to_string(),
            probable_causes: Vec::new(),
            recommendations: Vec::new(),
            connection_type: "Неизвестно".to_string(),
            adapter_name: None,
            link_speed_mbps: None,
            gateway_ip: None,
            vpn_active: false,
            vpn_name: None,
            wifi: None,
            hops: Vec::new(),
            incidents: Vec::new(),
            event_log_supported: false,
        }
    }
}
