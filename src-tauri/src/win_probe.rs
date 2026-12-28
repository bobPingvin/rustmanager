use crate::models::{PersistenceEntry, SignatureStatus, TaskManagerStatus, TcpConnectionInfo};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const SUSPICIOUS_MINER_PORTS: &[u16] = &[
    3333, 4444, 5555, 6666, 7777, 8888, 9999, 13531, 14433, 14444, 45700,
];

#[derive(Clone, Debug)]
pub struct CachedSignature {
    pub file_size: u64,
    pub modified_sec: u64,
    pub status: SignatureStatus,
}

#[inline]
pub fn is_suspicious_port(port: u16) -> bool {
    SUSPICIOUS_MINER_PORTS.contains(&port)
}

#[inline]
pub fn is_private_or_loopback_ip(ip: &str) -> bool {
    ip == "0.0.0.0"
        || ip == "127.0.0.1"
        || ip.starts_with("127.")
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("169.254.")
}

/// Извлекает путь к .exe/.bat/.vbs/.ps1 из командной строки автозапуска Windows.
pub fn extract_exe_from_command(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let expanded = expand_env_vars(trimmed);
    let s = expanded.trim();

    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end_quote) = rest.find('"') {
            return rest[..end_quote].to_string();
        }
    }

    let lower = s.to_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".scr"] {
        if let Some(pos) = lower.find(ext) {
            return s[..pos + ext.len()].trim().to_string();
        }
    }

    s.split_whitespace().next().unwrap_or("").to_string()
}

fn expand_env_vars(input: &str) -> String {
    let mut out = input.to_string();
    #[cfg(target_os = "windows")]
    {
        for var in [
            "SYSTEMROOT",
            "WINDIR",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMFILES",
            "PROGRAMFILES(X86)",
            "PROGRAMDATA",
            "USERPROFILE",
            "TEMP",
            "TMP",
        ] {
            if let Ok(val) = std::env::var(var) {
                let token = format!("%{}%", var);
                let lower_out = out.to_lowercase();
                let lower_tok = token.to_lowercase();
                if let Some(idx) = lower_out.find(&lower_tok) {
                    out.replace_range(idx..idx + token.len(), &val);
                }
            }
        }
    }
    out
}

fn file_fingerprint(path: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let size = meta.len();
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((size, modified))
}

/// Проверяет цифровую подпись с кэшированием по (размер, время изменения файла).
/// Параметр `budget` ограничивает количество новых проверок за один тик для минимальной нагрузки.
pub fn verify_signature_cached(
    path: &str,
    cache: &mut HashMap<String, CachedSignature>,
    budget: &mut usize,
) -> SignatureStatus {
    if path.is_empty() || !Path::new(path).exists() {
        return SignatureStatus::Unknown;
    }

    let fp = file_fingerprint(path);
    if let (Some(cached), Some((size, mtime))) = (cache.get(path), fp) {
        if cached.file_size == size && cached.modified_sec == mtime {
            return cached.status;
        }
    }

    if *budget == 0 {
        return SignatureStatus::Unknown;
    }
    *budget -= 1;

    let status = verify_authenticode_native(path);

    if let Some((size, mtime)) = fp {
        cache.insert(
            path.to_string(),
            CachedSignature {
                file_size: size,
                modified_sec: mtime,
                status,
            },
        );
    }

    status
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::*;
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, HWND, INVALID_HANDLE_VALUE, LPARAM, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use std::os::windows::io::AsRawHandle;
    use winreg::enums::{RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
    use winreg::{RegKey, RegValue};

    // Стабильный C ABI для WinVerifyTrust (не зависит от минорных изменений windows-sys)
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WinTrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut core::ffi::c_void,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WinTrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut core::ffi::c_void,
        p_sip_client_data: *mut core::ffi::c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WinTrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut core::ffi::c_void,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut core::ffi::c_void,
    }

    #[repr(C)]
    struct WinTrustCatalogInfo {
        cb_struct: u32,
        dw_catalog_version: u32,
        pcwsz_catalog_file_path: *const u16,
        pcwsz_member_tag: *const u16,
        pcwsz_member_file_path: *const u16,
        h_member_file: *mut core::ffi::c_void,
        pb_calculated_file_hash: *mut u8,
        cb_calculated_file_hash: u32,
        pc_catalog_context: *const core::ffi::c_void,
        h_cat_admin: *mut core::ffi::c_void,
    }

    #[repr(C)]
    struct CatalogInfo {
        cb_struct: u32,
        wsz_catalog_file: [u16; 260],
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(
            hwnd: *mut core::ffi::c_void,
            pg_action_id: *const Guid,
            p_wvt_data: *mut WinTrustData,
        ) -> i32;
        fn CryptCATAdminAcquireContext(
            ph_cat_admin: *mut *mut core::ffi::c_void,
            pg_subsystem: *const Guid,
            dw_flags: u32,
        ) -> i32;
        fn CryptCATAdminAcquireContext2(
            ph_cat_admin: *mut *mut core::ffi::c_void,
            pg_subsystem: *const Guid,
            pwsz_hash_algorithm: *const u16,
            p_strong_hash_policy: *const core::ffi::c_void,
            dw_flags: u32,
        ) -> i32;
        fn CryptCATAdminReleaseContext(
            h_cat_admin: *mut core::ffi::c_void,
            dw_flags: u32,
        ) -> i32;
        fn CryptCATAdminCalcHashFromFileHandle(
            h_file: *mut core::ffi::c_void,
            pcb_hash: *mut u32,
            pb_hash: *mut u8,
            dw_flags: u32,
        ) -> i32;
        fn CryptCATAdminCalcHashFromFileHandle2(
            h_cat_admin: *mut core::ffi::c_void,
            h_file: *mut core::ffi::c_void,
            pcb_hash: *mut u32,
            pb_hash: *mut u8,
            dw_flags: u32,
        ) -> i32;
        fn CryptCATAdminEnumCatalogFromHash(
            h_cat_admin: *mut core::ffi::c_void,
            pb_hash: *mut u8,
            cb_hash: u32,
            dw_flags: u32,
            ph_prev_cat_info: *mut *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        fn CryptCATAdminReleaseCatalogContext(
            h_cat_admin: *mut core::ffi::c_void,
            h_cat_info: *mut core::ffi::c_void,
            dw_flags: u32,
        ) -> i32;
        fn CryptCATCatalogInfoFromContext(
            h_cat_info: *mut core::ffi::c_void,
            ps_cat_info: *mut CatalogInfo,
            dw_flags: u32,
        ) -> i32;
    }

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: Guid = Guid {
        data1: 0x00aac56b,
        data2: 0xcd44,
        data3: 0x11d0,
        data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };

    const DRIVER_ACTION_VERIFY: Guid = Guid {
        data1: 0xf750e6c3,
        data2: 0x38ee,
        data3: 0x11d1,
        data4: [0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_NONE: u32 = 0;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_CHOICE_CATALOG: u32 = 2;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_SAFER_FLAG: u32 = 0x0000_0100;
    const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;

    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;
    const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010u32 as i32;
    const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B_0111u32 as i32;
    const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800B_0004u32 as i32;

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation: TOKEN_ELEVATION = zeroed();
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut _,
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    pub fn get_thread_counts() -> HashMap<u32, u32> {
        let mut map = HashMap::with_capacity(256);
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return map;
            }
            let mut entry: PROCESSENTRY32W = zeroed();
            entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    map.insert(entry.th32ProcessID, entry.cntThreads);
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        map
    }

    unsafe extern "system" fn enum_visible_windows_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetClassNameW, GetWindow, GetWindowLongW, GetWindowTextLengthW,
            GetWindowThreadProcessId, IsWindowVisible, GWL_EXSTYLE, GW_OWNER, WS_EX_TOOLWINDOW,
        };

        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        if !GetWindow(hwnd, GW_OWNER).is_null() {
            return 1;
        }
        let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if (ex_style & WS_EX_TOOLWINDOW) != 0 {
            return 1;
        }
        if GetWindowTextLengthW(hwnd) <= 0 {
            return 1;
        }

        let mut cls_buf = [0u16; 36];
        let cls_len = GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        if cls_len > 0 {
            let cls = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
            if cls == "Progman"
                || cls == "WorkerW"
                || cls == "Shell_TrayWnd"
                || cls == "Windows.UI.Core.CoreWindow"
            {
                return 1;
            }
        }

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 && lparam != 0 {
            let set = &mut *(lparam as *mut HashSet<u32>);
            set.insert(pid);
        }
        1
    }

    pub fn get_visible_window_pids() -> HashSet<u32> {
        use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;
        let mut pids: HashSet<u32> = HashSet::with_capacity(64);
        unsafe {
            let _ = EnumWindows(
                Some(enum_visible_windows_proc),
                &mut pids as *mut HashSet<u32> as LPARAM,
            );
        }
        pids
    }

    fn tcp_state_name(state: u32) -> &'static str {
        match state {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            _ => "UNKNOWN",
        }
    }

    pub fn get_tcp_connections_by_pid() -> HashMap<u32, Vec<TcpConnectionInfo>> {
        let mut result: HashMap<u32, Vec<TcpConnectionInfo>> = HashMap::new();
        unsafe {
            let mut size: u32 = 0;
            let _ = GetExtendedTcpTable(
                null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return result;
            }

            // Выравнивание по u32 достаточно для MIB_TCPTABLE_OWNER_PID
            let words = (size as usize + 3) / 4;
            let mut buf: Vec<u32> = vec![0; words];
            let ret = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret != NO_ERROR {
                return result;
            }

            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows_ptr = table.table.as_ptr();

            for i in 0..count {
                let row: MIB_TCPROW_OWNER_PID = std::ptr::read_unaligned(rows_ptr.add(i));
                // Оставляем только живые установленные соединения и не-локальные LISTEN
                if row.dwState != 5 && row.dwState != 2 {
                    continue;
                }

                let local_port = u16::from_be(row.dwLocalPort as u16);
                let remote_port = u16::from_be(row.dwRemotePort as u16);
                let ip_bytes = row.dwRemoteAddr.to_ne_bytes();
                let remote_ip = format!(
                    "{}.{}.{}.{}",
                    ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]
                );

                // Пропускаем пустой локальный шум (кроме подозрительных портов)
                let suspicious = row.dwState == 5
                    && !is_private_or_loopback_ip(&remote_ip)
                    && is_suspicious_port(remote_port);

                if row.dwState == 2 && !is_suspicious_port(local_port) {
                    continue;
                }
                if row.dwState == 5 && is_private_or_loopback_ip(&remote_ip) && !suspicious {
                    continue;
                }

                let entry = result.entry(row.dwOwningPid).or_default();
                if entry.len() < 12 {
                    entry.push(TcpConnectionInfo {
                        local_port,
                        remote_ip,
                        remote_port,
                        state: tcp_state_name(row.dwState).to_string(),
                        is_suspicious_port: suspicious,
                    });
                }
            }
        }
        result
    }

    fn verify_catalog_with_alg(
        handle: *mut core::ffi::c_void,
        wide_path: &[u16],
        use_sha256: bool,
    ) -> Option<SignatureStatus> {
        unsafe {
            let mut h_cat_admin: *mut core::ffi::c_void = null_mut();
            let acquired = if use_sha256 {
                let alg: Vec<u16> = OsStr::new("SHA256")
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                CryptCATAdminAcquireContext2(
                    &mut h_cat_admin,
                    &DRIVER_ACTION_VERIFY,
                    alg.as_ptr(),
                    null(),
                    0,
                )
            } else {
                CryptCATAdminAcquireContext(&mut h_cat_admin, &DRIVER_ACTION_VERIFY, 0)
            };
            if acquired == 0 || h_cat_admin.is_null() {
                return None;
            }

            let mut hash_len: u32 = 0;
            if use_sha256 {
                let _ = CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin,
                    handle,
                    &mut hash_len,
                    null_mut(),
                    0,
                );
            } else {
                let _ = CryptCATAdminCalcHashFromFileHandle(handle, &mut hash_len, null_mut(), 0);
            }

            if hash_len == 0 {
                CryptCATAdminReleaseContext(h_cat_admin, 0);
                return None;
            }

            let mut hash = vec![0u8; hash_len as usize];
            let hashed = if use_sha256 {
                CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin,
                    handle,
                    &mut hash_len,
                    hash.as_mut_ptr(),
                    0,
                )
            } else {
                CryptCATAdminCalcHashFromFileHandle(handle, &mut hash_len, hash.as_mut_ptr(), 0)
            };
            if hashed == 0 {
                CryptCATAdminReleaseContext(h_cat_admin, 0);
                return None;
            }
            hash.truncate(hash_len as usize);

            let hex_tag: String = hash.iter().map(|b| format!("{:02X}", b)).collect();
            let wide_tag: Vec<u16> = OsStr::new(&hex_tag)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let mut saw_invalid = false;
            let mut h_cat_info = CryptCATAdminEnumCatalogFromHash(
                h_cat_admin,
                hash.as_mut_ptr(),
                hash.len() as u32,
                0,
                null_mut(),
            );

            while !h_cat_info.is_null() {
                let mut cat_info = CatalogInfo {
                    cb_struct: size_of::<CatalogInfo>() as u32,
                    wsz_catalog_file: [0; 260],
                };
                if CryptCATCatalogInfoFromContext(h_cat_info, &mut cat_info, 0) != 0 {
                    let mut wt_cat_info = WinTrustCatalogInfo {
                        cb_struct: size_of::<WinTrustCatalogInfo>() as u32,
                        dw_catalog_version: 0,
                        pcwsz_catalog_file_path: cat_info.wsz_catalog_file.as_ptr(),
                        pcwsz_member_tag: wide_tag.as_ptr(),
                        pcwsz_member_file_path: wide_path.as_ptr(),
                        h_member_file: handle,
                        pb_calculated_file_hash: hash.as_mut_ptr(),
                        cb_calculated_file_hash: hash.len() as u32,
                        pc_catalog_context: null(),
                        h_cat_admin,
                    };

                    let mut data = WinTrustData {
                        cb_struct: size_of::<WinTrustData>() as u32,
                        p_policy_callback_data: null_mut(),
                        p_sip_client_data: null_mut(),
                        dw_ui_choice: WTD_UI_NONE,
                        fdw_revocation_checks: WTD_REVOKE_NONE,
                        dw_union_choice: WTD_CHOICE_CATALOG,
                        p_file: &mut wt_cat_info as *mut WinTrustCatalogInfo as *mut WinTrustFileInfo,
                        dw_state_action: WTD_STATEACTION_VERIFY,
                        h_wvt_state_data: null_mut(),
                        pwsz_url_reference: null_mut(),
                        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                        dw_ui_context: 0,
                        p_signature_settings: null_mut(),
                    };

                    let status_code =
                        WinVerifyTrust(null_mut(), &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data);
                    data.dw_state_action = WTD_STATEACTION_CLOSE;
                    let _ =
                        WinVerifyTrust(null_mut(), &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data);

                    if status_code == 0 {
                        CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0);
                        CryptCATAdminReleaseContext(h_cat_admin, 0);
                        return Some(SignatureStatus::Valid);
                    }
                    if status_code == TRUST_E_BAD_DIGEST
                        || status_code == TRUST_E_EXPLICIT_DISTRUST
                        || status_code == TRUST_E_SUBJECT_NOT_TRUSTED
                    {
                        saw_invalid = true;
                    }
                }

                let mut prev = h_cat_info;
                h_cat_info = CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin,
                    hash.as_mut_ptr(),
                    hash.len() as u32,
                    0,
                    &mut prev,
                );
            }

            CryptCATAdminReleaseContext(h_cat_admin, 0);
            if saw_invalid {
                Some(SignatureStatus::Invalid)
            } else {
                None
            }
        }
    }

    fn verify_catalog_signature(path: &str, wide_path: &[u16]) -> Option<SignatureStatus> {
        use std::io::{Seek, SeekFrom};
        let mut file = std::fs::File::open(path).ok()?;
        let handle = file.as_raw_handle() as *mut core::ffi::c_void;
        if let Some(status) = verify_catalog_with_alg(handle, wide_path, true) {
            return Some(status);
        }
        let _ = file.seek(SeekFrom::Start(0));
        verify_catalog_with_alg(handle, wide_path, false)
    }

    pub fn verify_authenticode(path: &str) -> SignatureStatus {
        let wide: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let mut file_info = WinTrustFileInfo {
            cb_struct: size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: wide.as_ptr(),
            h_file: null_mut(),
            pg_known_subject: null(),
        };

        let mut data = WinTrustData {
            cb_struct: size_of::<WinTrustData>() as u32,
            p_policy_callback_data: null_mut(),
            p_sip_client_data: null_mut(),
            dw_ui_choice: WTD_UI_NONE,
            fdw_revocation_checks: WTD_REVOKE_NONE,
            dw_union_choice: WTD_CHOICE_FILE,
            p_file: &mut file_info,
            dw_state_action: WTD_STATEACTION_VERIFY,
            h_wvt_state_data: null_mut(),
            pwsz_url_reference: null_mut(),
            dw_prov_flags: WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL,
            dw_ui_context: 0,
            p_signature_settings: null_mut(),
        };

        let status_code =
            unsafe { WinVerifyTrust(null_mut(), &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data) };

        // Обязательно освобождаем внутреннее состояние WinVerifyTrust
        data.dw_state_action = WTD_STATEACTION_CLOSE;
        let _ =
            unsafe { WinVerifyTrust(null_mut(), &WINTRUST_ACTION_GENERIC_VERIFY_V2, &mut data) };

        if status_code == 0 {
            return SignatureStatus::Valid;
        }
        if status_code == TRUST_E_BAD_DIGEST
            || status_code == TRUST_E_EXPLICIT_DISTRUST
            || status_code == TRUST_E_SUBJECT_NOT_TRUSTED
        {
            return SignatureStatus::Invalid;
        }

        // Многие системные файлы Windows (dwm.exe, svchost.exe, conhost.exe и др.)
        // подписаны не внутри самого .exe, а через системные каталоги (.cat).
        if let Some(cat_status) = verify_catalog_signature(path, &wide) {
            return cat_status;
        }

        if status_code == TRUST_E_NOSIGNATURE {
            SignatureStatus::Unsigned
        } else {
            // Неизвестный/временный код ошибки проверки не должен превращаться в «не подписан».
            SignatureStatus::Unknown
        }
    }

    const APPROVED_RUN: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
    const APPROVED_RUN32: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32";
    const APPROVED_FOLDER: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";

    fn read_startup_approved(hive: winreg::HKEY, approved_subkey: &str, name: &str) -> bool {
        let root = RegKey::predef(hive);
        let Ok(key) = root.open_subkey_with_flags(approved_subkey, KEY_READ) else {
            return true;
        };
        let Ok(raw) = key.get_raw_value(name) else {
            return true;
        };
        if let Some(&first_byte) = raw.bytes.first() {
            // Соглашение диспетчера задач Windows: чётный младший бит (0x02/0x06) = включено, нечётный (0x03/0x07) = отключено.
            return first_byte & 1 == 0;
        }
        true
    }

    fn write_startup_approved(
        hive: winreg::HKEY,
        approved_subkey: &str,
        name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let root = RegKey::predef(hive);
        let (key, _) = root
            .create_subkey_with_flags(approved_subkey, KEY_SET_VALUE)
            .map_err(|e| format!("Нет прав на изменение автозагрузки (нужен запуск от администратора): {}", e))?;

        let mut bytes = vec![0u8; 12];
        if enabled {
            bytes[0] = 0x02;
        } else {
            bytes[0] = 0x03;
            let unix_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let filetime = unix_secs.saturating_add(11_644_473_600).saturating_mul(10_000_000);
            bytes[4..12].copy_from_slice(&filetime.to_le_bytes());
        }

        key.set_raw_value(
            name,
            &RegValue {
                vtype: RegType::REG_BINARY,
                bytes,
            },
        )
        .map_err(|e| format!("Не удалось обновить статус автозагрузки для {}: {}", name, e))
    }

    fn resolve_approved_subkey(subkey: &str) -> &'static str {
        if subkey.to_ascii_lowercase().contains("wow6432node") {
            APPROVED_RUN32
        } else {
            APPROVED_RUN
        }
    }

    pub fn scan_persistence_raw(
        sig_cache: &mut HashMap<String, CachedSignature>,
    ) -> Vec<PersistenceEntry> {
        let mut entries = Vec::new();
        let mut budget = 32usize;

        let reg_targets = [
            (
                "HKCU",
                HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Run",
            ),
            (
                "HKCU",
                HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "RunOnce",
            ),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Run",
            ),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                "RunOnce",
            ),
            (
                "HKLM",
                HKEY_LOCAL_MACHINE,
                "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                "Run (WOW64)",
            ),
        ];

        for (hive_name, hive, subkey, source_label) in reg_targets {
            let root = RegKey::predef(hive);
            let approved_subkey = resolve_approved_subkey(subkey);
            if let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) {
                for item in key.enum_values().flatten() {
                    let (name, _value) = item;
                    let Ok(decoded) = key.get_value::<String, _>(&name) else {
                        continue;
                    };
                    let exe_path = extract_exe_from_command(&decoded);
                    let sig = verify_signature_cached(&exe_path, sig_cache, &mut budget);
                    let enabled = if source_label == "RunOnce" {
                        true
                    } else {
                        read_startup_approved(hive, approved_subkey, &name)
                    };

                    entries.push(PersistenceEntry {
                        id: format!("reg:{}:{}:{}", hive_name, subkey, name),
                        name,
                        source: source_label.to_string(),
                        hive: hive_name.to_string(),
                        command: decoded,
                        exe_path,
                        registry_key: Some(format!("{}\\{}", hive_name, subkey)),
                        enabled,
                        signature_status: sig,
                        threat_level: crate::models::ThreatLevel::Safe,
                        threat_reasons: Vec::new(),
                        removable: true,
                    });
                }
            }
        }

        // Папки автозагрузки Startup (пользовательская и общая)
        let startup_dirs = [
            (
                "Startup (User)",
                "HKCU",
                HKEY_CURRENT_USER,
                std::env::var("APPDATA")
                    .map(|p| format!("{}\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", p))
                    .ok(),
            ),
            (
                "Startup (All Users)",
                "HKLM",
                HKEY_LOCAL_MACHINE,
                std::env::var("PROGRAMDATA")
                    .map(|p| format!("{}\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp", p))
                    .ok(),
            ),
        ];

        for (label, hive_name, hive, maybe_dir) in startup_dirs {
            if let Some(dir) = maybe_dir {
                if let Ok(rd) = std::fs::read_dir(&dir) {
                    for entry in rd.flatten() {
                        let path = entry.path();
                        if !path.is_file() {
                            continue;
                        }
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        if name.eq_ignore_ascii_case("desktop.ini") {
                            continue;
                        }
                        let full = path.to_string_lossy().to_string();
                        let sig = verify_signature_cached(&full, sig_cache, &mut budget);
                        let enabled = read_startup_approved(hive, APPROVED_FOLDER, &name);
                        entries.push(PersistenceEntry {
                            id: format!("file:{}", full),
                            name,
                            source: label.to_string(),
                            hive: hive_name.to_string(),
                            command: full.clone(),
                            exe_path: full,
                            registry_key: Some(dir.clone()),
                            enabled,
                            signature_status: sig,
                            threat_level: crate::models::ThreatLevel::Safe,
                            threat_reasons: Vec::new(),
                            removable: true,
                        });
                    }
                }
            }
        }

        entries
    }

    pub fn set_startup_enabled_raw(id: &str, enabled: bool) -> Result<String, String> {
        if let Some(file_path) = id.strip_prefix("file:") {
            let p = Path::new(file_path);
            let file_name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .ok_or("Неверный путь к файлу автозагрузки")?;
            let is_all_users = std::env::var("PROGRAMDATA")
                .map(|pd| file_path.to_lowercase().starts_with(&pd.to_lowercase()))
                .unwrap_or(false);
            let hive = if is_all_users {
                HKEY_LOCAL_MACHINE
            } else {
                HKEY_CURRENT_USER
            };
            write_startup_approved(hive, APPROVED_FOLDER, &file_name, enabled)?;
            return Ok(if enabled {
                format!("Автозагрузка включена: {}", file_name)
            } else {
                format!("Автозагрузка отключена: {}", file_name)
            });
        }

        if let Some(rest) = id.strip_prefix("reg:") {
            let mut parts = rest.splitn(3, ':');
            let hive_name = parts.next().ok_or("Неверный идентификатор реестра")?;
            let subkey = parts.next().ok_or("Отсутствует путь ветки реестра")?;
            let val_name = parts.next().ok_or("Отсутствует имя параметра")?;

            if subkey.to_ascii_lowercase().ends_with("\\runonce") {
                return Err("Для однократных задач RunOnce переключение не поддерживается (можно только удалить)".to_string());
            }

            let hive = match hive_name {
                "HKCU" => HKEY_CURRENT_USER,
                "HKLM" => HKEY_LOCAL_MACHINE,
                _ => return Err("Неизвестный раздел реестра".to_string()),
            };
            let approved_subkey = resolve_approved_subkey(subkey);
            write_startup_approved(hive, approved_subkey, val_name, enabled)?;
            return Ok(if enabled {
                format!("Автозагрузка включена: {}", val_name)
            } else {
                format!("Автозагрузка отключена: {}", val_name)
            });
        }

        Err("Неизвестный тип записи автозагрузки".to_string())
    }

    pub fn add_startup_entry_raw(
        name: &str,
        exe_path: &str,
        args: &str,
        scope: &str,
        run_once: bool,
    ) -> Result<String, String> {
        let clean_name = name.trim();
        let clean_exe = exe_path.trim().trim_matches('"');
        let clean_args = args.trim();

        if clean_name.is_empty() {
            return Err("Укажите название задачи автозагрузки".to_string());
        }
        if clean_name.contains(':') || clean_name.contains('\\') || clean_name.contains('/') {
            return Err("Название не должно содержать символы : \\ /".to_string());
        }
        if clean_exe.is_empty() {
            return Err("Укажите путь к исполняемому файлу или скрипту".to_string());
        }
        if !Path::new(clean_exe).exists() {
            return Err(format!("Файл не найден: {}", clean_exe));
        }

        let command = if clean_exe.contains(' ') {
            if clean_args.is_empty() {
                format!("\"{}\"", clean_exe)
            } else {
                format!("\"{}\" {}", clean_exe, clean_args)
            }
        } else if clean_args.is_empty() {
            clean_exe.to_string()
        } else {
            format!("{} {}", clean_exe, clean_args)
        };

        let (hive, hive_label) = if scope.eq_ignore_ascii_case("HKLM") {
            (HKEY_LOCAL_MACHINE, "HKLM")
        } else {
            (HKEY_CURRENT_USER, "HKCU")
        };

        let subkey = if run_once {
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"
        } else {
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        };

        let root = RegKey::predef(hive);
        let (key, _) = root
            .create_subkey_with_flags(subkey, KEY_SET_VALUE)
            .map_err(|e| format!("Нет прав на запись в {} (нужен запуск от администратора): {}", hive_label, e))?;
        key.set_value(clean_name, &command)
            .map_err(|e| format!("Не удалось создать задачу автозагрузки: {}", e))?;

        if !run_once {
            let _ = write_startup_approved(hive, APPROVED_RUN, clean_name, true);
        }

        Ok(format!(
            "Добавлено в автозагрузку ({}\\{}): {}",
            hive_label,
            if run_once { "RunOnce" } else { "Run" },
            clean_name
        ))
    }

    pub fn delete_persistence_raw(id: &str) -> Result<String, String> {
        if let Some(file_path) = id.strip_prefix("file:") {
            std::fs::remove_file(file_path)
                .map_err(|e| format!("Не удалось удалить файл автозагрузки: {}", e))?;
            return Ok(format!("Удалено из папки автозагрузки: {}", file_path));
        }

        if let Some(rest) = id.strip_prefix("reg:") {
            let mut parts = rest.splitn(3, ':');
            let hive_name = parts.next().ok_or("Неверный идентификатор реестра")?;
            let subkey = parts.next().ok_or("Отсутствует путь ветки реестра")?;
            let val_name = parts.next().ok_or("Отсутствует имя параметра")?;

            let root = match hive_name {
                "HKCU" => RegKey::predef(HKEY_CURRENT_USER),
                "HKLM" => RegKey::predef(HKEY_LOCAL_MACHINE),
                _ => return Err("Неизвестный раздел реестра".to_string()),
            };

            let key = root
                .open_subkey_with_flags(subkey, KEY_SET_VALUE)
                .map_err(|e| format!("Нет прав на изменение реестра (запустите от администратора): {}", e))?;
            key.delete_value(val_name)
                .map_err(|e| format!("Ошибка удаления записи {}: {}", val_name, e))?;
            return Ok(format!("Удалено из автозагрузки реестра: {}", val_name));
        }

        Err("Неизвестный тип записи автозагрузки".to_string())
    }
    pub fn get_all_sockets_raw() -> Vec<(String, String, u16, String, u16, String, u32, bool, bool)> {
        // Кортеж: (protocol, local_ip, local_port, remote_ip, remote_port, state, pid, is_external, is_suspicious)
        let mut out = Vec::with_capacity(256);
        unsafe {
            // 1. Все TCPv4 сокеты
            let mut tcp_size: u32 = 0;
            let _ = GetExtendedTcpTable(
                null_mut(),
                &mut tcp_size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if tcp_size > 0 {
                let words = (tcp_size as usize + 3) / 4;
                let mut buf: Vec<u32> = vec![0; words];
                if GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut tcp_size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                ) == NO_ERROR
                {
                    let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                    let count = table.dwNumEntries as usize;
                    let rows_ptr = table.table.as_ptr();
                    for i in 0..count {
                        let row: MIB_TCPROW_OWNER_PID = std::ptr::read_unaligned(rows_ptr.add(i));
                        let lb = row.dwLocalAddr.to_ne_bytes();
                        let rb = row.dwRemoteAddr.to_ne_bytes();
                        let local_ip = format!("{}.{}.{}.{}", lb[0], lb[1], lb[2], lb[3]);
                        let remote_ip = format!("{}.{}.{}.{}", rb[0], rb[1], rb[2], rb[3]);
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        let remote_port = u16::from_be(row.dwRemotePort as u16);
                        let state = tcp_state_name(row.dwState).to_string();
                        let is_external = row.dwState != 2
                            && !is_private_or_loopback_ip(&remote_ip)
                            && remote_ip != "0.0.0.0";
                        let is_suspicious = (is_external && is_suspicious_port(remote_port))
                            || (row.dwState == 2 && is_suspicious_port(local_port));
                        out.push((
                            "TCP".to_string(),
                            local_ip,
                            local_port,
                            remote_ip,
                            remote_port,
                            state,
                            row.dwOwningPid,
                            is_external,
                            is_suspicious,
                        ));
                    }
                }
            }

            // 2. Все UDPv4 сокеты
            use windows_sys::Win32::NetworkManagement::IpHelper::{
                GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
                UDP_TABLE_OWNER_PID,
            };
            let mut udp_size: u32 = 0;
            let _ = GetExtendedUdpTable(
                null_mut(),
                &mut udp_size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if udp_size > 0 {
                let words = (udp_size as usize + 3) / 4;
                let mut buf: Vec<u32> = vec![0; words];
                if GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut udp_size,
                    0,
                    AF_INET as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                ) == NO_ERROR
                {
                    let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                    let count = table.dwNumEntries as usize;
                    let rows_ptr = table.table.as_ptr();
                    for i in 0..count {
                        let row: MIB_UDPROW_OWNER_PID = std::ptr::read_unaligned(rows_ptr.add(i));
                        let lb = row.dwLocalAddr.to_ne_bytes();
                        let local_ip = format!("{}.{}.{}.{}", lb[0], lb[1], lb[2], lb[3]);
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        let is_suspicious = is_suspicious_port(local_port);
                        out.push((
                            "UDP".to_string(),
                            local_ip,
                            local_port,
                            "*".to_string(),
                            0,
                            "BOUND".to_string(),
                            row.dwOwningPid,
                            false,
                            is_suspicious,
                        ));
                    }
                }
            }
        }
        out
    }

    const IFEO_TASKMGR_KEY: &str =
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe";

    fn normalize_exe_path(raw: &str) -> String {
        let extracted = extract_exe_from_command(raw);
        let candidate = if extracted.is_empty() {
            raw.trim().trim_matches('"').to_string()
        } else {
            extracted
        };
        candidate.replace('/', "\\").to_lowercase()
    }

    pub fn get_task_manager_status_raw() -> TaskManagerStatus {
        let current_exe_path = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        let current_debugger = root
            .open_subkey_with_flags(IFEO_TASKMGR_KEY, KEY_READ)
            .ok()
            .and_then(|key| key.get_value::<String, _>("Debugger").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let is_default = match (&current_debugger, current_exe_path.is_empty()) {
            (Some(dbg), false) => normalize_exe_path(dbg) == normalize_exe_path(&current_exe_path),
            _ => false,
        };

        TaskManagerStatus {
            supported: true,
            is_default,
            current_debugger,
            current_exe_path,
        }
    }

    pub fn set_default_task_manager_raw() -> Result<TaskManagerStatus, String> {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Не удалось определить путь к текущему exe: {}", e))?;
        let exe_str = exe_path.to_string_lossy().to_string();
        if exe_str.trim().is_empty() {
            return Err("Получен пустой путь к исполняемому файлу".to_string());
        }

        // Всегда используем собственный путь процесса вместо данных с фронтенда
        let debugger_val = format!("\"{}\"", exe_str);
        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        let (key, _) = root
            .create_subkey_with_flags(IFEO_TASKMGR_KEY, KEY_SET_VALUE)
            .map_err(|e| {
                format!(
                    "Нет прав на запись в HKLM\\...\\Image File Execution Options\\taskmgr.exe (запустите от администратора): {}",
                    e
                )
            })?;

        key.set_value("Debugger", &debugger_val).map_err(|e| {
            format!(
                "Не удалось назначить Rust Manager системным диспетчером задач: {}",
                e
            )
        })?;

        Ok(get_task_manager_status_raw())
    }

    pub fn restore_default_task_manager_raw() -> Result<TaskManagerStatus, String> {
        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        match root.open_subkey_with_flags(IFEO_TASKMGR_KEY, KEY_SET_VALUE) {
            Ok(key) => match key.delete_value("Debugger") {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!("Не удалось удалить параметр Debugger: {}", e));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Нет прав на изменение HKLM\\...\\Image File Execution Options\\taskmgr.exe (запустите от администратора): {}",
                    e
                ));
            }
        }

        Ok(get_task_manager_status_raw())
    }

    #[allow(dead_code)]
    pub fn try_relaunch_elevated() -> bool {
        if is_elevated() {
            return false;
        }
        if std::env::args().any(|a| a == "--no-elevate") {
            return false;
        }

        let Ok(exe_path) = std::env::current_exe() else {
            return false;
        };
        let exe_wide: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let verb_wide: Vec<u16> = OsStr::new("runas")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params_wide: Vec<u16> = OsStr::new("--no-elevate")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dir_wide: Option<Vec<u16>> = exe_path.parent().map(|p| {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        });

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut core::ffi::c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }

        const SW_SHOWNORMAL: i32 = 1;
        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                verb_wide.as_ptr(),
                exe_wide.as_ptr(),
                params_wide.as_ptr(),
                dir_wide.as_ref().map_or(null(), |v| v.as_ptr()),
                SW_SHOWNORMAL,
            )
        };
        res > 32
    }

    const SINGLE_INSTANCE_MUTEX: &str = "Local\\RustManager.SingleInstance.Mutex";
    const SINGLE_INSTANCE_EVENT: &str = "Local\\RustManager.SingleInstance.Show";

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const EVENT_MODIFY_STATE: u32 = 0x0002;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: u32 = 0;
    const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut core::ffi::c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLastError() -> u32;
        fn OpenMutexW(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn CreateMutexW(
            lp_mutex_attributes: *const SecurityAttributes,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn CreateEventW(
            lp_event_attributes: *const SecurityAttributes,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn OpenEventW(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn SetEvent(h_event: *mut core::ffi::c_void) -> i32;
        fn WaitForSingleObject(
            h_handle: *mut core::ffi::c_void,
            dw_milliseconds: u32,
        ) -> u32;
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut core::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn signal_show_event() {
        let ev_name = to_wide(SINGLE_INSTANCE_EVENT);
        unsafe {
            let ev = OpenEventW(EVENT_MODIFY_STATE, 0, ev_name.as_ptr());
            if !ev.is_null() {
                let _ = SetEvent(ev);
                CloseHandle(ev);
            }
        }
    }

    pub fn try_signal_existing_instance() -> bool {
        let mutex_name = to_wide(SINGLE_INSTANCE_MUTEX);
        unsafe {
            let h = OpenMutexW(SYNCHRONIZE, 0, mutex_name.as_ptr());
            if !h.is_null() {
                CloseHandle(h);
                signal_show_event();
                return true;
            }
            if GetLastError() == ERROR_ACCESS_DENIED {
                signal_show_event();
                return true;
            }
        }
        false
    }

    pub fn acquire_single_instance() -> Option<(usize, usize)> {
        let mutex_name = to_wide(SINGLE_INSTANCE_MUTEX);
        let event_name = to_wide(SINGLE_INSTANCE_EVENT);
        unsafe {
            let mutex = CreateMutexW(null(), 0, mutex_name.as_ptr());
            let err = GetLastError();
            if mutex.is_null() {
                if err == ERROR_ACCESS_DENIED {
                    signal_show_event();
                    return None;
                }
                // На случай неожиданной ошибки ОС не блокируем запуск приложения
                return Some((0, 0));
            }
            if err == ERROR_ALREADY_EXISTS {
                CloseHandle(mutex);
                signal_show_event();
                return None;
            }

            // Разрешаем не-повышенным копиям (Medium IL, например Ctrl+Shift+Esc)
            // сигнализировать событие показа уже запущенного elevated-окна.
            let sddl = to_wide("D:(A;;0x00100002;;;IU)(A;;GA;;;BA)(A;;GA;;;SY)S:(ML;;NW;;;ME)");
            let mut sd: *mut core::ffi::c_void = null_mut();
            let sd_ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            ) != 0;

            let sa = SecurityAttributes {
                n_length: size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd,
                b_inherit_handle: 0,
            };
            let sa_ptr = if sd_ok { &sa } else { null() };
            let ev = CreateEventW(sa_ptr, 0, 0, event_name.as_ptr());
            if sd_ok && !sd.is_null() {
                let _ = LocalFree(sd);
            }

            Some((mutex as usize, ev as usize))
        }
    }

    pub fn close_handle_raw(raw: usize) {
        if raw != 0 {
            unsafe {
                CloseHandle(raw as *mut core::ffi::c_void);
            }
        }
    }

    pub fn spawn_show_listener<F>(event_handle: usize, on_show: F)
    where
        F: Fn() + Send + 'static,
    {
        if event_handle == 0 {
            return;
        }
        std::thread::Builder::new()
            .name("rm-single-instance".to_string())
            .spawn(move || unsafe {
                let ev = event_handle as *mut core::ffi::c_void;
                loop {
                    let wait = WaitForSingleObject(ev, INFINITE);
                    if wait != WAIT_OBJECT_0 {
                        break;
                    }
                    on_show();
                }
                CloseHandle(ev);
            })
            .ok();
    }
}

pub fn get_all_sockets_raw() -> Vec<(String, String, u16, String, u16, String, u32, bool, bool)> {
    #[cfg(target_os = "windows")]
    {
        win_impl::get_all_sockets_raw()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        win_impl::is_elevated()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn get_thread_counts() -> HashMap<u32, u32> {
    #[cfg(target_os = "windows")]
    {
        win_impl::get_thread_counts()
    }
    #[cfg(not(target_os = "windows"))]
    {
        HashMap::new()
    }
}

pub fn get_visible_window_pids() -> HashSet<u32> {
    #[cfg(target_os = "windows")]
    {
        win_impl::get_visible_window_pids()
    }
    #[cfg(not(target_os = "windows"))]
    {
        HashSet::new()
    }
}

pub fn get_tcp_connections_by_pid() -> HashMap<u32, Vec<TcpConnectionInfo>> {
    #[cfg(target_os = "windows")]
    {
        win_impl::get_tcp_connections_by_pid()
    }
    #[cfg(not(target_os = "windows"))]
    {
        HashMap::new()
    }
}

pub fn verify_authenticode_native(path: &str) -> SignatureStatus {
    #[cfg(target_os = "windows")]
    {
        win_impl::verify_authenticode(path)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        SignatureStatus::Unknown
    }
}

pub fn scan_persistence_raw(
    sig_cache: &mut HashMap<String, CachedSignature>,
) -> Vec<PersistenceEntry> {
    #[cfg(target_os = "windows")]
    {
        win_impl::scan_persistence_raw(sig_cache)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = sig_cache;
        Vec::new()
    }
}

pub fn delete_persistence_raw(id: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_impl::delete_persistence_raw(id)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(format!("Удаление автозагрузки доступно на Windows ({})", id))
    }
}

pub fn set_startup_enabled_raw(id: &str, enabled: bool) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_impl::set_startup_enabled_raw(id, enabled)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (id, enabled);
        Err("Управление автозагрузкой доступно на Windows".to_string())
    }
}

pub fn add_startup_entry_raw(
    name: &str,
    exe_path: &str,
    args: &str,
    scope: &str,
    run_once: bool,
) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_impl::add_startup_entry_raw(name, exe_path, args, scope, run_once)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (name, exe_path, args, scope, run_once);
        Err("Добавление задач автозагрузки доступно на Windows".to_string())
    }
}

pub fn get_task_manager_status_raw() -> TaskManagerStatus {
    #[cfg(target_os = "windows")]
    {
        win_impl::get_task_manager_status_raw()
    }
    #[cfg(not(target_os = "windows"))]
    {
        TaskManagerStatus {
            supported: false,
            is_default: false,
            current_debugger: None,
            current_exe_path: String::new(),
        }
    }
}

pub fn set_default_task_manager_raw() -> Result<TaskManagerStatus, String> {
    #[cfg(target_os = "windows")]
    {
        win_impl::set_default_task_manager_raw()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Замена системного диспетчера задач доступна только на Windows".to_string())
    }
}

pub fn restore_default_task_manager_raw() -> Result<TaskManagerStatus, String> {
    #[cfg(target_os = "windows")]
    {
        win_impl::restore_default_task_manager_raw()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Восстановление системного диспетчера задач доступно только на Windows".to_string())
    }
}

pub fn try_relaunch_elevated() -> bool {
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    {
        win_impl::try_relaunch_elevated()
    }
    #[cfg(not(all(target_os = "windows", not(debug_assertions))))]
    {
        false
    }
}

pub struct SingleInstanceGuard {
    #[cfg(target_os = "windows")]
    mutex_handle: usize,
    #[cfg(target_os = "windows")]
    event_handle: usize,
}

impl SingleInstanceGuard {
    pub fn event_handle(&self) -> usize {
        #[cfg(target_os = "windows")]
        {
            self.event_handle
        }
        #[cfg(not(target_os = "windows"))]
        {
            0
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            win_impl::close_handle_raw(self.mutex_handle);
        }
    }
}

pub fn try_signal_existing_instance() -> bool {
    #[cfg(target_os = "windows")]
    {
        win_impl::try_signal_existing_instance()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    #[cfg(target_os = "windows")]
    {
        win_impl::acquire_single_instance().map(|(mutex_handle, event_handle)| SingleInstanceGuard {
            mutex_handle,
            event_handle,
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        Some(SingleInstanceGuard {})
    }
}

pub fn spawn_show_listener<F>(event_handle: usize, on_show: F)
where
    F: Fn() + Send + 'static,
{
    #[cfg(target_os = "windows")]
    {
        win_impl::spawn_show_listener(event_handle, on_show);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (event_handle, on_show);
    }
}
