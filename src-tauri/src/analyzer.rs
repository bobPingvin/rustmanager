use crate::models::{PersistenceEntry, SignatureStatus, TcpConnectionInfo, ThreatLevel};

pub const SYSTEM_PROCESS_NAMES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "taskmgr.exe",
    "spoolsv.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "sihost.exe",
    "ctfmon.exe",
    "fontdrvhost.exe",
    "audiodg.exe",
    "taskhostw.exe",
];

pub const CRITICAL_SYSTEM_NAMES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
];

/// Опечатки/омоглифы системных процессов Windows (частый приём маскировки троянов и майнеров).
const LOOKALIKE_SYSTEM_NAMES: &[&str] = &[
    "svch0st.exe",
    "scvhost.exe",
    "svhost.exe",
    "svchostt.exe",
    "svchost32.exe",
    "svchost64.exe",
    "csrs.exe",
    "cssrs.exe",
    "csrsss.exe",
    "lsas.exe",
    "lssas.exe",
    "lsasss.exe",
    "isass.exe",
    "expl0rer.exe",
    "expiorer.exe",
    "explorerr.exe",
    "winl0gon.exe",
    "winlog0n.exe",
    "taskmngr.exe",
    "taskmgrr.exe",
    "runt1mebroker.exe",
    "searchh0st.exe",
    "conh0st.exe",
    "sp00lsv.exe",
    "winlnit.exe",
];

/// Двойные расширения (маскировка исполняемых файлов под документы/медиа).
const DOUBLE_EXT_PATTERNS: &[&str] = &[
    ".pdf.exe",
    ".doc.exe",
    ".docx.exe",
    ".xls.exe",
    ".xlsx.exe",
    ".txt.exe",
    ".jpg.exe",
    ".jpeg.exe",
    ".png.exe",
    ".gif.exe",
    ".mp4.exe",
    ".mp3.exe",
    ".zip.exe",
    ".rar.exe",
    ".7z.exe",
    ".pdf.scr",
    ".jpg.scr",
    ".png.scr",
    ".doc.scr",
    ".txt.bat",
    ".pdf.bat",
    ".doc.vbs",
    ".txt.vbs",
    ".png.js",
    ".pdf.cmd",
    ".docx.cmd",
];

const MINER_KEYWORDS: &[&str] = &[
    "xmrig",
    "xmrigcc",
    "stratum+tcp",
    "stratum+ssl",
    "stratum://",
    "--donate-level",
    "pool.",
    "supportxmr",
    "nanopool",
    "ethermine",
    "nicehash",
    "cryptonight",
    "randomx",
    "ethash",
    "kawpow",
    "--algo",
    "--worker",
    "monero",
    "cpuminer",
    "nbminer",
    "t-rex",
    "lolminer",
    "phoenixminer",
    "gminer",
    "rigel",
    "bzminer",
    "onezerominer",
    "wildrig",
    "xmr-stak",
    "nanominer",
    "teamredminer",
    "srbminer",
    "minergate",
    "2miners",
    "f2pool",
    "herominers",
    "unmineable",
    "kryptex",
];

const SUSPICIOUS_PATH_FRAGMENTS: &[&str] = &[
    "\\appdata\\local\\temp\\",
    "\\appdata\\local\\microsoft\\windows\\inetcache\\",
    "\\appdata\\roaming\\",
    "\\windows\\temp\\",
    "\\windows\\debug\\",
    "\\programdata\\temp\\",
    "\\programdata\\microsoft\\cache\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\perflogs\\",
    "/tmp/",
    "/var/tmp/",
];

const SUSPICIOUS_FLAGS: &[&str] = &[
    "--donate-level",
    "--tls",
    "--algo",
    "--worker",
    "-o ",
    "-u ",
    "-p x",
    "--keepalive",
    "-k ",
    "--cpu-max-threads-hint",
    "-enc ",
    "-encodedcommand",
    "-windowstyle hidden",
    "-w hidden",
    "/i:http",
    "-urlcache",
    "frombase64string",
    "downloadstring",
    "downloadfile",
    "invoke-expression",
    "delete shadows",
];

pub struct StaticAnalysis {
    pub score: u8,
    pub reasons: Vec<String>,
    pub matched_flags: Vec<String>,
    pub in_suspicious_path: bool,
    pub is_windows_name: bool,
    pub in_trusted_windows_dir: bool,
    pub is_appx_system_pkg: bool,
    pub has_behavioral_hit: bool,
    pub path_only_score: u8,
}

/// Статический анализ пути и командной строки (кэшируется по PID/пути для нулевой нагрузки CPU).
pub fn analyze_static(name: &str, exe_path: &str, cmd_line: &str) -> StaticAnalysis {
    let lower_name = name.to_lowercase();
    let lower_path = exe_path.replace('/', "\\").to_lowercase();
    let lower_cmd = cmd_line.to_lowercase();

    let mut score: u8 = 0;
    let mut path_only_score: u8 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let mut matched_flags: Vec<String> = Vec::new();
    let mut has_behavioral_hit = false;

    let is_windows_name = SYSTEM_PROCESS_NAMES.contains(&lower_name.as_str());
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .trim_end_matches('\\')
        .to_lowercase();
    let program_files = std::env::var("ProgramFiles")
        .unwrap_or_else(|_| "C:\\Program Files".to_string())
        .trim_end_matches('\\')
        .to_lowercase();

    // Windows 10/11 системные компоненты живут не только в System32/SysWOW64,
    // но и в SystemApps (SearchHost.exe, StartMenuExperienceHost.exe, TextInputHost.exe),
    // ImmersiveControlPanel (SystemSettings.exe), WinSxS, UUS и Program Files\WindowsApps\Microsoft*.
    let is_appx_system_pkg = lower_path.starts_with(&format!("{}\\systemapps\\", sys_root))
        || lower_path.starts_with(&format!("{}\\immersivecontrolpanel\\", sys_root))
        || lower_path.starts_with(&format!("{}\\windowsapps\\microsoft", program_files));

    let in_trusted_windows_dir = lower_path.starts_with(&format!("{}\\system32\\", sys_root))
        || lower_path.starts_with(&format!("{}\\syswow64\\", sys_root))
        || lower_path.starts_with(&format!("{}\\winsxs\\", sys_root))
        || lower_path.starts_with(&format!("{}\\servicing\\", sys_root))
        || lower_path.starts_with(&format!("{}\\uus\\", sys_root))
        || is_appx_system_pkg
        || (lower_name == "explorer.exe"
            && (lower_path == format!("{}\\explorer.exe", sys_root)
                || lower_path == format!("{}\\syswow64\\explorer.exe", sys_root)));

    // 1. Маскировка под системный процесс вне доверенной папки Windows
    if is_windows_name && !exe_path.is_empty() && !in_trusted_windows_dir {
        score = score.saturating_add(55);
        has_behavioral_hit = true;
        reasons.push(format!(
            "Маскировка под системный процесс {} вне доверенной папки Windows",
            name
        ));
    }

    // 2. Опечатки/омоглифы системных имён (svch0st.exe, scvhost.exe, lssas.exe и др.)
    if LOOKALIKE_SYSTEM_NAMES.contains(&lower_name.as_str()) {
        score = score.saturating_add(60);
        has_behavioral_hit = true;
        reasons.push(format!(
            "Имя процесса ({}) имитирует системную службу Windows (подмена символов)",
            name
        ));
    }

    // 3. Двойное расширение (.pdf.exe, .jpg.scr и т.д.)
    if DOUBLE_EXT_PATTERNS
        .iter()
        .any(|pat| lower_name.ends_with(pat) || lower_path.ends_with(pat))
    {
        score = score.saturating_add(60);
        has_behavioral_hit = true;
        reasons.push("Двойное расширение файла — частый признак маскировки трояна/дроппера".to_string());
    }

    // 4. Подозрительные каталоги запуска
    let mut in_suspicious_path = false;
    if !in_trusted_windows_dir {
        if let Some(frag) = SUSPICIOUS_PATH_FRAGMENTS
            .iter()
            .find(|f| lower_path.contains(**f))
        {
            in_suspicious_path = true;
            if frag.contains("recycle") {
                score = score.saturating_add(55);
                has_behavioral_hit = true;
                reasons.push("Запуск исполняемого файла из корзины ($Recycle.Bin)".to_string());
            } else if frag.contains("temp")
                || frag.contains("/tmp/")
                || frag.contains("public")
                || frag.contains("inetcache")
                || frag.contains("perflogs")
                || frag.contains("\\windows\\debug\\")
            {
                score = score.saturating_add(30);
                path_only_score = path_only_score.saturating_add(30);
                reasons.push(
                    "Запуск исполняемого файла из временной или общедоступной директории"
                        .to_string(),
                );
            } else if frag.contains("roaming") || frag.contains("cache") {
                score = score.saturating_add(18);
                path_only_score = path_only_score.saturating_add(18);
                reasons.push("Запуск из скрытого пользовательского каталога AppData\\Roaming".to_string());
            } else {
                score = score.saturating_add(15);
                path_only_score = path_only_score.saturating_add(15);
                reasons.push("Запуск напрямую из каталога загрузок Downloads".to_string());
            }
        }
    }

    // 5. Сигнатуры криптомайнеров и пулов
    let mut miner_hit = false;
    for kw in MINER_KEYWORDS {
        if lower_cmd.contains(kw) || lower_name.contains(kw) {
            miner_hit = true;
            matched_flags.push((*kw).to_string());
        }
    }
    if miner_hit {
        score = score.saturating_add(65);
        has_behavioral_hit = true;
        reasons.push(
            "Обнаружены характерные сигнатуры криптомайнера или адреса пула в параметрах запуска"
                .to_string(),
        );
    }

    for flag in SUSPICIOUS_FLAGS {
        if lower_cmd.contains(flag) && !matched_flags.contains(&(*flag).to_string()) {
            matched_flags.push((*flag).to_string());
        }
    }

    // 6. Поведение PowerShell-загрузчика / обфускация
    let is_shell = lower_name == "powershell.exe" || lower_name == "pwsh.exe";
    let ps_obfuscated = lower_cmd.contains("-windowstyle hidden")
        || lower_cmd.contains("-w hidden")
        || lower_cmd.contains("-encodedcommand")
        || lower_cmd.contains(" -enc ");
    let ps_dropper = is_shell
        && (lower_cmd.contains("downloadstring")
            || lower_cmd.contains("downloadfile")
            || lower_cmd.contains("frombase64string")
            || lower_cmd.contains("invoke-expression")
            || lower_cmd.contains(" iex ")
            || lower_cmd.contains("iex(")
            || lower_cmd.contains("discord.com/api/webhooks"));
    if ps_obfuscated || ps_dropper {
        score = score.saturating_add(if ps_dropper { 55 } else { 40 });
        has_behavioral_hit = true;
        reasons.push(
            "Скрытый или обфусцированный запуск PowerShell с признаками загрузки payload"
                .to_string(),
        );
    }

    // 7. Признаки программы-вымогателя (удаление теневых копий / бэкапов загрузки)
    if lower_cmd.contains("vssadmin") && lower_cmd.contains("delete") && lower_cmd.contains("shadows")
        || (lower_cmd.contains("bcdedit") && lower_cmd.contains("recoveryenabled") && lower_cmd.contains("no"))
        || (lower_cmd.contains("wbadmin") && lower_cmd.contains("delete") && lower_cmd.contains("catalog"))
    {
        score = score.saturating_add(75);
        has_behavioral_hit = true;
        reasons.push(
            "Критическая активность: попытка удалить теневые копии или отключить восстановление Windows"
                .to_string(),
        );
    }

    // 8. Злоупотребление системными LOLBin-утилитами
    let lolbin_hit = ((lower_name == "rundll32.exe"
        || lower_name == "regsvr32.exe"
        || lower_name == "mshta.exe")
        && (lower_cmd.contains("http://")
            || lower_cmd.contains("https://")
            || lower_cmd.contains("vbscript:")
            || lower_cmd.contains("javascript:")
            || lower_cmd.contains("scrobj.dll")
            || lower_cmd.contains("\\temp\\")
            || lower_cmd.contains("\\$recycle.bin\\")))
        || (lower_name == "certutil.exe"
            && (lower_cmd.contains("-urlcache")
                || lower_cmd.contains("-split")
                || lower_cmd.contains("-decode")))
        || (lower_name == "bitsadmin.exe"
            && (lower_cmd.contains("/transfer")
                || lower_cmd.contains("http://")
                || lower_cmd.contains("https://")))
        || ((lower_name == "wscript.exe" || lower_name == "cscript.exe")
            && (lower_cmd.contains("\\temp\\")
                || lower_cmd.contains("\\appdata\\")
                || lower_cmd.contains("\\downloads\\")
                || lower_cmd.contains("\\users\\public\\")))
        || (lower_name == "schtasks.exe"
            && lower_cmd.contains("/create")
            && (lower_cmd.contains("\\temp\\")
                || lower_cmd.contains("powershell")
                || lower_cmd.contains("http://")
                || lower_cmd.contains("https://")));
    if lolbin_hit {
        score = score.saturating_add(50);
        has_behavioral_hit = true;
        reasons.push(
            "Подозрительный LOLBin-запуск системной утилиты с удалённым или временным payload"
                .to_string(),
        );
    }

    StaticAnalysis {
        score,
        reasons,
        matched_flags,
        in_suspicious_path,
        is_windows_name,
        in_trusted_windows_dir,
        is_appx_system_pkg,
        has_behavioral_hit,
        path_only_score,
    }
}

/// Финальный расчёт угрозы с учётом динамического CPU, цифровой подписи Authenticode и TCP-портов.
pub fn combine_threat_signals(
    base: &StaticAnalysis,
    cpu_usage: f32,
    sig: SignatureStatus,
    tcp_connections: &[TcpConnectionInfo],
) -> (ThreatLevel, u8, Vec<String>) {
    let mut score = base.score;
    let mut reasons = base.reasons.clone();

    match sig {
        SignatureStatus::Invalid => {
            score = score.saturating_add(65);
            reasons.push(
                "Нарушена или отозвана цифровая подпись файла (Authenticode Invalid)".to_string(),
            );
        }
        SignatureStatus::Unsigned => {
            if base.is_windows_name && base.in_trusted_windows_dir {
                // Системные Appx/CBS-компоненты (например, SearchHost.exe в SystemApps)
                // подписаны через AppxSignature.p7x, а не через PE/CatRoot, поэтому
                // без поведенческих аномалий не считаем их подозрительными.
                if !base.is_appx_system_pkg {
                    score = score.saturating_add(25);
                    reasons.push(
                        "У системного файла Windows не удалось подтвердить цифровую подпись (ни встроенную, ни в каталоге .cat)"
                            .to_string(),
                    );
                }
            } else if base.in_suspicious_path {
                score = score.saturating_add(20);
                reasons.push("Исполняемый файл не подписан издателем".to_string());
            }
        }
        SignatureStatus::Valid => {
            // Снижаем шум от легитимных подписанных программ и установщиков
            // из Downloads / AppData\Roaming, если нет поведенческих срабатываний.
            if !base.has_behavioral_hit && base.path_only_score > 0 {
                score = score.saturating_sub(base.path_only_score);
                reasons.clear();
            }
        }
        SignatureStatus::Unknown => {}
    }

    let pool_conns: Vec<&TcpConnectionInfo> = tcp_connections
        .iter()
        .filter(|c| c.is_suspicious_port)
        .collect();
    if !pool_conns.is_empty() {
        let first = pool_conns[0];
        score = score.saturating_add(50);
        reasons.push(format!(
            "Активное сетевое подключение на характерный порт майнинг-пула ({}:{})",
            first.remote_ip, first.remote_port
        ));
    }

    let suspicious_unsigned = matches!(sig, SignatureStatus::Unsigned | SignatureStatus::Invalid)
        && !base.is_appx_system_pkg;
    if cpu_usage >= 25.0 && (base.in_suspicious_path || suspicious_unsigned) {
        score = score.saturating_add(18);
        reasons.push(format!(
            "Аномально высокая нагрузка CPU ({:.1}%) для неподписанного/недоверенного процесса",
            cpu_usage
        ));
    }

    let level = if score >= 50 {
        ThreatLevel::Danger
    } else if score >= 20 {
        ThreatLevel::Warning
    } else {
        ThreatLevel::Safe
    };

    (level, score.min(100), reasons)
}

pub fn analyze_persistence(entry: &mut PersistenceEntry) {
    let base = analyze_static(&entry.name, &entry.exe_path, &entry.command);
    let (level, _score, reasons) = combine_threat_signals(&base, 0.0, entry.signature_status, &[]);
    entry.threat_level = level;
    entry.threat_reasons = reasons;
}
