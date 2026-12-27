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

const MINER_KEYWORDS: &[&str] = &[
    "xmrig",
    "stratum+tcp",
    "stratum+ssl",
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
    "teamredminer",
    "srbminer",
    "minergate",
    "2miners",
    "f2pool",
    "herominers",
    "unmineable",
];

const SUSPICIOUS_PATH_FRAGMENTS: &[&str] = &[
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\windows\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\$recycle.bin\\",
    "\\programdata\\microsoft\\cache\\",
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
    "/i:http",
];

pub struct StaticAnalysis {
    pub score: u8,
    pub reasons: Vec<String>,
    pub matched_flags: Vec<String>,
    pub in_suspicious_path: bool,
    pub is_windows_name: bool,
    pub in_trusted_windows_dir: bool,
}

/// Статический анализ пути и командной строки (кэшируется по PID/пути для нулевой нагрузки CPU).
pub fn analyze_static(name: &str, exe_path: &str, cmd_line: &str) -> StaticAnalysis {
    let lower_name = name.to_lowercase();
    let lower_path = exe_path.to_lowercase();
    let lower_cmd = cmd_line.to_lowercase();

    let mut score: u8 = 0;
    let mut reasons: Vec<String> = Vec::new();
    let mut matched_flags: Vec<String> = Vec::new();

    let is_windows_name = SYSTEM_PROCESS_NAMES.contains(&lower_name.as_str());
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .trim_end_matches('\\')
        .to_lowercase();
    let in_trusted_windows_dir = lower_path.starts_with(&format!("{}\\system32\\", sys_root))
        || lower_path.starts_with(&format!("{}\\syswow64\\", sys_root))
        || (lower_name == "explorer.exe" && lower_path.starts_with(&format!("{}\\", sys_root)));

    if is_windows_name && !exe_path.is_empty() && !in_trusted_windows_dir {
        score = score.saturating_add(55);
        reasons.push(format!(
            "Маскировка под системный процесс {} вне доверенной папки Windows",
            name
        ));
    }

    let mut in_suspicious_path = false;
    if let Some(frag) = SUSPICIOUS_PATH_FRAGMENTS
        .iter()
        .find(|f| lower_path.contains(**f))
    {
        in_suspicious_path = true;
        if frag.contains("recycle") {
            score = score.saturating_add(55);
            reasons.push("Запуск исполняемого файла из корзины ($Recycle.Bin)".to_string());
        } else if frag.contains("temp") || frag.contains("/tmp/") || frag.contains("public") {
            score = score.saturating_add(30);
            reasons.push("Запуск исполняемого файла из временной директории Temp / Public".to_string());
        } else if frag.contains("roaming") || frag.contains("cache") {
            score = score.saturating_add(20);
            reasons.push("Запуск из скрытого пользовательского каталога AppData\\Roaming".to_string());
        } else {
            score = score.saturating_add(15);
            reasons.push("Запуск напрямую из каталога загрузок Downloads".to_string());
        }
    }

    let mut miner_hit = false;
    for kw in MINER_KEYWORDS {
        if lower_cmd.contains(kw) || lower_name.contains(kw) {
            miner_hit = true;
            matched_flags.push((*kw).to_string());
        }
    }
    if miner_hit {
        score = score.saturating_add(60);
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

    if lower_cmd.contains("-windowstyle hidden")
        || lower_cmd.contains("-encodedcommand")
        || lower_cmd.contains(" -enc ")
    {
        score = score.saturating_add(40);
        reasons.push("Скрытый запуск PowerShell или обфусцированная Base64-команда".to_string());
    }

    if (lower_name == "rundll32.exe" || lower_name == "regsvr32.exe" || lower_name == "mshta.exe")
        && (lower_cmd.contains("http://") || lower_cmd.contains("https://") || lower_cmd.contains("\\temp\\"))
    {
        score = score.saturating_add(45);
        reasons.push("Подозрительный LOLBin-запуск системной утилиты с удалённым или временным payload".to_string());
    }

    StaticAnalysis {
        score,
        reasons,
        matched_flags,
        in_suspicious_path,
        is_windows_name,
        in_trusted_windows_dir,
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
            reasons.push("Нарушена или отозвана цифровая подпись файла (Authenticode Invalid)".to_string());
        }
        SignatureStatus::Unsigned => {
            if base.is_windows_name && base.in_trusted_windows_dir {
                // Помечаем как предупреждение, а не мгновенный «вирус», если подпись
                // не найдена ни в самом файле, ни в каталоге безопасности Windows (.cat).
                score = score.saturating_add(30);
                reasons.push("У системного файла Windows не удалось подтвердить цифровую подпись (ни встроенную, ни в каталоге .cat)".to_string());
            } else if base.in_suspicious_path {
                score = score.saturating_add(15);
                reasons.push("Исполняемый файл не подписан издателем".to_string());
            }
        }
        SignatureStatus::Valid | SignatureStatus::Unknown => {}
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

    if cpu_usage >= 25.0 && (base.in_suspicious_path || matches!(sig, SignatureStatus::Unsigned | SignatureStatus::Invalid)) {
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
