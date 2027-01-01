//! Safe pure-Rust host hardware, power, thermal, and remote-session probes (`#![forbid(unsafe_code)]`).
//!
//! Keeps `srx-sys` free of `wgpu` and unsafe FFI (`K-INV-15`). Unprobed OS APIs report
//! [`RawProbeStatus::Unsupported`] so callers fail closed.

#[cfg(target_os = "macos")]
const PROBE_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
#[cfg(target_os = "macos")]
const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;
#[cfg(any(target_os = "macos", target_os = "windows", test))]
const PROBE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn drain_bounded_stdout<R: std::io::Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
fn run_cmd_stdout_bounded(
    bin: &str,
    args: &[&str],
    timeout: std::time::Duration,
    max_bytes: usize,
) -> Option<String> {
    let mut child = std::process::Command::new(bin)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let reader = std::thread::spawn(move || drain_bounded_stdout(stdout_pipe, max_bytes));
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return None;
                }
                let wait_for = PROBE_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };
    let stdout = reader.join().ok()?;
    if !status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn run_macos_probe_stdout(bin: &str, args: &[&str]) -> Option<String> {
    run_cmd_stdout_bounded(bin, args, PROBE_CMD_TIMEOUT, MAX_PROBE_STDOUT_BYTES)
}

/// Per-signal probe availability status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawProbeStatus {
    Live,
    Degraded,
    Unsupported,
}

/// Host power delivery state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawPowerState {
    Ac,
    Battery,
    LowPower,
    Unknown,
}

/// Host thermal throttle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
    Unknown,
}

/// Host session locality classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawRemoteState {
    Local,
    Ssh,
    Rdp,
    VirtualDisplay,
    Unknown,
}

/// Host GPU adapter classification without unsafe FFI or GPU crate dependencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RawGpuKind {
    Unknown,
    Hardware,
    Software,
    Virtual,
}

/// Pure-Rust snapshot of host hardware, power, thermal, accessibility, GPU, and environment probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawHostProbes {
    pub total_ram_bytes: Option<u64>,
    pub available_ram_bytes: Option<u64>,
    pub psi_some_avg10_bps: u16,
    pub cpu_cores: u32,
    pub memory_status: RawProbeStatus,
    pub power_state: RawPowerState,
    pub power_status: RawProbeStatus,
    pub thermal_state: RawThermalState,
    pub thermal_status: RawProbeStatus,
    pub remote_state: RawRemoteState,
    pub remote_status: RawProbeStatus,
    pub os_reduced_motion: bool,
    pub os_reduced_transparency: bool,
    pub accessibility_status: RawProbeStatus,
    pub gpu_kind: RawGpuKind,
    pub gpu_status: RawProbeStatus,
    pub vram_budget_bytes: Option<u64>,
    pub vram_usage_bytes: Option<u64>,
    pub term_dumb: bool,
    pub no_color: bool,
    pub has_display: bool,
}

/// Parses a `reg.exe query` output line for `value_name`, returning the trimmed data payload.
pub fn parse_windows_reg_value<'a>(raw: &'a str, value_name: &str) -> Option<&'a str> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(3, |c: char| c.is_ascii_whitespace());
        let name = parts.next()?.trim();
        if !name.eq_ignore_ascii_case(value_name) {
            continue;
        }
        let after_name = trimmed.get(name.len()..)?.trim_start();
        let (reg_type, rest) = after_name.split_once(|c: char| c.is_ascii_whitespace())?;
        if !reg_type.to_ascii_uppercase().starts_with("REG_") {
            continue;
        }
        let value = rest.trim();
        return (!value.is_empty()).then_some(value);
    }
    None
}

/// Parses a Windows `REG_DWORD` or numeric `REG_SZ` registry value as a boolean.
pub fn parse_windows_reg_dword_bool(raw: &str, value_name: &str) -> Option<bool> {
    let val = parse_windows_reg_value(raw, value_name)?;
    let parsed = if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        val.parse::<u64>().ok()?
    };
    Some(parsed != 0)
}

fn parse_windows_mem_quantity_bytes(rhs: &str) -> Option<u64> {
    let trimmed = rhs.trim();
    let lower = trimmed.to_ascii_lowercase();
    let mult = if lower.ends_with("gib") || lower.ends_with("gb") {
        1_073_741_824u64
    } else if lower.ends_with("mib") || lower.ends_with("mb") {
        1_048_576u64
    } else if lower.ends_with("kib") || lower.ends_with("kb") {
        1_024u64
    } else {
        return None;
    };
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(mult)
}

/// Parses Windows `systeminfo /FO LIST` physical memory lines into `(total_bytes, available_bytes)`.
pub fn parse_windows_systeminfo_memory(raw: &str) -> (Option<u64>, Option<u64>) {
    let mut total = None;
    let mut avail = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rhs) = trimmed.strip_prefix("Total Physical Memory:") {
            total = parse_windows_mem_quantity_bytes(rhs);
        } else if let Some(rhs) = trimmed.strip_prefix("Available Physical Memory:") {
            avail = parse_windows_mem_quantity_bytes(rhs);
        }
    }
    (total, avail)
}

/// Parses a positive decimal byte count from Linux sysfs output.
pub fn parse_sysfs_u64_bytes(raw: &str) -> Option<u64> {
    let val = raw.trim().parse::<u64>().ok()?;
    (val > 0).then_some(val)
}

/// Computes an Apple Silicon unified-memory GPU working-set budget from total RAM and optional `iogpu.wired_limit_mb`.
pub fn compute_apple_silicon_vram_budget_bytes(
    total_ram_bytes: u64,
    wired_limit_mb: Option<u64>,
) -> Option<u64> {
    if total_ram_bytes == 0 {
        return None;
    }
    if let Some(mb) = wired_limit_mb
        && mb > 0
    {
        return mb
            .checked_mul(1_048_576)
            .map(|bytes| bytes.min(total_ram_bytes));
    }
    let default_bytes = if total_ram_bytes >= 16 * 1_073_741_824 {
        (total_ram_bytes / 4).saturating_mul(3)
    } else {
        (total_ram_bytes / 3).saturating_mul(2)
    };
    Some(default_bytes)
}

/// Parses Windows `reg.exe query` VRAM bytes from `REG_QWORD`, `REG_DWORD`, or 4/8-byte LE `REG_BINARY`.
pub fn parse_windows_reg_vram_bytes(raw: &str, value_name: &str) -> Option<u64> {
    for line in raw.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(3, |c: char| c.is_ascii_whitespace());
        let name = parts.next()?.trim();
        if !name.eq_ignore_ascii_case(value_name) {
            continue;
        }
        let after_name = trimmed.get(name.len()..)?.trim_start();
        let (reg_type, rest) = after_name.split_once(|c: char| c.is_ascii_whitespace())?;
        let val = rest.trim();
        if val.is_empty() {
            return None;
        }
        let reg_upper = reg_type.to_ascii_uppercase();
        if reg_upper == "REG_QWORD" || reg_upper == "REG_DWORD" {
            let parsed =
                if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).ok()?
                } else {
                    val.parse::<u64>().ok()?
                };
            return (parsed > 0).then_some(parsed);
        }
        if reg_upper == "REG_BINARY" {
            if val.len() != 8 && val.len() != 16 {
                return None;
            }
            let (pairs, rem) = val.as_bytes().as_chunks::<2>();
            if !rem.is_empty() {
                return None;
            }
            let mut out = 0u64;
            for (idx, pair) in pairs.iter().enumerate() {
                let hex_pair = std::str::from_utf8(pair).ok()?;
                let byte = u8::from_str_radix(hex_pair, 16).ok()?;
                out |= u64::from(byte) << (idx * 8);
            }
            return (out > 0).then_some(out);
        }
        return None;
    }
    None
}

/// Returns `true` when Linux graphics environment variables force a software rasterizer.
pub fn classify_linux_gpu_env(
    libgl_always_software: Option<&str>,
    gallium_driver: Option<&str>,
    mesa_loader_override: Option<&str>,
    vk_icd_filenames: Option<&str>,
) -> bool {
    if libgl_always_software
        .map(str::trim)
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    if gallium_driver
        .map(str::trim)
        .is_some_and(|v| v.eq_ignore_ascii_case("llvmpipe") || v.eq_ignore_ascii_case("softpipe"))
    {
        return true;
    }
    if mesa_loader_override.map(str::trim).is_some_and(|v| {
        v.eq_ignore_ascii_case("swrast")
            || v.eq_ignore_ascii_case("llvmpipe")
            || v.eq_ignore_ascii_case("softpipe")
    }) {
        return true;
    }
    vk_icd_filenames.is_some_and(|v| {
        let lower = v.to_ascii_lowercase();
        lower.contains("lvp_icd") || lower.contains("swiftshader")
    })
}

/// Classifies a Linux DRM PCI vendor ID hex string (`0x10de`, `1af4`, etc.) without waking `D3cold`.
pub fn classify_pci_gpu_vendor(vendor_hex: &str) -> RawGpuKind {
    let trimmed = vendor_hex.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    match hex.to_ascii_lowercase().as_str() {
        "1af4" | "15ad" | "1234" | "80ee" | "1414" => RawGpuKind::Virtual,
        "10de" | "1002" | "8086" | "13b5" | "5143" => RawGpuKind::Hardware,
        _ => RawGpuKind::Unknown,
    }
}

/// Maps Linux `/sys/firmware/acpi/platform_profile` contents to [`RawPowerState::LowPower`].
pub fn parse_linux_platform_profile(raw: &str) -> Option<RawPowerState> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low-power" | "quiet" => Some(RawPowerState::LowPower),
        _ => None,
    }
}

/// Parses boolean output from macOS `defaults read` (`1`/`0`, `true`/`false`, `YES`/`NO`).
pub fn parse_macos_defaults_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Classifies a GPU probe from an optional adapter/chip brand string and forced-software env flag.
pub fn classify_gpu_probe(
    adapter_name: Option<&str>,
    force_software_env: bool,
) -> (RawGpuKind, RawProbeStatus) {
    if force_software_env {
        return (RawGpuKind::Software, RawProbeStatus::Live);
    }
    let Some(name) = adapter_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return (RawGpuKind::Unknown, RawProbeStatus::Unsupported);
    };
    if is_software_rasterizer_name(name) {
        (RawGpuKind::Software, RawProbeStatus::Live)
    } else if is_virtual_display_driver_name(name) {
        (RawGpuKind::Virtual, RawProbeStatus::Live)
    } else {
        (RawGpuKind::Hardware, RawProbeStatus::Live)
    }
}

/// Returns `true` when `name` matches a known software rasterizer adapter.
pub fn is_software_rasterizer_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "llvmpipe",
        "lavapipe",
        "lvp",
        "softpipe",
        "swiftshader",
        "microsoft basic render driver",
        "microsoft basic display adapter",
        "warp",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Returns `true` when `name` matches a known virtual streaming display driver.
pub fn is_virtual_display_driver_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "parsec virtual display",
        "iddsampledriver",
        "virtual display",
        "moonlight",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Classifies session locality from standard remote environment variables.
pub fn classify_remote_env(
    ssh_connection: Option<&str>,
    ssh_tty: Option<&str>,
    session_name: Option<&str>,
    display: Option<&str>,
    wayland_display: Option<&str>,
) -> RawRemoteState {
    if ssh_connection.is_some_and(|v| !v.is_empty()) || ssh_tty.is_some_and(|v| !v.is_empty()) {
        return RawRemoteState::Ssh;
    }
    if session_name.is_some_and(|v| v.to_ascii_uppercase().starts_with("RDP-")) {
        return RawRemoteState::Rdp;
    }
    let has_wayland = wayland_display.is_some_and(|v| !v.is_empty());
    if !has_wayland
        && let Some(disp) = display
        && !disp.is_empty()
        && !disp.starts_with(':')
        && !disp.starts_with('/')
    {
        return RawRemoteState::Ssh;
    }
    RawRemoteState::Local
}

/// Parses macOS `vm_stat` output into approximate available RAM bytes (`free + inactive + speculative + purgeable`).
pub fn parse_macos_vm_stat_available_bytes(raw: &str) -> Option<u64> {
    let page_size = raw.lines().find_map(|line| {
        let marker = "page size of ";
        let start = line.find(marker)? + marker.len();
        let rest = &line[start..];
        let end = rest.find(" bytes")?;
        rest[..end].trim().parse::<u64>().ok().filter(|&n| n > 0)
    })?;
    let mut pages = 0u64;
    let mut matched = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        let is_reclaimable = trimmed.starts_with("Pages free:")
            || trimmed.starts_with("Pages inactive:")
            || trimmed.starts_with("Pages speculative:")
            || trimmed.starts_with("Pages purgeable:");
        if !is_reclaimable {
            continue;
        }
        if let Some((_, val)) = trimmed.split_once(':')
            && let Ok(n) = val.trim().trim_end_matches('.').parse::<u64>()
        {
            pages = pages.saturating_add(n);
            matched = true;
        }
    }
    matched.then(|| pages.saturating_mul(page_size))
}

/// Parses macOS `pmset -g batt` and optional `pmset -g` output into power delivery state.
pub fn parse_macos_pmset_power(
    batt_out: &str,
    settings_out: Option<&str>,
) -> (RawPowerState, RawProbeStatus) {
    if let Some(settings) = settings_out
        && settings.lines().any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("lowpowermode")
                && lower
                    .split_whitespace()
                    .last()
                    .is_some_and(|tok| tok == "1")
        })
    {
        return (RawPowerState::LowPower, RawProbeStatus::Live);
    }
    if batt_out.contains("'AC Power'") {
        (RawPowerState::Ac, RawProbeStatus::Live)
    } else if batt_out.contains("'Battery Power'") {
        (RawPowerState::Battery, RawProbeStatus::Live)
    } else {
        (RawPowerState::Unknown, RawProbeStatus::Unsupported)
    }
}

/// Parses macOS `pmset -g therm` output into thermal throttle state.
pub fn parse_macos_pmset_thermal(raw: &str) -> (RawThermalState, RawProbeStatus) {
    let pct = raw.lines().find_map(|line| {
        let idx = line.find("CPU_Speed_Limit")?;
        let (_, rhs) = line[idx..].split_once('=')?;
        let token = rhs.split_whitespace().next()?;
        token.parse::<u32>().ok()
    });
    match pct {
        Some(p) if p >= 100 => (RawThermalState::Nominal, RawProbeStatus::Live),
        Some(p) if p >= 80 => (RawThermalState::Fair, RawProbeStatus::Live),
        Some(p) if p >= 50 => (RawThermalState::Serious, RawProbeStatus::Live),
        Some(_) => (RawThermalState::Critical, RawProbeStatus::Live),
        None => (RawThermalState::Unknown, RawProbeStatus::Unsupported),
    }
}

/// Parses Linux `/proc/self/status` `VmRSS: <N> kB` into bytes.
pub fn parse_proc_status_vm_rss_bytes(status_text: &str) -> Option<u64> {
    status_text.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        let token = rest.split_whitespace().next()?;
        token.parse::<u64>().ok()?.checked_mul(1_024)
    })
}

/// Parses macOS `ps -o rss= -p <pid>` integer KiB output into bytes.
pub fn parse_ps_rss_kib_bytes(stdout: &str) -> Option<u64> {
    let token = stdout.split_whitespace().next()?;
    token.parse::<u64>().ok()?.checked_mul(1_024)
}

/// Parses Windows `tasklist /FI "PID eq <pid>" /FO CSV /NH` Mem Usage (KiB) into bytes.
pub fn parse_windows_tasklist_rss_bytes(stdout: &str) -> Option<u64> {
    let line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && line.starts_with('"'))?;
    let mut fields: Vec<&str> = Vec::with_capacity(5);
    let mut rest = line;
    while !rest.is_empty() && fields.len() < 5 {
        let after_open = rest.strip_prefix('"')?;
        let close_idx = after_open.find('"')?;
        fields.push(&after_open[..close_idx]);
        let tail = &after_open[close_idx + 1..];
        rest = tail.strip_prefix(',').unwrap_or("");
    }
    let mem_field = *fields.get(4)?;
    let digits: String = mem_field.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(1_024)
}

/// Samples the resident set size (RSS) in bytes for `pid` without `unsafe`.
pub fn detect_pid_rss_bytes(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let path = format!("/proc/{pid}/status");
        let file = std::fs::File::open(path).ok()?;
        let mut buf = String::new();
        file.take(16_384).read_to_string(&mut buf).ok()?;
        parse_proc_status_vm_rss_bytes(&buf)
    }
    #[cfg(target_os = "macos")]
    {
        let pid_str = pid.to_string();
        let out = run_cmd_stdout_bounded(
            "/bin/ps",
            &["-o", "rss=", "-p", &pid_str],
            std::time::Duration::from_millis(500),
            256,
        )?;
        parse_ps_rss_kib_bytes(&out)
    }
    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let bin = format!(r"{sys_root}\System32\tasklist.exe");
        let filter = format!("PID eq {pid}");
        let out = run_cmd_stdout_bounded(
            &bin,
            &["/FI", &filter, "/FO", "CSV", "/NH"],
            std::time::Duration::from_millis(1_000),
            512,
        )?;
        parse_windows_tasklist_rss_bytes(&out)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Samples the current process resident set size (RSS) in bytes without `unsafe`.
pub fn detect_self_rss_bytes() -> Option<u64> {
    detect_pid_rss_bytes(std::process::id())
}

/// Parses Linux `/proc/self/smaps_rollup` `Pss: <N> kB` into KiB.
pub fn parse_proc_smaps_rollup_pss_kib(text: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("Pss:")?;
        let token = rest.split_whitespace().next()?;
        token.parse::<u64>().ok()
    })
}

/// Samples proportional set size (PSS) in KiB for `pid`, falling back to RSS KiB.
pub fn detect_pid_pss_kib(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        let path = format!("/proc/{pid}/smaps_rollup");
        if let Ok(file) = std::fs::File::open(path) {
            let mut buf = String::new();
            if file.take(16_384).read_to_string(&mut buf).is_ok()
                && let Some(pss_kib) = parse_proc_smaps_rollup_pss_kib(&buf)
            {
                return Some(pss_kib);
            }
        }
        detect_pid_rss_bytes(pid).map(|b| b / 1_024)
    }
    #[cfg(not(target_os = "linux"))]
    {
        detect_pid_rss_bytes(pid).map(|b| b / 1_024)
    }
}

/// Samples the current process proportional set size (PSS) in KiB, falling back to RSS KiB.
pub fn detect_self_pss_kib() -> Option<u64> {
    detect_pid_pss_kib(std::process::id())
}

/// Samples host VRAM `(budget_bytes, usage_bytes)` without spawning subprocesses or waking `D3cold`.
pub fn detect_host_vram_fast() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        probe_linux_drm_vram()
    }
    #[cfg(not(target_os = "linux"))]
    {
        (None, None)
    }
}

/// Samples available safe OS probes without `unsafe` or GPU crate dependencies.
/// Collects in-process host probes without spawning OS subprocesses for fast frame-0 startup.
pub fn detect_host_probes_fast() -> RawHostProbes {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let term_dumb = std::env::var("TERM").ok().as_deref() == Some("dumb");
    let no_color = std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
    let ssh_conn = std::env::var("SSH_CONNECTION").ok();
    let ssh_tty = std::env::var("SSH_TTY").ok();
    let session_name = std::env::var("SESSIONNAME").ok();
    let display = std::env::var("DISPLAY").ok();
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let remote_state = classify_remote_env(
        ssh_conn.as_deref(),
        ssh_tty.as_deref(),
        session_name.as_deref(),
        display.as_deref(),
        wayland_display.as_deref(),
    );
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let has_display = true;
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let has_display = display.as_deref().is_some_and(|v| !v.is_empty())
        || wayland_display.as_deref().is_some_and(|v| !v.is_empty());
    let gtk_no_anim = std::env::var("GTK_ENABLE_ANIMATIONS")
        .ok()
        .is_some_and(|v| v.trim() == "0");
    let libgl_sw = std::env::var("LIBGL_ALWAYS_SOFTWARE").ok();
    let gallium_drv = std::env::var("GALLIUM_DRIVER").ok();
    let mesa_override = std::env::var("MESA_LOADER_DRIVER_OVERRIDE").ok();
    let vk_icd = std::env::var("VK_ICD_FILENAMES").ok();
    let force_sw = classify_linux_gpu_env(
        libgl_sw.as_deref(),
        gallium_drv.as_deref(),
        mesa_override.as_deref(),
        vk_icd.as_deref(),
    );
    let (gpu_kind, gpu_status) = if force_sw {
        (RawGpuKind::Software, RawProbeStatus::Live)
    } else {
        (RawGpuKind::Unknown, RawProbeStatus::Unsupported)
    };
    RawHostProbes {
        total_ram_bytes: None,
        available_ram_bytes: None,
        psi_some_avg10_bps: 0,
        cpu_cores,
        memory_status: RawProbeStatus::Unsupported,
        power_state: RawPowerState::Unknown,
        power_status: RawProbeStatus::Unsupported,
        thermal_state: RawThermalState::Unknown,
        thermal_status: RawProbeStatus::Unsupported,
        remote_state,
        remote_status: RawProbeStatus::Live,
        os_reduced_motion: gtk_no_anim,
        os_reduced_transparency: false,
        accessibility_status: if gtk_no_anim {
            RawProbeStatus::Live
        } else {
            RawProbeStatus::Degraded
        },
        gpu_kind,
        gpu_status,
        vram_budget_bytes: None,
        vram_usage_bytes: None,
        term_dumb,
        no_color,
        has_display,
    }
}

/// Windows fallback flags for Stage 4 caption controls (`SM_CONVERTIBLESLATEMODE`, `SPI_GETHIGHCONTRAST`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowsChromeFallback {
    pub slate_mode: bool,
    pub high_contrast: bool,
}

/// Parses `ConvertibleSlateMode` registry output (`0` / `0x0` means tablet slate mode).
pub fn parse_windows_convertible_slate_mode(raw: &str) -> Option<bool> {
    parse_windows_reg_dword_bool(raw, "ConvertibleSlateMode").map(|enabled| !enabled)
}

/// Parses Windows `HighContrast` `Flags` registry output (`HCF_HIGHCONTRASTON` = bit `0`).
pub fn parse_windows_high_contrast_flags(raw: &str) -> Option<bool> {
    let val = parse_windows_reg_value(raw, "Flags")?;
    let parsed = if let Some(hex) = val.strip_prefix("0x").or_else(|| val.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        val.parse::<u64>().ok()?
    };
    Some((parsed & 1) != 0)
}

/// Queries Windows slate and high-contrast fallback flags via bounded `reg.exe` calls (`#![forbid(unsafe_code)]`).
pub fn detect_windows_chrome_fallback() -> WindowsChromeFallback {
    #[cfg(target_os = "windows")]
    {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let reg_bin = format!(r"{sys_root}\System32\reg.exe");
        let timeout = std::time::Duration::from_secs(3);
        let max_bytes = 256 * 1024;
        let slate_mode = run_cmd_stdout_bounded(
            &reg_bin,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl",
                "/v",
                "ConvertibleSlateMode",
            ],
            timeout,
            max_bytes,
        )
        .and_then(|out| parse_windows_convertible_slate_mode(&out))
        .unwrap_or(false);
        let high_contrast = run_cmd_stdout_bounded(
            &reg_bin,
            &[
                "query",
                r"HKCU\Control Panel\Accessibility\HighContrast",
                "/v",
                "Flags",
            ],
            timeout,
            max_bytes,
        )
        .and_then(|out| parse_windows_high_contrast_flags(&out))
        .unwrap_or(false);
        WindowsChromeFallback {
            slate_mode,
            high_contrast,
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        WindowsChromeFallback::default()
    }
}

/// Returns `true` only when host power state admits `RFC-H1B` speculative drafts.
///
/// Admits `(RawPowerState::Ac, RawProbeStatus::Live)` by default. Headless mains-only servers
/// that report `(RawPowerState::Unknown, RawProbeStatus::Unsupported)` require explicit
/// `allow_headless_mains = true`. `Battery`, `LowPower`, and `Degraded` always fail closed.
pub const fn is_speculation_power_admitted(
    state: RawPowerState,
    status: RawProbeStatus,
    allow_headless_mains: bool,
) -> bool {
    match (state, status) {
        (RawPowerState::Ac, RawProbeStatus::Live) => true,
        (RawPowerState::Unknown, RawProbeStatus::Unsupported) => allow_headless_mains,
        _ => false,
    }
}

/// Thin trait wrapping existing `srx-sys::hardware` power probes (`RFC-H1B`, `#![forbid(unsafe_code)]`).
pub trait PowerSourceProbe: Send + Sync {
    /// Returns `(power_state, probe_status)` from the underlying host probe.
    fn probe_power(&self) -> (RawPowerState, RawProbeStatus);
}

/// Default OS power probe backed by [`detect_host_probes`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NativePowerSourceProbe;

impl PowerSourceProbe for NativePowerSourceProbe {
    fn probe_power(&self) -> (RawPowerState, RawProbeStatus) {
        let probes = detect_host_probes();
        (probes.power_state, probes.power_status)
    }
}

pub fn detect_host_probes() -> RawHostProbes {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1);
    let term_dumb = std::env::var("TERM").ok().as_deref() == Some("dumb");
    let no_color = std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
    let ssh_conn = std::env::var("SSH_CONNECTION").ok();
    let ssh_tty = std::env::var("SSH_TTY").ok();
    let session_name = std::env::var("SESSIONNAME").ok();
    let display = std::env::var("DISPLAY").ok();
    let wayland_display = std::env::var("WAYLAND_DISPLAY").ok();
    let remote_state = classify_remote_env(
        ssh_conn.as_deref(),
        ssh_tty.as_deref(),
        session_name.as_deref(),
        display.as_deref(),
        wayland_display.as_deref(),
    );

    #[cfg(target_os = "linux")]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        vram_budget_bytes,
        vram_usage_bytes,
        has_display,
    ) = {
        use crate::memory::MemoryPressureProbe;
        let (total, avail, psi, mem_status) = match crate::memory::SystemMemoryProbe.sample() {
            Ok(s) => (
                Some(s.total_bytes),
                Some(s.available_bytes),
                s.psi_some_avg10_bps,
                RawProbeStatus::Live,
            ),
            Err(_) => (None, None, 0, RawProbeStatus::Unsupported),
        };
        let (pwr, pwr_status) = probe_linux_power();
        let (therm, therm_status) = probe_linux_thermal();
        let gtk_no_anim = std::env::var("GTK_ENABLE_ANIMATIONS")
            .ok()
            .is_some_and(|v| v.trim() == "0");
        let libgl_sw = std::env::var("LIBGL_ALWAYS_SOFTWARE").ok();
        let gallium_drv = std::env::var("GALLIUM_DRIVER").ok();
        let mesa_override = std::env::var("MESA_LOADER_DRIVER_OVERRIDE").ok();
        let vk_icd = std::env::var("VK_ICD_FILENAMES").ok();
        let force_sw = classify_linux_gpu_env(
            libgl_sw.as_deref(),
            gallium_drv.as_deref(),
            mesa_override.as_deref(),
            vk_icd.as_deref(),
        );
        let (gpu_kind, gpu_status) = if force_sw {
            (RawGpuKind::Software, RawProbeStatus::Live)
        } else {
            probe_linux_drm_gpu()
        };
        let (vram_budget_bytes, vram_usage_bytes) = probe_linux_drm_vram();
        let has_disp = display.as_deref().is_some_and(|v| !v.is_empty())
            || wayland_display.as_deref().is_some_and(|v| !v.is_empty());
        (
            total,
            avail,
            psi,
            mem_status,
            pwr,
            pwr_status,
            therm,
            therm_status,
            gtk_no_anim,
            false,
            if gtk_no_anim {
                RawProbeStatus::Live
            } else {
                RawProbeStatus::Degraded
            },
            gpu_kind,
            gpu_status,
            vram_budget_bytes,
            vram_usage_bytes,
            has_disp,
        )
    };

    #[cfg(target_os = "macos")]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        vram_budget_bytes,
        vram_usage_bytes,
        has_display,
    ) = {
        let total = run_macos_probe_stdout("/usr/sbin/sysctl", &["-n", "hw.memsize"])
            .and_then(|out| out.trim().parse::<u64>().ok());
        let avail = run_macos_probe_stdout("/usr/bin/vm_stat", &[])
            .and_then(|out| parse_macos_vm_stat_available_bytes(&out))
            .map(|a| match total {
                Some(t) => a.min(t),
                None => a,
            });
        let mem_status = match (total, avail) {
            (Some(_), Some(_)) => RawProbeStatus::Live,
            (Some(_), None) | (None, Some(_)) => RawProbeStatus::Degraded,
            (None, None) => RawProbeStatus::Unsupported,
        };
        let batt_out =
            run_macos_probe_stdout("/usr/bin/pmset", &["-g", "batt"]).unwrap_or_default();
        let settings_out = run_macos_probe_stdout("/usr/bin/pmset", &["-g"]);
        let (power_state, power_status) =
            parse_macos_pmset_power(&batt_out, settings_out.as_deref());
        let therm_out =
            run_macos_probe_stdout("/usr/bin/pmset", &["-g", "therm"]).unwrap_or_default();
        let (thermal_state, thermal_status) = parse_macos_pmset_thermal(&therm_out);
        let defaults_exists = std::path::Path::new("/usr/bin/defaults").exists();
        let reduced_motion = run_macos_probe_stdout(
            "/usr/bin/defaults",
            &["read", "com.apple.universalaccess", "reduceMotion"],
        )
        .and_then(|s| parse_macos_defaults_bool(&s))
        .unwrap_or(false);
        let reduced_transparency = run_macos_probe_stdout(
            "/usr/bin/defaults",
            &["read", "com.apple.universalaccess", "reduceTransparency"],
        )
        .and_then(|s| parse_macos_defaults_bool(&s))
        .unwrap_or(false);
        let a11y_status = if defaults_exists {
            RawProbeStatus::Live
        } else {
            RawProbeStatus::Degraded
        };
        let has_disp = !matches!(remote_state, RawRemoteState::Ssh);
        let chip_brand =
            run_macos_probe_stdout("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]);
        let (gpu_kind, gpu_status) = match chip_brand.as_deref() {
            Some(brand) if brand.contains("Apple") => (RawGpuKind::Hardware, RawProbeStatus::Live),
            Some(_) if has_disp => (RawGpuKind::Hardware, RawProbeStatus::Degraded),
            _ => classify_gpu_probe(chip_brand.as_deref(), false),
        };
        let (vram_budget_bytes, vram_usage_bytes) =
            if chip_brand.as_deref().is_some_and(|b| b.contains("Apple"))
                && let Some(total_ram) = total
            {
                let wired_limit_mb =
                    run_macos_probe_stdout("/usr/sbin/sysctl", &["-n", "iogpu.wired_limit_mb"])
                        .and_then(|out| out.trim().parse::<u64>().ok());
                (
                    compute_apple_silicon_vram_budget_bytes(total_ram, wired_limit_mb),
                    None,
                )
            } else {
                (None, None)
            };
        (
            total,
            avail,
            0,
            mem_status,
            power_state,
            power_status,
            thermal_state,
            thermal_status,
            reduced_motion,
            reduced_transparency,
            a11y_status,
            gpu_kind,
            gpu_status,
            vram_budget_bytes,
            vram_usage_bytes,
            has_disp,
        )
    };

    #[cfg(target_os = "windows")]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        vram_budget_bytes,
        vram_usage_bytes,
        has_display,
    ) = {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let reg_bin = format!(r"{sys_root}\System32\reg.exe");
        let sysinfo_bin = format!(r"{sys_root}\System32\systeminfo.exe");
        let timeout = std::time::Duration::from_secs(3);
        let max_bytes = 256 * 1024;
        let (total, avail) =
            run_cmd_stdout_bounded(&sysinfo_bin, &["/FO", "LIST"], timeout, max_bytes)
                .map(|out| parse_windows_systeminfo_memory(&out))
                .unwrap_or((None, None));
        let mem_status = match (total, avail) {
            (Some(_), Some(_)) => RawProbeStatus::Live,
            (Some(_), None) | (None, Some(_)) => RawProbeStatus::Degraded,
            (None, None) => RawProbeStatus::Unsupported,
        };
        let transparency = run_cmd_stdout_bounded(
            &reg_bin,
            &[
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "/v",
                "EnableTransparency",
            ],
            timeout,
            max_bytes,
        )
        .and_then(|out| parse_windows_reg_dword_bool(&out, "EnableTransparency"));
        let min_animate = run_cmd_stdout_bounded(
            &reg_bin,
            &[
                "query",
                r"HKCU\Control Panel\Desktop\WindowMetrics",
                "/v",
                "MinAnimate",
            ],
            timeout,
            max_bytes,
        )
        .and_then(|out| parse_windows_reg_dword_bool(&out, "MinAnimate"));
        let reduced_transparency = transparency.map(|enabled| !enabled).unwrap_or(false);
        let reduced_motion = min_animate.map(|enabled| !enabled).unwrap_or(false);
        let a11y_status = match (transparency, min_animate) {
            (Some(_), Some(_)) => RawProbeStatus::Live,
            (Some(_), None) | (None, Some(_)) => RawProbeStatus::Degraded,
            (None, None) => RawProbeStatus::Unsupported,
        };
        let gpu_desc = run_cmd_stdout_bounded(
            &reg_bin,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000",
                "/v",
                "DriverDesc",
            ],
            timeout,
            max_bytes,
        )
        .and_then(|out| parse_windows_reg_value(&out, "DriverDesc").map(str::to_owned));
        let (gpu_kind, gpu_status) = classify_gpu_probe(gpu_desc.as_deref(), false);
        let vram_budget_bytes = run_cmd_stdout_bounded(
            &reg_bin,
            &[
                "query",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000",
                "/v",
                "HardwareInformation.qwMemorySize",
            ],
            timeout,
            max_bytes,
        )
        .and_then(|out| parse_windows_reg_vram_bytes(&out, "HardwareInformation.qwMemorySize"))
        .or_else(|| {
            run_cmd_stdout_bounded(
                &reg_bin,
                &[
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0000",
                    "/v",
                    "HardwareInformation.MemorySize",
                ],
                timeout,
                max_bytes,
            )
            .and_then(|out| parse_windows_reg_vram_bytes(&out, "HardwareInformation.MemorySize"))
        });
        let vram_usage_bytes = None;
        let has_disp = !matches!(remote_state, RawRemoteState::Ssh);
        (
            total,
            avail,
            0,
            mem_status,
            RawPowerState::Unknown,
            RawProbeStatus::Unsupported,
            RawThermalState::Unknown,
            RawProbeStatus::Unsupported,
            reduced_motion,
            reduced_transparency,
            a11y_status,
            gpu_kind,
            gpu_status,
            vram_budget_bytes,
            vram_usage_bytes,
            has_disp,
        )
    };

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let (
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        vram_budget_bytes,
        vram_usage_bytes,
        has_display,
    ) = (
        None,
        None,
        0,
        RawProbeStatus::Unsupported,
        RawPowerState::Unknown,
        RawProbeStatus::Unsupported,
        RawThermalState::Unknown,
        RawProbeStatus::Unsupported,
        false,
        false,
        RawProbeStatus::Unsupported,
        RawGpuKind::Unknown,
        RawProbeStatus::Unsupported,
        None,
        None,
        !matches!(remote_state, RawRemoteState::Ssh),
    );

    RawHostProbes {
        total_ram_bytes,
        available_ram_bytes,
        psi_some_avg10_bps,
        cpu_cores,
        memory_status,
        power_state,
        power_status,
        thermal_state,
        thermal_status,
        remote_state,
        remote_status: RawProbeStatus::Live,
        os_reduced_motion,
        os_reduced_transparency,
        accessibility_status,
        gpu_kind,
        gpu_status,
        vram_budget_bytes,
        vram_usage_bytes,
        term_dumb,
        no_color,
        has_display,
    }
}

#[cfg(target_os = "linux")]
const MAX_SYSFS_DIR_ENTRIES: usize = 1_024;

#[cfg(target_os = "linux")]
fn probe_linux_drm_gpu() -> (RawGpuKind, RawProbeStatus) {
    let mut saw_virtual = false;
    if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
        for entry in entries.flatten().take(MAX_SYSFS_DIR_ENTRIES) {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.starts_with("card") || name_str.contains('-') {
                continue;
            }
            let vendor_path = entry.path().join("device/vendor");
            if let Ok(raw) = crate::memory::read_bounded_proc_text(
                &vendor_path,
                crate::memory::MAX_SYSFS_STATE_BYTES,
            ) {
                match classify_pci_gpu_vendor(&raw) {
                    RawGpuKind::Hardware => return (RawGpuKind::Hardware, RawProbeStatus::Live),
                    RawGpuKind::Virtual => saw_virtual = true,
                    RawGpuKind::Software => return (RawGpuKind::Software, RawProbeStatus::Live),
                    RawGpuKind::Unknown => {}
                }
            }
        }
    }
    if saw_virtual {
        (RawGpuKind::Virtual, RawProbeStatus::Live)
    } else if std::path::Path::new("/sys/class/drm/renderD128").exists() {
        (RawGpuKind::Hardware, RawProbeStatus::Live)
    } else {
        (RawGpuKind::Unknown, RawProbeStatus::Degraded)
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_drm_vram() -> (Option<u64>, Option<u64>) {
    let mut best: Option<(u64, Option<u64>)> = None;
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return (None, None);
    };
    for entry in entries.flatten().take(MAX_SYSFS_DIR_ENTRIES) {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("card") || name_str.contains('-') {
            continue;
        }
        let total_path = entry.path().join("device/mem_info_vram_total");
        let Ok(total_raw) = crate::memory::read_bounded_proc_text(
            &total_path,
            crate::memory::MAX_SYSFS_STATE_BYTES,
        ) else {
            continue;
        };
        let Some(total) = parse_sysfs_u64_bytes(&total_raw) else {
            continue;
        };
        let used_path = entry.path().join("device/mem_info_vram_used");
        let used =
            crate::memory::read_bounded_proc_text(&used_path, crate::memory::MAX_SYSFS_STATE_BYTES)
                .ok()
                .and_then(|raw| parse_sysfs_u64_bytes(&raw));
        if best.is_none_or(|(prev_total, _)| total > prev_total) {
            best = Some((total, used));
        }
    }
    match best {
        Some((total, used)) => (Some(total), used),
        None => (None, None),
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_power() -> (RawPowerState, RawProbeStatus) {
    if let Ok(profile_raw) = crate::memory::read_bounded_proc_text(
        std::path::Path::new("/sys/firmware/acpi/platform_profile"),
        crate::memory::MAX_SYSFS_STATE_BYTES,
    ) && let Some(RawPowerState::LowPower) = parse_linux_platform_profile(&profile_raw)
    {
        return (RawPowerState::LowPower, RawProbeStatus::Live);
    }
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return (RawPowerState::Unknown, RawProbeStatus::Unsupported);
    };
    let mut saw_online = false;
    let mut any_ac = false;
    for entry in entries.flatten().take(MAX_SYSFS_DIR_ENTRIES) {
        let online_path = entry.path().join("online");
        if let Ok(raw) = crate::memory::read_bounded_proc_text(
            &online_path,
            crate::memory::MAX_SYSFS_STATE_BYTES,
        ) {
            saw_online = true;
            if raw.trim() == "1" {
                any_ac = true;
            }
        }
    }
    if !saw_online {
        (RawPowerState::Unknown, RawProbeStatus::Unsupported)
    } else if any_ac {
        (RawPowerState::Ac, RawProbeStatus::Live)
    } else {
        (RawPowerState::Battery, RawProbeStatus::Live)
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_thermal() -> (RawThermalState, RawProbeStatus) {
    let Ok(entries) = std::fs::read_dir("/sys/class/thermal") else {
        return (RawThermalState::Unknown, RawProbeStatus::Unsupported);
    };
    let mut max_mc: Option<i64> = None;
    for entry in entries.flatten().take(MAX_SYSFS_DIR_ENTRIES) {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("thermal_zone") {
            continue;
        }
        let temp_path = entry.path().join("temp");
        if let Ok(raw) =
            crate::memory::read_bounded_proc_text(&temp_path, crate::memory::MAX_SYSFS_STATE_BYTES)
            && let Ok(mc) = raw.trim().parse::<i64>()
        {
            max_mc = Some(max_mc.map_or(mc, |prev| prev.max(mc)));
        }
    }
    let Some(mc) = max_mc else {
        return (RawThermalState::Unknown, RawProbeStatus::Unsupported);
    };
    let state = if mc < 70_000 {
        RawThermalState::Nominal
    } else if mc < 85_000 {
        RawThermalState::Fair
    } else if mc < 95_000 {
        RawThermalState::Serious
    } else {
        RawThermalState::Critical
    };
    (state, RawProbeStatus::Live)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylists_match_software_rasterizers_and_vdd() {
        assert!(is_software_rasterizer_name(
            "llvmpipe (LLVM 18.1, 256 bits)"
        ));
        assert!(is_software_rasterizer_name("Microsoft Basic Render Driver"));
        assert!(is_software_rasterizer_name("SwiftShader Device"));
        assert!(!is_software_rasterizer_name("Apple M1 Max"));
        assert!(!is_software_rasterizer_name("NVIDIA GeForce RTX 4090"));

        assert!(is_virtual_display_driver_name(
            "Parsec Virtual Display Adapter"
        ));
        assert!(is_virtual_display_driver_name("IddSampleDriver"));
        assert!(!is_virtual_display_driver_name("Studio Display"));
    }

    #[test]
    fn classify_remote_env_detects_ssh_rdp_x11_and_local() {
        assert_eq!(
            classify_remote_env(
                Some("10.0.0.1 1234 10.0.0.2 22"),
                None,
                None,
                Some(":0"),
                None
            ),
            RawRemoteState::Ssh
        );
        assert_eq!(
            classify_remote_env(None, Some("/dev/pts/0"), None, None, None),
            RawRemoteState::Ssh
        );
        assert_eq!(
            classify_remote_env(None, None, Some("RDP-Tcp#0"), None, None),
            RawRemoteState::Rdp
        );
        assert_eq!(
            classify_remote_env(None, None, None, Some("10.0.0.5:0.0"), None),
            RawRemoteState::Ssh
        );
        assert_eq!(
            classify_remote_env(None, None, None, Some(":0"), None),
            RawRemoteState::Local
        );
        assert_eq!(
            classify_remote_env(None, None, None, Some("10.0.0.5:0.0"), Some("wayland-0")),
            RawRemoteState::Local
        );
    }

    #[test]
    fn detect_host_probes_returns_non_zero_cores_and_live_remote() {
        let probes = detect_host_probes();
        assert!(probes.cpu_cores >= 1);
        assert_eq!(probes.remote_status, RawProbeStatus::Live);
    }

    #[test]
    fn parse_macos_vm_stat_available_bytes_handles_apple_silicon_and_invalid_input() {
        let sample = "\
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                     8908.
Pages active:                                 464332.
Pages inactive:                               460567.
Pages speculative:                              1981.
Pages purgeable:                                 240.
";
        let expected = (8908 + 460567 + 1981 + 240) * 16384;
        assert_eq!(parse_macos_vm_stat_available_bytes(sample), Some(expected));
        assert_eq!(parse_macos_vm_stat_available_bytes("no header here"), None);
        assert_eq!(
            parse_macos_vm_stat_available_bytes("(page size of 16384 bytes)\nPages wired: 10.\n"),
            None
        );
    }

    #[test]
    fn parse_macos_pmset_power_handles_ac_battery_low_power_and_unknown() {
        assert_eq!(
            parse_macos_pmset_power("Now drawing from 'AC Power'", None),
            (RawPowerState::Ac, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_power("Now drawing from 'Battery Power'", None),
            (RawPowerState::Battery, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_power(
                "Now drawing from 'AC Power'",
                Some(" lowpowermode         1\n")
            ),
            (RawPowerState::LowPower, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_power("", Some(" lowpowermode         0\n")),
            (RawPowerState::Unknown, RawProbeStatus::Unsupported)
        );
    }

    #[test]
    fn parse_macos_pmset_thermal_maps_limits_and_fails_closed() {
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 100"),
            (RawThermalState::Nominal, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 85"),
            (RawThermalState::Fair, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 60"),
            (RawThermalState::Serious, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal("CPU_Speed_Limit = 35"),
            (RawThermalState::Critical, RawProbeStatus::Live)
        );
        assert_eq!(
            parse_macos_pmset_thermal(
                "Error:Failed to get thermal warning level with error code 0xe00002bc"
            ),
            (RawThermalState::Unknown, RawProbeStatus::Unsupported)
        );
    }

    #[test]
    fn drain_bounded_stdout_caps_oversized_probe_output() {
        let payload = vec![b'a'; 16_384];
        let kept = drain_bounded_stdout(payload.as_slice(), 128);
        assert_eq!(kept.len(), 128);
    }

    #[test]
    fn run_cmd_stdout_bounded_returns_none_on_timeout_and_reaps_child() {
        #[cfg(windows)]
        let (bin, args): (String, [&str; 3]) = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            (
                format!(r"{sys_root}\System32\ping.exe"),
                ["-n", "30", "127.0.0.1"],
            )
        };
        #[cfg(not(windows))]
        let (bin, args): (String, [&str; 1]) = ("sleep".to_owned(), ["30"]);

        let started = std::time::Instant::now();
        let out = run_cmd_stdout_bounded(&bin, &args, std::time::Duration::from_millis(120), 1_024);
        let elapsed = started.elapsed();
        assert!(out.is_none(), "hanging probe must return None on timeout");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "probe timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn parse_rss_helpers_and_live_self_rss_probe() {
        assert_eq!(
            parse_proc_status_vm_rss_bytes("Name:\tsrx\nVmRSS:\t   42176 kB\n"),
            Some(42_176 * 1_024)
        );
        assert_eq!(parse_proc_status_vm_rss_bytes("Name:\tsrx\n"), None);
        assert_eq!(parse_ps_rss_kib_bytes("  18432 \n"), Some(18_432 * 1_024));
        assert_eq!(parse_ps_rss_kib_bytes("bad"), None);
        assert_eq!(
            parse_windows_tasklist_rss_bytes(
                "\"srx-ui.exe\",\"1234\",\"Console\",\"1\",\"12,340 K\"\r\n"
            ),
            Some(12_340 * 1_024)
        );
        assert_eq!(
            parse_windows_tasklist_rss_bytes("\"srx.exe\",\"42\",\"Console\",\"1\",\"8 192 KB\""),
            Some(8_192 * 1_024)
        );
        assert_eq!(
            parse_windows_tasklist_rss_bytes("\"srx.exe\",\"42\",\"Console\",\"1\",\"4.096 K\""),
            Some(4_096 * 1_024)
        );
        assert_eq!(
            parse_windows_tasklist_rss_bytes(
                "INFO: No tasks are running which match the specified criteria.\r\n"
            ),
            None
        );
        assert_eq!(parse_windows_tasklist_rss_bytes("\"only\",\"two\""), None);
        assert_eq!(
            parse_proc_smaps_rollup_pss_kib("Rss:\t50000 kB\nPss:\t   31240 kB\n"),
            Some(31_240)
        );
        assert_eq!(parse_proc_smaps_rollup_pss_kib("Rss:\t50000 kB\n"), None);
        assert_eq!(detect_pid_rss_bytes(0), None);
        assert_eq!(detect_pid_pss_kib(0), None);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            assert!(detect_pid_rss_bytes(std::process::id()).is_some_and(|b| b > 0));
            assert!(detect_pid_pss_kib(std::process::id()).is_some_and(|k| k > 0));
            assert!(detect_self_rss_bytes().is_some_and(|b| b > 0));
            assert!(detect_self_pss_kib().is_some_and(|k| k > 0));
        }
    }

    #[test]
    fn parse_defaults_bool_and_classify_gpu_probe() {
        assert_eq!(parse_macos_defaults_bool("1\n"), Some(true));
        assert_eq!(parse_macos_defaults_bool("YES"), Some(true));
        assert_eq!(parse_macos_defaults_bool("0"), Some(false));
        assert_eq!(parse_macos_defaults_bool("false "), Some(false));
        assert_eq!(parse_macos_defaults_bool("maybe"), None);

        assert_eq!(
            classify_gpu_probe(Some("Apple M3 Max"), true),
            (RawGpuKind::Software, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(Some("llvmpipe (LLVM 18)"), false),
            (RawGpuKind::Software, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(Some("Parsec Virtual Display"), false),
            (RawGpuKind::Virtual, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(Some("Apple M3 Max"), false),
            (RawGpuKind::Hardware, RawProbeStatus::Live)
        );
        assert_eq!(
            classify_gpu_probe(None, false),
            (RawGpuKind::Unknown, RawProbeStatus::Unsupported)
        );
    }

    #[test]
    fn parse_windows_registry_and_memory_probes() {
        assert!(is_software_rasterizer_name(
            "Microsoft Basic Display Adapter"
        ));
        let reg_gpu = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000\r\n    DriverDesc    REG_SZ    NVIDIA GeForce RTX 4090\r\n";
        assert_eq!(
            parse_windows_reg_value(reg_gpu, "DriverDesc"),
            Some("NVIDIA GeForce RTX 4090")
        );
        assert_eq!(parse_windows_reg_value(reg_gpu, "Missing"), None);

        let reg_trans = "    EnableTransparency    REG_DWORD    0x0\r\n";
        assert_eq!(
            parse_windows_reg_dword_bool(reg_trans, "EnableTransparency"),
            Some(false)
        );
        let reg_anim = "    MinAnimate    REG_SZ    1\r\n";
        assert_eq!(
            parse_windows_reg_dword_bool(reg_anim, "MinAnimate"),
            Some(true)
        );
        assert_eq!(parse_windows_reg_dword_bool("garbage", "MinAnimate"), None);

        let sysinfo_us = "Host Name: DEV\r\nTotal Physical Memory:     32,596 MB\r\nAvailable Physical Memory: 12,340 MB\r\n";
        assert_eq!(
            parse_windows_systeminfo_memory(sysinfo_us),
            (Some(32_596 * 1_048_576), Some(12_340 * 1_048_576))
        );
        let sysinfo_eu =
            "Total Physical Memory:     64.000 MB\r\nAvailable Physical Memory: 16 000 KB\r\n";
        assert_eq!(
            parse_windows_systeminfo_memory(sysinfo_eu),
            (Some(64_000 * 1_048_576), Some(16_000 * 1_024))
        );
        let sysinfo_gb = "Total Physical Memory:     32 GB\r\n";
        assert_eq!(
            parse_windows_systeminfo_memory(sysinfo_gb),
            (Some(32 * 1_073_741_824), None)
        );
        assert_eq!(
            parse_windows_systeminfo_memory("no memory fields"),
            (None, None)
        );
    }

    #[test]
    fn classify_linux_gpu_env_pci_vendor_and_platform_profile() {
        assert!(!classify_linux_gpu_env(None, None, None, None));
        assert!(classify_linux_gpu_env(Some("1"), None, None, None));
        assert!(classify_linux_gpu_env(Some("true"), None, None, None));
        assert!(classify_linux_gpu_env(None, Some("llvmpipe"), None, None));
        assert!(classify_linux_gpu_env(None, Some("softpipe"), None, None));
        assert!(classify_linux_gpu_env(None, None, Some("swrast"), None));
        assert!(classify_linux_gpu_env(
            None,
            None,
            None,
            Some("/usr/share/vulkan/icd.d/lvp_icd.x86_64.json")
        ));
        assert!(classify_linux_gpu_env(
            None,
            None,
            None,
            Some("/opt/swiftshader_icd.json")
        ));
        assert!(!classify_linux_gpu_env(
            Some("0"),
            Some("radeonsi"),
            Some("iris"),
            Some("/usr/share/vulkan/icd.d/nvidia_icd.json")
        ));

        for (hex, expected) in [
            ("0x10de\n", RawGpuKind::Hardware),
            ("0x1002", RawGpuKind::Hardware),
            ("0x8086", RawGpuKind::Hardware),
            ("0x13b5", RawGpuKind::Hardware),
            ("0x5143", RawGpuKind::Hardware),
            ("0x1af4", RawGpuKind::Virtual),
            ("0x15AD", RawGpuKind::Virtual),
            ("1234", RawGpuKind::Virtual),
            ("0x80ee", RawGpuKind::Virtual),
            ("0x1414", RawGpuKind::Virtual),
            ("0x9999", RawGpuKind::Unknown),
            ("", RawGpuKind::Unknown),
        ] {
            assert_eq!(classify_pci_gpu_vendor(hex), expected, "vendor={hex}");
        }

        assert_eq!(
            parse_linux_platform_profile("low-power\n"),
            Some(RawPowerState::LowPower)
        );
        assert_eq!(
            parse_linux_platform_profile("quiet"),
            Some(RawPowerState::LowPower)
        );
        assert_eq!(parse_linux_platform_profile("balanced"), None);
        assert_eq!(parse_linux_platform_profile("performance"), None);
    }

    #[test]
    fn parse_sysfs_u64_bytes_handles_valid_zero_and_invalid() {
        assert_eq!(parse_sysfs_u64_bytes("8589934592\n"), Some(8_589_934_592));
        assert_eq!(parse_sysfs_u64_bytes(" 4096 "), Some(4_096));
        assert_eq!(parse_sysfs_u64_bytes("0\n"), None);
        assert_eq!(parse_sysfs_u64_bytes(""), None);
        assert_eq!(parse_sysfs_u64_bytes("not-a-number"), None);
    }

    #[test]
    fn compute_apple_silicon_vram_budget_bytes_handles_defaults_and_override() {
        let gib = 1_073_741_824u64;
        assert_eq!(compute_apple_silicon_vram_budget_bytes(0, None), None);
        assert_eq!(
            compute_apple_silicon_vram_budget_bytes(8 * gib, None),
            Some((8 * gib / 3) * 2)
        );
        assert_eq!(
            compute_apple_silicon_vram_budget_bytes(16 * gib, None),
            Some(12 * gib)
        );
        assert_eq!(
            compute_apple_silicon_vram_budget_bytes(32 * gib, Some(0)),
            Some(24 * gib)
        );
        assert_eq!(
            compute_apple_silicon_vram_budget_bytes(32 * gib, Some(20_480)),
            Some(20 * gib)
        );
        assert_eq!(
            compute_apple_silicon_vram_budget_bytes(16 * gib, Some(32_768)),
            Some(16 * gib)
        );
    }

    #[test]
    fn parse_windows_reg_vram_bytes_handles_qword_dword_and_little_endian_binary() {
        let qword = "HKEY_LOCAL_MACHINE\\...\\0000\n    HardwareInformation.qwMemorySize    REG_QWORD    0x200000000\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(qword, "HardwareInformation.qwMemorySize"),
            Some(0x2_0000_0000)
        );
        let dword = "    HardwareInformation.MemorySize    REG_DWORD    0x80000000\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(dword, "HardwareInformation.MemorySize"),
            Some(0x8000_0000)
        );
        let bin4 = "    HardwareInformation.MemorySize    REG_BINARY    00000080\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(bin4, "HardwareInformation.MemorySize"),
            Some(0x8000_0000)
        );
        let bin8 = "    HardwareInformation.MemorySize    REG_BINARY    0000000004000000\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(bin8, "HardwareInformation.MemorySize"),
            Some(0x0000_0004_0000_0000)
        );
        let zero_qword = "    HardwareInformation.qwMemorySize    REG_QWORD    0x0\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(zero_qword, "HardwareInformation.qwMemorySize"),
            None
        );
        let bad_bin_len = "    HardwareInformation.MemorySize    REG_BINARY    001122\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(bad_bin_len, "HardwareInformation.MemorySize"),
            None
        );
        let bad_bin_hex = "    HardwareInformation.MemorySize    REG_BINARY    000000ZZ\n";
        assert_eq!(
            parse_windows_reg_vram_bytes(bad_bin_hex, "HardwareInformation.MemorySize"),
            None
        );
    }

    #[test]
    fn speculation_power_gate_fails_closed_on_battery_low_power_unknown_and_unsupported() {
        assert!(is_speculation_power_admitted(
            RawPowerState::Ac,
            RawProbeStatus::Live,
            false
        ));
        assert!(!is_speculation_power_admitted(
            RawPowerState::Ac,
            RawProbeStatus::Degraded,
            true
        ));
        assert!(!is_speculation_power_admitted(
            RawPowerState::Battery,
            RawProbeStatus::Live,
            true
        ));
        assert!(!is_speculation_power_admitted(
            RawPowerState::LowPower,
            RawProbeStatus::Live,
            true
        ));
        assert!(!is_speculation_power_admitted(
            RawPowerState::Unknown,
            RawProbeStatus::Live,
            true
        ));
        assert!(!is_speculation_power_admitted(
            RawPowerState::Unknown,
            RawProbeStatus::Unsupported,
            false
        ));
        assert!(is_speculation_power_admitted(
            RawPowerState::Unknown,
            RawProbeStatus::Unsupported,
            true
        ));
    }

    #[test]
    fn windows_chrome_fallback_parsers_match_slate_and_high_contrast_bits() {
        let slate_on = "    ConvertibleSlateMode    REG_DWORD    0x0\n";
        let slate_off = "    ConvertibleSlateMode    REG_DWORD    0x1\n";
        assert_eq!(parse_windows_convertible_slate_mode(slate_on), Some(true));
        assert_eq!(parse_windows_convertible_slate_mode(slate_off), Some(false));
        assert_eq!(parse_windows_convertible_slate_mode("garbage"), None);

        let hc_on_dec = "    Flags    REG_SZ    127\n";
        let hc_on_hex = "    Flags    REG_DWORD    0x1\n";
        let hc_off_dec = "    Flags    REG_SZ    126\n";
        let hc_off_hex = "    Flags    REG_DWORD    0x0\n";
        assert_eq!(parse_windows_high_contrast_flags(hc_on_dec), Some(true));
        assert_eq!(parse_windows_high_contrast_flags(hc_on_hex), Some(true));
        assert_eq!(parse_windows_high_contrast_flags(hc_off_dec), Some(false));
        assert_eq!(parse_windows_high_contrast_flags(hc_off_hex), Some(false));
        assert_eq!(
            parse_windows_high_contrast_flags("    Flags    REG_SZ    bad\n"),
            None
        );
    }
}
