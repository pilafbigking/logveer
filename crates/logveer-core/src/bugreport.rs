//! Android bugreport structure: which parts of a bugreport are event logs and
//! which are state snapshots, the device a bugreport came from, and how
//! recent each event is relative to the capture.
//!
//! A whole-device bugreport (`bugreport-*.zip`, its extracted folder, a lone
//! `bugreport-*.txt` / `dumpstate-*.txt`, or a root manager's
//! `*_bugreport_*.tar.gz`) mixes
//!
//! * **event logs**: logcat buffers (main / system / crash / events / radio),
//!   kernel log, ANR traces, tombstones, dropbox entries, boot logs — things
//!   that happened at a time;
//! * **state snapshots**: `dumpsys`, `lshal`, VINTF manifests, `/proc`,
//!   `/sys`, system properties, mount tables, dumpstate's own command log,
//!   configuration files — what the device looks like now. Two different
//!   phones always differ there, so a cross-device diff must not rank them;
//! * **other**: binary protobuf dumps and unknown files.
//!
//! Events also carry time. A bugreport keeps ANR traces and tombstones for
//! weeks and vendor crash caches for months, while the reported problem is
//! usually minutes before the capture. [`Weigher`] turns role and age into a
//! ranking weight per entry; the diff engine applies it per template.
//!
//! Nothing here changes what is indexed or how lines are numbered: roles are
//! an annotation over the bundle members (and, for an unsplit main text
//! file, over its `------ SECTION ------` spans).

use crate::indexer;
use crate::models::{IndexedLogFile, LogSource};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::OnceLock;

/// What a part of a bugreport records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Things that happened at a time (logcat, kernel log, ANR, tombstone,
    /// dropbox, boot log).
    Event,
    /// The device's current state (dumpsys, lshal, VINTF, /proc, /sys,
    /// properties, mounts, dumpstate command log, configuration).
    Snapshot,
    /// Binary dumps and files of unknown nature.
    Other,
}

/// Role and a short kind label (`logcat`, `kernel`, `anr`, `tombstone`,
/// `dropbox`, `bootlog`, `prev_boot`, `vendor_cache`, `dumpsys`, `lshal`,
/// `vintf`, `proc`, `sys`, `props`, `dumpstate_log`, `config`, `binary`, ...).
pub type RoleKind = (Role, &'static str);

/// Role of a bundle member from its path inside the bugreport.
pub fn classify_path(rel_path: &str) -> RoleKind {
    use Role::*;
    let p = rel_path.replace('\\', "/").to_ascii_lowercase();
    let base = p.rsplit('/').next().unwrap_or(&p);
    let has = |s: &str| p.contains(s);
    // Virtual members of a split main bugreport text (bundle.rs).
    match p.as_str() {
        "bugreport/system_log.log" => return (Event, "logcat"),
        "bugreport/events_log.log" => return (Event, "events"),
        "bugreport/radio_log.log" => return (Event, "radio"),
        "bugreport/kernel_log.log" => return (Event, "kernel"),
        _ => {}
    }
    if base.ends_with(".proto")
        || base.ends_with(".pb")
        || base.ends_with(".bin")
        || base.ends_with(".gz") && base.starts_with("defconfig")
        || base == "visible_windows.zip"
    {
        return (Other, "binary");
    }
    // State snapshots first: some live under log-like folders.
    if has("lshal") {
        return (Snapshot, "lshal");
    }
    if has("vintf") || base.ends_with(".xml") {
        return (Snapshot, if has("vintf") { "vintf" } else { "config" });
    }
    if base.starts_with("dumpstate_log") {
        return (Snapshot, "dumpstate_log");
    }
    if base.starts_with("dumpstate_board") {
        return (Snapshot, "dumpstate_board");
    }
    if base.contains("mountinfo")
        || base == "mounts.txt"
        || base == "mounts"
        || base == "filesystems.txt"
    {
        return (Snapshot, "mounts");
    }
    if base == "props.txt"
        || base.starts_with("getprop")
        || base == "build.prop"
        || base.ends_with(".prop")
    {
        return (Snapshot, "props");
    }
    if p.starts_with("fs/proc/") || has("/fs/proc/") || p.starts_with("proc/") {
        return (Snapshot, "proc");
    }
    if p.starts_with("fs/sys/") || has("/fs/sys/") || p.starts_with("sys/") {
        return (Snapshot, "sys");
    }
    if has("dumpsys") {
        return (Snapshot, "dumpsys");
    }
    if has("linkerconfig")
        || base.ends_with(".rc")
        || base.ends_with(".json")
        || base.ends_with(".conf")
        || base.ends_with(".cfg")
        || base.ends_with(".ini")
        || base == "boot_config.txt"
        || base == "package_config"
        || base.starts_with("defconfig")
    {
        return (Snapshot, "config");
    }
    if matches!(
        base,
        "process.txt"
            | "ps.txt"
            | "packages.txt"
            | "adb_tree.txt"
            | "ap_tree.txt"
            | "adb_details.txt"
            | "proc_modules.txt"
            | "ksu_size.txt"
            | "basic.txt"
            | "version.txt"
            | "main_entry.txt"
            | "modules.json"
    ) || base.ends_with("_tree.txt")
    {
        return (Snapshot, "state");
    }
    // Events.
    if has("last_kmsg") || has("pstore") || has("ramoops") || has("prereboot") || has("last_logcat")
    {
        return (Event, "prev_boot");
    }
    if has("/anr/") || base.starts_with("anr_") || base.starts_with("traces") {
        return (Event, "anr");
    }
    if has("tombstone") {
        return (Event, "tombstone");
    }
    if has("dropbox") {
        return (Event, "dropbox");
    }
    if has("bootlog") || has("boot_log") || has("bootchart") {
        return (Event, "bootlog");
    }
    if has("mqsas") || has("/cache/") || has("oplus") || has("/miuilog") || has("/bsp/") {
        return (Event, "vendor_cache");
    }
    if has("logcat") || base.starts_with("main_log") || base.starts_with("sys_log") {
        return (Event, "logcat");
    }
    if has("dmesg") || has("kmsg") || has("kernel") {
        return (Event, "kernel");
    }
    if has("radio") {
        return (Event, "radio");
    }
    if is_main_text_name(base) {
        return (Event, "main_text");
    }
    if base.ends_with(".log") || has("/log/") || has("/logs/") {
        return (Event, "log");
    }
    (Other, "unknown")
}

/// Role of a `------ TITLE (...) ------` section of the main bugreport text.
pub fn classify_section(title: &str) -> RoleKind {
    use Role::*;
    let t = title.trim().to_ascii_uppercase();
    let starts = |s: &str| t.starts_with(s);
    if starts("SYSTEM LOG") || starts("LOGCAT") || starts("CRASH LOG") || starts("MAIN LOG") {
        return (Event, "logcat");
    }
    if starts("EVENT LOG") || starts("EVENTS LOG") || starts("STATS LOG") {
        return (Event, "events");
    }
    if starts("RADIO LOG") {
        return (Event, "radio");
    }
    if starts("KERNEL LOG") {
        return (Event, "kernel");
    }
    if starts("LAST KMSG") || starts("LAST LOGCAT") || starts("LAST RADIO") || t.contains("PSTORE")
    {
        return (Event, "prev_boot");
    }
    if t.contains("TRACES") || starts("ANR") {
        return (Event, "anr");
    }
    if t.contains("TOMBSTONE") {
        return (Event, "tombstone");
    }
    if t.contains("DROPBOX") {
        return (Event, "dropbox");
    }
    if t.contains("SELINUX") || t.contains("AUDIT") {
        return (Event, "kernel");
    }
    if starts("DUMPSYS") {
        return (Snapshot, "dumpsys");
    }
    if starts("SYSTEM PROPERTIES") {
        return (Snapshot, "props");
    }
    if t == "HEADER" {
        return (Snapshot, "header");
    }
    (Snapshot, "state")
}

/// `bugreport-*.txt` / `dumpstate-*.txt`: the main text of a bugreport.
pub fn is_main_text_name(base: &str) -> bool {
    let b = base.to_ascii_lowercase();
    b.ends_with(".txt")
        && (b.starts_with("bugreport") || b.starts_with("dumpstate-") || b == "dumpstate.txt")
        && !b.starts_with("dumpstate_log")
        && !b.starts_with("dumpstate_board")
}

// ---------------------------------------------------------------------------
// Header / property collection

/// Device facts gathered while a bugreport is read: the dumpstate header,
/// selected system properties, the uptime line, member modification times.
/// Filled by `bundle.rs` while it splits a zipped main text (those parts are
/// not indexed) and by [`detect`] while it scans an unsplit one.
#[derive(Debug, Clone, Default)]
pub struct Collected {
    /// `ro.*` system properties of interest.
    pub props: HashMap<String, String>,
    /// Lines of the dumpstate header (before the first section).
    pub header: Vec<String>,
    /// Uptime in seconds, from the header or the UPTIME section.
    pub uptime_secs: Option<u64>,
    /// Modification time (naive local ms) of archive members, by path.
    pub member_mtime_ms: HashMap<String, i64>,
    /// A dumpstate header or a section line was seen.
    pub saw_dumpstate: bool,
}

const WANTED_PROPS: &[&str] = &[
    "ro.product.brand",
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.device",
    "ro.product.name",
    "ro.product.vendor.brand",
    "ro.product.vendor.manufacturer",
    "ro.product.vendor.model",
    "ro.product.vendor.device",
    "ro.product.system.brand",
    "ro.product.system.model",
    "ro.board.platform",
    "ro.hardware",
    "ro.boot.hardware",
    "ro.boot.hardware.platform",
    "ro.hardware.chipname",
    "ro.chipname",
    "ro.soc.manufacturer",
    "ro.soc.model",
    "ro.mediatek.platform",
    "ro.vendor.mediatek.platform",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.id",
    "ro.build.display.id",
    "ro.build.fingerprint",
    "ro.vendor.build.fingerprint",
    "ro.boot.bootreason",
    "sys.boot.reason",
    "ro.runtime.firstboot",
];

impl Collected {
    /// Feed one line of a bugreport text. `section` is the current section
    /// title (`None` before the first one).
    pub fn feed(&mut self, section: Option<&str>, line: &str) {
        let line = line.trim_end_matches(['\r', '\n']);
        match section {
            None => {
                if line.starts_with("== dumpstate") || line.starts_with("Bugreport format version")
                {
                    self.saw_dumpstate = true;
                }
                if self.header.len() < 64 && !line.trim().is_empty() {
                    self.header.push(line.chars().take(400).collect());
                }
                if let Some(u) = line.strip_prefix("Uptime:")
                    && self.uptime_secs.is_none()
                {
                    self.uptime_secs = parse_uptime(u);
                }
            }
            Some(s) => {
                let up = s.trim_start().to_ascii_uppercase();
                if up.starts_with("SYSTEM PROPERTIES") || up.starts_with("GETPROP") {
                    self.feed_prop(line);
                } else if up.starts_with("UPTIME") && self.uptime_secs.is_none() {
                    self.uptime_secs = parse_uptime(line);
                }
            }
        }
    }

    /// One `[key]: [value]` line of `getprop` output.
    pub fn feed_prop(&mut self, line: &str) {
        let l = line.trim();
        let Some(rest) = l.strip_prefix('[') else {
            return;
        };
        let Some((k, v)) = rest.split_once("]: [") else {
            return;
        };
        if !WANTED_PROPS.contains(&k) || self.props.contains_key(k) {
            return;
        }
        let v = v.strip_suffix(']').unwrap_or(v).trim();
        if !v.is_empty() {
            self.props
                .insert(k.to_owned(), v.chars().take(200).collect());
        }
    }

    pub fn is_empty(&self) -> bool {
        self.props.is_empty() && self.header.is_empty() && self.uptime_secs.is_none()
    }
}

/// `------ TITLE (cmd) ------` → `TITLE (cmd)`; `None` for other lines and
/// for `------ 0.1s was the duration of 'X' ------`.
pub fn section_title(line: &str) -> Option<&str> {
    let l = line.trim_end();
    let inner = l.strip_prefix("------ ")?.strip_suffix(" ------")?;
    if inner.contains("was the duration of") {
        return None;
    }
    Some(inner)
}

/// `up 0 weeks, 2 days, 3 hours, 20 minutes` (dumpstate header) or
/// ` 16:39:38 up 2 days,  3:20,  0 users, ...` / `up 41 min` (uptime(1)).
fn parse_uptime(s: &str) -> Option<u64> {
    let s = s.trim();
    let i = s.find("up ")?;
    let rest = &s[i + 3..];
    let mut secs = 0u64;
    let mut any = false;
    for part in rest.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p.contains("user") || p.contains("load") {
            break;
        }
        if let Some((h, m)) = p.split_once(':')
            && let (Ok(h), Ok(m)) = (h.trim().parse::<u64>(), m.trim().parse::<u64>())
        {
            secs += h * 3600 + m * 60;
            any = true;
            continue;
        }
        let mut it = p.split_whitespace();
        let (Some(n), Some(unit)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(n) = n.parse::<u64>() else {
            continue;
        };
        let mul = if unit.starts_with("week") {
            7 * 86_400
        } else if unit.starts_with("day") {
            86_400
        } else if unit.starts_with("hour") {
            3600
        } else if unit.starts_with("min") {
            60
        } else if unit.starts_with("sec") {
            1
        } else {
            continue;
        };
        secs += n * mul;
        any = true;
    }
    any.then_some(secs)
}

// ---------------------------------------------------------------------------
// Device info

/// What a bugreport says about its device and capture. Every field is
/// optional: older or vendor-made bundles lack some.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BugreportInfo {
    /// `dumpstate` (a bugreport / dumpstate capture), or `bundle` (another
    /// Android log bundle, e.g. a root manager's `*_bugreport_*.tar.gz`).
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// `ro.board.platform` (e.g. `lito`, `mt6893`, `gs201`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_platform: Option<String>,
    /// `ro.hardware` / `ro.boot.hardware`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    /// `ro.soc.manufacturer` / `ro.soc.model` when the device sets them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soc: Option<String>,
    /// Chip vendor guessed from the above: `qualcomm`, `mediatek`, `exynos`,
    /// `tensor`, `unisoc`, `hisilicon`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chip_vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Capture time as written by the device (local wall clock,
    /// `YYYY-MM-DD HH:MM:SS`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    /// Where `captured_at` came from: `header` or `file_name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_from: Option<String>,
    /// Uptime at capture, seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    /// Start of the current boot (capture time minus uptime), same clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub booted_at: Option<String>,
    /// Number of members (or sections) per role: event / snapshot / other.
    #[serde(default)]
    pub role_counts: [usize; 3],

    /// Capture time, naive local clock in ms since 1970 (as if UTC).
    #[serde(skip)]
    pub captured_ms: Option<i64>,
    /// Boot time on the same clock.
    #[serde(skip)]
    pub boot_ms: Option<i64>,
    /// Captured time read from the dumpstate header (exact start of the
    /// capture) rather than a file name (minute precision, end of capture).
    #[serde(skip)]
    pub captured_exact: bool,
    /// Per bundle member (index of `meta.members`): role, kind and time.
    #[serde(skip)]
    pub members: Vec<PartInfo>,
    /// Sections of unsplit main texts, by raw line, sorted.
    #[serde(skip)]
    pub sections: Vec<SectionSpan>,
}

/// Role and time of one bundle member.
#[derive(Debug, Clone, PartialEq)]
pub struct PartInfo {
    pub role: Role,
    pub kind: &'static str,
    /// When the member's events happened (its latest dated line, or its
    /// file date), when it is an artifact file without per-line time.
    pub time_ms: Option<i64>,
}

/// A `------ SECTION ------` span of an unsplit main text.
#[derive(Debug, Clone, PartialEq)]
pub struct SectionSpan {
    /// 1-based raw lines, `start..end`.
    pub start_line: usize,
    pub end_line: usize,
    pub role: Role,
    pub kind: &'static str,
}

impl BugreportInfo {
    /// Same physical device model / build? `None` when either side lacks
    /// the facts to tell.
    pub fn same_device(&self, other: &BugreportInfo) -> Option<bool> {
        let pick = |i: &BugreportInfo| {
            i.device
                .clone()
                .or_else(|| i.model.clone())
                .or_else(|| i.hardware.clone())
                .map(|s| s.to_ascii_lowercase())
        };
        match (pick(self), pick(other)) {
            (Some(a), Some(b)) => Some(a == b),
            _ => match (&self.chip_vendor, &other.chip_vendor) {
                (Some(a), Some(b)) if a != b => Some(false),
                _ => None,
            },
        }
    }

    /// One line for a clue pack header: `Google Pixel 5 (barbet), qualcomm lito,
    /// Android 12 SP2A.220305.012, captured 2022-03-31 16:39:37, up 2 d 3 h`.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        let mut dev = String::new();
        if let Some(b) = self.brand.as_ref().or(self.manufacturer.as_ref()) {
            dev.push_str(b);
        }
        if let Some(m) = &self.model {
            if !dev.is_empty() {
                dev.push(' ');
            }
            dev.push_str(m);
        }
        if let Some(d) = &self.device {
            if dev.is_empty() {
                dev.push_str(d);
            } else if !dev.to_ascii_lowercase().contains(&d.to_ascii_lowercase()) {
                dev.push_str(&format!(" ({d})"));
            }
        }
        if !dev.is_empty() {
            parts.push(dev);
        }
        let chip = [self.chip_vendor.as_deref(), self.board_platform.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        if !chip.is_empty() {
            parts.push(chip);
        }
        let mut os = String::new();
        if let Some(v) = &self.android_version {
            os.push_str(&format!("Android {v}"));
        }
        if let Some(b) = &self.build_id {
            if !os.is_empty() {
                os.push(' ');
            }
            os.push_str(b);
        }
        if !os.is_empty() {
            parts.push(os);
        }
        if let Some(c) = &self.captured_at {
            parts.push(format!("captured {c}"));
        }
        if let Some(u) = self.uptime_secs {
            let (d, h, m) = (u / 86_400, u % 86_400 / 3600, u % 3600 / 60);
            parts.push(if d > 0 {
                format!("up {d} d {h} h")
            } else {
                format!("up {h} h {m} min")
            });
        }
        parts.join(", ")
    }

    /// Role, kind and member time of the raw line `line_no`.
    pub fn part_at(
        &self,
        file: &IndexedLogFile,
        line_no: usize,
    ) -> (Role, &'static str, Option<i64>) {
        if !self.sections.is_empty() {
            let i = self.sections.partition_point(|s| s.start_line <= line_no);
            if i > 0 {
                let s = &self.sections[i - 1];
                if line_no < s.end_line {
                    return (s.role, s.kind, None);
                }
            }
        }
        if !file.meta.members.is_empty() {
            let i = file
                .meta
                .members
                .partition_point(|m| m.start_line <= line_no);
            if i > 0
                && let Some(p) = self.members.get(i - 1)
            {
                return (p.role, p.kind, p.time_ms);
            }
        }
        (Role::Event, "log", None)
    }
}

/// Chip vendor from board platform / hardware / SoC strings.
pub fn chip_vendor_of(s: &str) -> Option<&'static str> {
    let l = s.to_ascii_lowercase();
    let word = |p: &str| {
        l.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w.starts_with(p))
    };
    let exact = |set: &[&str]| {
        l.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| set.contains(&w))
    };
    if word("mt6") || word("mt8") || word("mediatek") || word("mtk") {
        return Some("mediatek");
    }
    if word("qcom")
        || word("qti")
        || word("qualcomm")
        || word("msm")
        || word("sdm")
        || word("apq")
        || exact(&[
            "lito",
            "kona",
            "lahaina",
            "taro",
            "kalama",
            "pineapple",
            "sun",
            "holi",
            "bengal",
            "trinket",
            "atoll",
            "sm6150",
            "sm7150",
            "sm8150",
            "sm8250",
            "sm8350",
            "sm8450",
            "sm8550",
            "sm8650",
            "parrot",
            "crow",
            "blair",
            "monaco",
            "khaje",
            "yupik",
            "cape",
            "ukee",
            "neo",
            "volcano",
            "cliffs",
            "anorak",
            "niobe",
            "sdm845",
            "sdm660",
            "sdm710",
            "msmnile",
            "sm6225",
            "sm4350",
        ])
    {
        return Some("qualcomm");
    }
    if word("gs1") || word("gs2") || exact(&["zuma", "zumapro", "tensor", "laguna", "malibu"]) {
        return Some("tensor");
    }
    if word("exynos") || word("s5e") || word("universal") || exact(&["samsung", "slsi"]) {
        return Some("exynos");
    }
    if word("ums") || word("sprd") || word("unisoc") || word("spreadtrum") || word("sc98") {
        return Some("unisoc");
    }
    if word("kirin") || word("hisilicon") || word("hi36") || word("hi62") {
        return Some("hisilicon");
    }
    None
}

fn date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(20\d\d)-(\d\d)-(\d\d)[ T_-](\d\d)[:_-](\d\d)(?:[:_-](\d\d))?").expect("regex")
    })
}

/// First `YYYY-MM-DD HH:MM[:SS]` (also `-` / `_` separated) in `s`, naive ms.
pub fn find_date_ms(s: &str) -> Option<i64> {
    for c in date_re().captures_iter(s) {
        let n = |i: usize| c.get(i).and_then(|m| m.as_str().parse::<u32>().ok());
        let (Some(y), Some(mo), Some(d), Some(h), Some(mi)) = (n(1), n(2), n(3), n(4), n(5)) else {
            continue;
        };
        if let Some(ms) = naive_ms(y as i64, mo, d, h, mi, n(6).unwrap_or(0)) {
            return Some(ms);
        }
    }
    None
}

fn naive_ms(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    Some(((days_from_civil(y, mo, d) * 24 + h as i64) * 60 + mi as i64) * 60_000 + s as i64 * 1000)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn fmt_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000) / 1000;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Year the timestamp parser gives formats without a year (logcat).
const NO_YEAR: i64 = 2000;

/// Put a parsed entry timestamp on the capture's clock: logcat lines carry
/// no year (the parser uses 2000), so they get the capture's year, or the
/// year before when that would put them after the capture.
pub fn to_capture_clock(ts: i64, captured_ms: i64) -> i64 {
    let y2000 = days_from_civil(NO_YEAR, 1, 1) * 86_400_000;
    let y2001 = days_from_civil(NO_YEAR + 1, 1, 1) * 86_400_000;
    if !(y2000..y2001).contains(&ts) {
        return ts;
    }
    let (cy, _, _) = civil_from_days(captured_ms.div_euclid(86_400_000));
    let days = ts.div_euclid(86_400_000);
    let (_, m, d) = civil_from_days(days);
    let tod = ts.rem_euclid(86_400_000);
    let at = |y: i64| days_from_civil(y, m, d) * 86_400_000 + tod;
    let t = at(cy);
    if t > captured_ms + 2 * 86_400_000 {
        at(cy - 1)
    } else {
        t
    }
}

// ---------------------------------------------------------------------------
// Detection

/// Read `[start, end)` bytes of the file's source.
fn read_bytes(src: &LogSource, start: u64, end: u64) -> Option<Vec<u8>> {
    match src {
        LogSource::Memory(b) => {
            let s = (start as usize).min(b.len());
            let e = (end as usize).min(b.len());
            Some(b[s..e].to_vec())
        }
        LogSource::File(_) | LogSource::Spool(_) => {
            let mut f = File::open(src.disk_path()?).ok()?;
            f.seek(SeekFrom::Start(start)).ok()?;
            let mut buf = Vec::with_capacity((end - start) as usize);
            f.take(end - start).read_to_end(&mut buf).ok()?;
            Some(buf)
        }
    }
}

/// Entries `[a, b)` whose first raw line lies in `[first_line, end_line)`.
fn entry_span(file: &IndexedLogFile, first_line: usize, end_line: usize) -> (usize, usize) {
    let lines = &file.entry_raw_line_no;
    let a = lines.partition_point(|&l| (l as usize) < first_line);
    let b = lines.partition_point(|&l| (l as usize) < end_line);
    (a, b.max(a))
}

/// Call `f(raw_line_no, line)` for every raw line of entries `[a, b)`.
fn for_each_line(file: &IndexedLogFile, a: usize, b: usize, mut f: impl FnMut(usize, &str)) {
    // Read in slices of entries so a 200 MB main text never sits in memory
    // at once.
    const STEP: usize = 20_000;
    let mut lo = a;
    while lo < b {
        let hi = (lo + STEP).min(b);
        let start = file.entry_offsets[lo].0;
        let (eo, el) = file.entry_offsets[hi - 1];
        let Some(buf) = read_bytes(&file.source, start, eo + el as u64) else {
            return;
        };
        for e in lo..hi {
            let (o, l) = file.entry_offsets[e];
            let s = ((o - start) as usize).min(buf.len());
            let end = (s + l as usize).min(buf.len());
            let first = file.line_no(e);
            for (k, line) in buf[s..end].split(|&c| c == b'\n').enumerate() {
                let line = String::from_utf8_lossy(line);
                f(first + k, &line);
            }
        }
        lo = hi;
    }
}

/// Members whose role decides `format == "bundle"` (an Android log bundle
/// that is not a dumpstate capture).
fn android_bundle_markers(paths: &[&str]) -> bool {
    let has = |pred: &dyn Fn(&str) -> bool| paths.iter().any(|p| pred(&p.to_ascii_lowercase()));
    let logcat = has(&|p| {
        p.rsplit('/')
            .next()
            .is_some_and(|b| b.starts_with("logcat"))
    });
    let props = has(&|p| {
        let b = p.rsplit('/').next().unwrap_or(p);
        b == "props.txt" || b.starts_with("getprop") || b == "build.prop"
    });
    let kernel = has(&|p| p.contains("dmesg") || p.contains("kmsg"));
    let fs = has(&|p| {
        p.contains("fs/data/anr")
            || p.contains("fs/data/tombstones")
            || p.starts_with("lshal-debug/")
            || p.starts_with("bugreport/")
    });
    fs || (logcat && (props || kernel))
}

/// Facts and per-member roles of a bugreport, or `None` when `file` is not
/// one. `collected` holds what bundle preparation saw of parts it did not
/// index (header, properties of a split main text; archive member times).
pub fn detect(file: &IndexedLogFile, collected: &Collected) -> Option<BugreportInfo> {
    let members = &file.meta.members;
    let paths: Vec<&str> = members.iter().map(|m| m.rel_path.as_str()).collect();
    let mut col = collected.clone();
    let mut sections = Vec::new();

    // Unsplit main texts: members named bugreport-*.txt / dumpstate-*.txt,
    // or a single file that starts like one.
    let mut mains: Vec<(usize, usize)> = Vec::new(); // raw line ranges
    if members.is_empty() {
        let n = file.entry_offsets.len();
        if n > 0 {
            let mut head = String::new();
            for_each_line(file, 0, n.min(8), |_, l| {
                head.push_str(l);
                head.push('\n');
            });
            if head.contains("== dumpstate") || head.contains("Bugreport format version") {
                mains.push((1, file.meta.total_raw_lines + 1));
            }
        }
    } else {
        for m in members {
            let base = m.rel_path.rsplit(['/', '\\']).next().unwrap_or(&m.rel_path);
            if is_main_text_name(base) && m.line_count > 0 {
                mains.push((m.start_line, m.start_line + m.line_count));
            }
        }
    }
    for &(s, e) in &mains {
        let (a, b) = entry_span(file, s, e);
        // Lines before the first section: the dumpstate header (build,
        // kernel version, command line) is state, not events.
        let mut cur: (String, usize) = ("HEADER".to_owned(), s);
        let mut spans = Vec::new();
        let mut seen_section = false;
        for_each_line(file, a, b, |no, line| {
            if let Some(t) = section_title(line) {
                let (title, st) = std::mem::replace(&mut cur, (t.to_owned(), no));
                let (role, kind) = classify_section(&title);
                spans.push(SectionSpan {
                    start_line: st,
                    end_line: no,
                    role,
                    kind,
                });
                seen_section = true;
                col.saw_dumpstate = true;
                return;
            }
            if !seen_section {
                col.feed(None, line);
            } else {
                let u = cur.0.to_ascii_uppercase();
                if u.starts_with("SYSTEM PROPERTIES") || u.starts_with("UPTIME") {
                    col.feed(Some(&cur.0), line);
                }
            }
        });
        if seen_section {
            let (role, kind) = classify_section(&cur.0);
            spans.push(SectionSpan {
                start_line: cur.1,
                end_line: e,
                role,
                kind,
            });
            sections.extend(spans);
        }
    }
    sections.sort_by_key(|s| s.start_line);

    // `props.txt` / `getprop*.txt` members: small, read them for device facts.
    for m in members {
        let base = m
            .rel_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&m.rel_path)
            .to_ascii_lowercase();
        if (base == "props.txt" || base.starts_with("getprop") || base == "build.prop")
            && m.size_bytes <= 4 << 20
        {
            let (a, b) = entry_span(file, m.start_line, m.start_line + m.line_count);
            for_each_line(file, a, b, |_, l| {
                if base == "build.prop" {
                    if let Some((k, v)) = l.split_once('=') {
                        col.feed_prop(&format!("[{}]: [{}]", k.trim(), v.trim()));
                    }
                } else {
                    col.feed_prop(l);
                }
            });
        }
    }

    let is_dumpstate = col.saw_dumpstate || !sections.is_empty();
    let bundle = android_bundle_markers(&paths);
    if !is_dumpstate && !bundle {
        return None;
    }

    let mut info = BugreportInfo {
        format: if is_dumpstate { "dumpstate" } else { "bundle" }.to_owned(),
        ..Default::default()
    };
    let prop = |k: &str| col.props.get(k).cloned();
    let first = |ks: &[&str]| ks.iter().find_map(|k| prop(k));
    info.brand = first(&[
        "ro.product.brand",
        "ro.product.vendor.brand",
        "ro.product.system.brand",
    ]);
    info.manufacturer = first(&["ro.product.manufacturer", "ro.product.vendor.manufacturer"]);
    info.model = first(&[
        "ro.product.model",
        "ro.product.vendor.model",
        "ro.product.system.model",
    ]);
    info.device = first(&["ro.product.device", "ro.product.vendor.device"]);
    info.board_platform = first(&[
        "ro.board.platform",
        "ro.boot.hardware.platform",
        "ro.vendor.mediatek.platform",
        "ro.mediatek.platform",
    ]);
    info.hardware = first(&[
        "ro.hardware",
        "ro.boot.hardware",
        "ro.hardware.chipname",
        "ro.chipname",
    ]);
    info.soc = match (prop("ro.soc.manufacturer"), prop("ro.soc.model")) {
        (Some(a), Some(b)) => Some(format!("{a} {b}")),
        (a, b) => a.or(b),
    };
    info.android_version = prop("ro.build.version.release");
    info.sdk = prop("ro.build.version.sdk");
    info.build_id = prop("ro.build.id");
    info.fingerprint = first(&["ro.build.fingerprint", "ro.vendor.build.fingerprint"]);

    // Header lines: `Build: X`, `Build fingerprint: 'f'`, `== dumpstate: T`.
    for h in &col.header {
        if let Some(t) = h.strip_prefix("== dumpstate:") {
            if info.captured_ms.is_none()
                && let Some(ms) = find_date_ms(t)
            {
                info.captured_ms = Some(ms);
                info.captured_exact = true;
                info.captured_from = Some("header".into());
            }
        } else if let Some(f) = h.strip_prefix("Build fingerprint:") {
            if info.fingerprint.is_none() {
                info.fingerprint = Some(f.trim().trim_matches('\'').to_owned());
            }
        } else if let Some(b) = h.strip_prefix("Build:")
            && info.build_id.is_none()
        {
            info.build_id = Some(b.trim().to_owned());
        }
    }
    // Fingerprint `brand/name/device:version/build/...` fills the gaps.
    if let Some(fp) = info.fingerprint.clone() {
        let mut it = fp.split('/');
        let (brand, _name, devver) = (it.next(), it.next(), it.next());
        let build = it.next();
        if info.brand.is_none() {
            info.brand = brand.filter(|s| !s.is_empty()).map(str::to_owned);
        }
        if let Some(dv) = devver
            && let Some((dev, ver)) = dv.split_once(':')
        {
            if info.device.is_none() && !dev.is_empty() {
                info.device = Some(dev.to_owned());
            }
            if info.android_version.is_none() && !ver.is_empty() {
                info.android_version = Some(ver.to_owned());
            }
        }
        if info.build_id.is_none() {
            info.build_id = build.filter(|s| !s.is_empty()).map(str::to_owned);
        }
    }
    info.chip_vendor = [
        info.soc.as_deref(),
        info.board_platform.as_deref(),
        info.hardware.as_deref(),
    ]
    .into_iter()
    .flatten()
    .find_map(chip_vendor_of)
    .map(str::to_owned);

    // Capture time fallback: the file name (`bugreport-dev-build-2022-03-31-16-39-37.zip`,
    // `X_bugreport_2026-05-13_21_12.tar.gz`).
    if info.captured_ms.is_none() {
        let name = file
            .meta
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&file.meta.path);
        if let Some(ms) = find_date_ms(name) {
            info.captured_ms = Some(ms);
            info.captured_from = Some("file_name".into());
        }
    }
    info.uptime_secs = col.uptime_secs;
    if let (Some(c), Some(u)) = (info.captured_ms, info.uptime_secs) {
        info.boot_ms = Some(c - u as i64 * 1000);
    }
    info.captured_at = info.captured_ms.map(fmt_ms);
    info.booted_at = info.boot_ms.map(fmt_ms);

    // Members: role by path; artifact files get a time from their dated
    // lines, their text (`----- pid N at 2022-03-25 16:49:48 -----`,
    // `Timestamp: ...`), the archive's member time or the file name.
    info.members = members
        .iter()
        .map(|m| {
            let (role, kind) = classify_path(&m.rel_path);
            let mut p = PartInfo {
                role,
                kind,
                time_ms: None,
            };
            if role == Role::Event && is_artifact_kind(kind) && m.line_count > 0 {
                p.time_ms = member_time(file, m, &col, info.captured_ms);
            }
            p
        })
        .collect();
    for p in &info.members {
        info.role_counts[role_idx(p.role)] += 1;
    }
    for s in &sections {
        info.role_counts[role_idx(s.role)] += 1;
    }
    info.sections = sections;
    Some(info)
}

fn role_idx(r: Role) -> usize {
    match r {
        Role::Event => 0,
        Role::Snapshot => 1,
        Role::Other => 2,
    }
}

/// Event files kept across boots (dated as a whole, not per line).
fn is_artifact_kind(kind: &str) -> bool {
    matches!(
        kind,
        "anr"
            | "tombstone"
            | "dropbox"
            | "vendor_cache"
            | "prev_boot"
            | "bootlog"
            | "log"
            | "unknown"
    )
}

fn member_time(
    file: &IndexedLogFile,
    m: &crate::models::BundleMember,
    col: &Collected,
    captured: Option<i64>,
) -> Option<i64> {
    let (a, b) = entry_span(file, m.start_line, m.start_line + m.line_count);
    let _ = captured;
    // A date in the first lines (lines with their own timestamp are dated
    // one by one, see `Weigher::weight`).
    let mut found = None;
    for_each_line(file, a, (a + 40).min(b), |_, l| {
        if found.is_none() {
            found = find_date_ms(l);
        }
    });
    found
        .or_else(|| col.member_mtime_ms.get(&m.rel_path).copied())
        .or_else(|| {
            let base = m.rel_path.rsplit(['/', '\\']).next().unwrap_or(&m.rel_path);
            find_date_ms(base)
        })
}

// ---------------------------------------------------------------------------
// Ranking weights

/// State snapshots: kept (a state that only the bad device shows can still
/// matter) but far below events.
pub const SNAPSHOT_MUL: f32 = 0.12;
/// Binary dumps / unknown files.
pub const OTHER_MUL: f32 = 0.2;
/// Events recorded while the bugreport itself ran (dumpstate's own commands).
pub const DURING_CAPTURE_MUL: f32 = 0.35;
/// Events from before the current boot (previous-boot logs, old artifacts).
pub const BEFORE_BOOT_MUL: f32 = 0.3;
/// Events more than a week before the capture.
pub const STALE_MUL: f32 = 0.25;
/// Artifact files (ANR, tombstone, dropbox, vendor cache) of unknown date.
pub const UNDATED_ARTIFACT_MUL: f32 = 0.7;
/// Boot-time logs: device bring-up chatter, rarely the reported problem.
pub const BOOTLOG_MUL: f32 = 0.5;
/// Events in the hour before the capture.
pub const RECENT_MUL: f32 = 1.3;
/// Events 1–6 hours before the capture.
pub const SAME_SESSION_MUL: f32 = 1.1;
/// Events 1–7 days before the capture (same boot): rarely what the report
/// was taken for.
pub const DAYS_OLD_MUL: f32 = 0.6;

const WEEK_MS: i64 = 7 * 86_400_000;

/// Ranking weight of each entry of a bugreport: role × age.
pub struct Weigher<'a> {
    file: &'a IndexedLogFile,
    info: &'a BugreportInfo,
}

impl<'a> Weigher<'a> {
    /// `None` when `file` is not a bugreport.
    pub fn new(file: &'a IndexedLogFile) -> Option<Self> {
        let info = file.meta.bugreport.as_ref()?;
        Some(Self { file, info })
    }

    pub fn info(&self) -> &BugreportInfo {
        self.info
    }

    /// Weight of one entry (1.0 = neutral).
    pub fn entry_weight(&self, entry: usize) -> f32 {
        let (role, kind, member_time) = self.info.part_at(self.file, self.file.line_no(entry));
        let ts = self.file.entry_timestamps.get(entry);
        self.weight(role, kind, member_time, ts)
    }

    fn weight(&self, role: Role, kind: &str, member_time: Option<i64>, ts: Option<i64>) -> f32 {
        match role {
            Role::Snapshot => return SNAPSHOT_MUL,
            Role::Other => return OTHER_MUL,
            Role::Event => {}
        }
        let mut w = 1.0;
        if kind == "bootlog" {
            w *= BOOTLOG_MUL;
        }
        if kind == "prev_boot" {
            return w * BEFORE_BOOT_MUL;
        }
        let artifact = member_time.is_some() || is_artifact_kind(kind);
        let Some(cap) = self.info.captured_ms else {
            return w;
        };
        // A line's own time; the member's date for lines without one (ANR
        // thread dumps, tombstone bodies).
        let t = ts.map(|t| to_capture_clock(t, cap)).or(member_time);
        let Some(t) = t else {
            return if artifact && !matches!(kind, "log" | "unknown") {
                w * UNDATED_ARTIFACT_MUL
            } else {
                w
            };
        };
        // Lines dumpstate itself caused while capturing (the header time is
        // when it started; a file name's time is when it finished).
        let slack = if self.info.captured_exact {
            -2_000
        } else {
            120_000
        };
        if t > cap + slack && ts.is_some() {
            return w * DURING_CAPTURE_MUL;
        }
        let age = cap - t;
        if age > WEEK_MS {
            return w * STALE_MUL;
        }
        if let Some(boot) = self.info.boot_ms
            && t < boot - 60_000
        {
            return w * BEFORE_BOOT_MUL;
        }
        if age <= 3_600_000 {
            w * RECENT_MUL
        } else if age <= 6 * 3_600_000 {
            w * SAME_SESSION_MUL
        } else if age <= 24 * 3_600_000 {
            w
        } else {
            w * DAYS_OLD_MUL
        }
    }

    /// Per template in `range`: the highest entry weight and the entry that
    /// has it (first such entry).
    pub fn template_weights(&self, range: (usize, usize)) -> HashMap<u32, (f32, usize)> {
        let f = self.file;
        let mut out: HashMap<u32, (f32, usize)> = HashMap::new();
        let members = &f.meta.members;
        let mut mi = 0usize;
        let mut si = 0usize;
        for e in range.0..range.1.min(f.entry_templates.len()) {
            let line = f.line_no(e);
            // Cursor walks: entries are in line order.
            let mut part: Option<(Role, &'static str, Option<i64>)> = None;
            if !self.info.sections.is_empty() {
                while si + 1 < self.info.sections.len()
                    && self.info.sections[si + 1].start_line <= line
                {
                    si += 1;
                }
                let s = &self.info.sections[si];
                if s.start_line <= line && line < s.end_line {
                    part = Some((s.role, s.kind, None));
                }
            }
            if part.is_none() && !members.is_empty() {
                while mi + 1 < members.len() && members[mi + 1].start_line <= line {
                    mi += 1;
                }
                if members[mi].start_line <= line
                    && let Some(p) = self.info.members.get(mi)
                {
                    part = Some((p.role, p.kind, p.time_ms));
                }
            }
            let (role, kind, mt) = part.unwrap_or((Role::Event, "log", None));
            let w = self.weight(role, kind, mt, f.entry_timestamps.get(e));
            let t = f.entry_templates[e];
            match out.get_mut(&t) {
                Some(v) if v.0 >= w => {}
                Some(v) => *v = (w, e),
                None => {
                    out.insert(t, (w, e));
                }
            }
        }
        out
    }
}

/// Whether two sides of a diff come from different devices (both are
/// bugreports and their device / model / chip differ).
pub fn different_devices(goods: &[&IndexedLogFile], bad: &IndexedLogFile) -> bool {
    let Some(b) = bad.meta.bugreport.as_ref() else {
        return false;
    };
    goods.iter().any(|g| {
        g.meta
            .bugreport
            .as_ref()
            .and_then(|gi| gi.same_device(b))
            .is_some_and(|same| !same)
    })
}

/// Detect a bugreport for an already indexed file (no collected header).
pub fn annotate(file: &mut IndexedLogFile, collected: &Collected) {
    file.meta.bugreport = detect(file, collected).map(Box::new);
}

/// Text of entry `e`, for tests and diagnostics.
pub fn entry_text(file: &IndexedLogFile, e: usize) -> String {
    indexer::read_entry_text(file, e).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_get_roles() {
        use Role::*;
        let r = |p| classify_path(p).0;
        assert_eq!(r("bugreport/system_log.log"), Event);
        assert_eq!(r("FS/data/anr/anr_2022-03-25-16-49-48-770"), Event);
        assert_eq!(r("FS/data/tombstones/tombstone_01"), Event);
        assert_eq!(r("FS/data/tombstones/tombstone_36.pb"), Other);
        assert_eq!(
            r("lshal-debug/android.hardware.wifi@1.5::IWifi_default.txt"),
            Snapshot
        );
        assert_eq!(r("FS/vendor/etc/vintf/manifest/x.xml"), Snapshot);
        assert_eq!(r("FS/proc/1234/mountinfo"), Snapshot);
        assert_eq!(r("dumpstate_log.txt"), Snapshot);
        assert_eq!(r("dumpstate_board.txt"), Snapshot);
        assert_eq!(r("proto/stats.proto"), Other);
        assert_eq!(r("./logcat.txt"), Event);
        assert_eq!(r("./dmesg.txt"), Event);
        assert_eq!(r("./props.txt"), Snapshot);
        assert_eq!(r("./bootlog.tar.gz"), Event);
        assert_eq!(r("./process.txt"), Snapshot);
        assert_eq!(r("FS/cache/mqsas/lmi_V12_x"), Event);
        assert_eq!(classify_path("FS/cache/mqsas/x").1, "vendor_cache");
        assert_eq!(
            classify_path("FS/data/misc/prereboot/system").1,
            "prev_boot"
        );
        assert_eq!(r("dumpstate-2024-01-30-15-19-35.txt"), Event);
    }

    #[test]
    fn sections_get_roles() {
        assert_eq!(
            classify_section("SYSTEM LOG (logcat -v threadtime -d *:v)").0,
            Role::Event
        );
        assert_eq!(
            classify_section("DUMPSYS (/system/bin/dumpsys)").0,
            Role::Snapshot
        );
        assert_eq!(
            classify_section("SYSTEM PROPERTIES (getprop)").0,
            Role::Snapshot
        );
        assert_eq!(
            classify_section("VM TRACES AT LAST ANR (/data/anr/x)").1,
            "anr"
        );
        assert_eq!(
            section_title("------ 0.1s was the duration of 'X' ------"),
            None
        );
        assert_eq!(
            section_title("------ KERNEL LOG (dmesg) ------"),
            Some("KERNEL LOG (dmesg)")
        );
    }

    #[test]
    fn uptime_and_dates() {
        assert_eq!(
            parse_uptime(" up 0 weeks, 2 days, 3 hours, 20 minutes"),
            Some(2 * 86_400 + 3 * 3600 + 1200)
        );
        assert_eq!(
            parse_uptime(" 16:39:38 up 2 days,  3:20,  0 users,  load average: 1"),
            Some(2 * 86_400 + 3 * 3600 + 1200)
        );
        assert_eq!(parse_uptime(" 10:00:00 up 41 min,  0 users"), Some(41 * 60));
        let a = find_date_ms("bugreport-barbet-SP2A.220305.012-2022-03-31-16-39-37.zip").unwrap();
        assert_eq!(fmt_ms(a), "2022-03-31 16:39:37");
        let b = find_date_ms("KernelSU_Next_bugreport_2026-05-13_21_12.tar.gz").unwrap();
        assert_eq!(fmt_ms(b), "2026-05-13 21:12:00");
        // logcat (year 2000) onto the capture clock; December before a January capture.
        let cap = find_date_ms("2024-01-02 10:00:00").unwrap();
        let dec = naive_ms(NO_YEAR, 12, 30, 9, 0, 0).unwrap();
        assert_eq!(fmt_ms(to_capture_clock(dec, cap)), "2023-12-30 09:00:00");
        let jan = naive_ms(NO_YEAR, 1, 2, 9, 0, 0).unwrap();
        assert_eq!(fmt_ms(to_capture_clock(jan, cap)), "2024-01-02 09:00:00");
    }

    #[test]
    fn chip_vendors() {
        assert_eq!(chip_vendor_of("lito"), Some("qualcomm"));
        assert_eq!(chip_vendor_of("mt6893"), Some("mediatek"));
        assert_eq!(chip_vendor_of("gs201"), Some("tensor"));
        assert_eq!(chip_vendor_of("QTI SM8250"), Some("qualcomm"));
        assert_eq!(chip_vendor_of("exynos2100"), Some("exynos"));
        assert_eq!(chip_vendor_of("ums9230"), Some("unisoc"));
        assert_eq!(chip_vendor_of("ranchu"), None);
    }

    #[test]
    fn props_and_header() {
        let mut c = Collected::default();
        c.feed(None, "== dumpstate: 2022-03-31 16:39:37");
        c.feed(None, "Build fingerprint: 'google/barbet/barbet:12/SP2A.220305.012/8177914:user/release-keys'");
        c.feed(
            Some("SYSTEM PROPERTIES (getprop)"),
            "[ro.board.platform]: [lito]",
        );
        c.feed(Some("SYSTEM PROPERTIES (getprop)"), "[ro.unrelated]: [x]");
        c.feed(
            Some("UPTIME (uptime)"),
            " 16:39:38 up 2 days,  3:20,  0 users",
        );
        assert!(c.saw_dumpstate);
        assert_eq!(
            c.props.get("ro.board.platform").map(String::as_str),
            Some("lito")
        );
        assert!(!c.props.contains_key("ro.unrelated"));
        assert_eq!(c.uptime_secs, Some(2 * 86_400 + 3 * 3600 + 1200));
    }
}
