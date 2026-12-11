//! Android bugreport structure (bugreport.rs): synthetic whole-device
//! bugreports from two chip platforms, with an old ANR file and state
//! snapshots on the bad side. No real bugreport is used.

use logveer_core::analysis::{Analysis, AnalysisOptions, Input};
use logveer_core::bugreport::{self, Role};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::models::{DiffCategory, IndexedLogFile};
use std::io::Write;
use std::path::{Path, PathBuf};

struct Device {
    brand: &'static str,
    model: &'static str,
    device: &'static str,
    platform: &'static str,
    build: &'static str,
    /// `YYYY-MM-DD HH:MM:SS` capture time.
    captured: &'static str,
    uptime: &'static str,
    /// Lines only this chip's BSP prints.
    vendor_line: &'static str,
}

const MTK: Device = Device {
    brand: "Redmi",
    model: "Redmi 9",
    device: "lancelot",
    platform: "mt6768",
    build: "BP4A.251205.006",
    captured: "2026-10-06 09:11:08",
    uptime: "up 0 weeks, 1 days, 2 hours, 0 minutes",
    vendor_line: "I mtk_charger: vbat=4012 mV temp=31",
};

const QCOM: Device = Device {
    brand: "google",
    model: "Pixel 5a",
    device: "barbet",
    platform: "lito",
    build: "SP2A.220305.012",
    captured: "2026-03-31 16:39:37",
    uptime: "up 0 weeks, 0 days, 7 hours, 26 minutes",
    vendor_line: "I qcom_smb5: charger temp=31 icl=1500",
};

/// `MM-DD` and `HH` of the capture, logcat style.
fn md(d: &Device) -> (&str, u32) {
    (&d.captured[5..10], d.captured[11..13].parse().unwrap())
}

/// Main bugreport text: header, properties, a logcat section (with an app
/// crash minutes before the capture when `crash`), a dumpsys section and a
/// kernel log. Over 256 KB so the zip reader splits it into sections.
fn main_text(d: &Device, crash: bool) -> String {
    let (day, hour) = md(d);
    let mut s = String::new();
    s.push_str("========================================================\n");
    s.push_str(&format!("== dumpstate: {}\n", d.captured));
    s.push_str("========================================================\n\n");
    s.push_str(&format!("Build: {}\n", d.build));
    s.push_str(&format!(
        "Build fingerprint: '{}/{}/{}:14/{}/1:user/release-keys'\n",
        d.brand, d.device, d.device, d.build
    ));
    s.push_str(&format!("Uptime: {}\n", d.uptime));
    s.push_str("Bugreport format version: 2.0\n\n");
    s.push_str("------ SYSTEM PROPERTIES (getprop) ------\n");
    for (k, v) in [
        ("ro.product.brand", d.brand),
        ("ro.product.model", d.model),
        ("ro.product.device", d.device),
        ("ro.board.platform", d.platform),
        ("ro.build.version.release", "14"),
        ("ro.build.id", d.build),
    ] {
        s.push_str(&format!("[{k}]: [{v}]\n"));
    }
    s.push_str("------ 0.01s was the duration of 'SYSTEM PROPERTIES' ------\n");
    s.push_str("------ SYSTEM LOG (logcat -v threadtime -d *:v) ------\n");
    let h0 = hour.saturating_sub(2);
    for i in 0..3000u32 {
        let (h, m, sec) = (h0 + i / 1500, (i / 25) % 60, i % 60);
        let pid = 1000 + i % 7;
        s.push_str(&format!(
            "{day} {h:02}:{m:02}:{sec:02}.{:03} {pid} {pid} I ActivityManager: Start proc {}:com.example.svc{}/u0a{} for service\n",
            i % 1000,
            4000 + i,
            i % 5,
            i % 9
        ));
        if i % 10 == 0 {
            s.push_str(&format!(
                "{day} {h:02}:{m:02}:{sec:02}.500 900 900 {}\n",
                d.vendor_line
            ));
        }
        if i == 1500 {
            // Another app crashed on both phones.
            s.push_str(&format!(
                "{day} {h:02}:{m:02}:{sec:02}.600 2222 2222 E AndroidRuntime: FATAL EXCEPTION: main\n"
            ));
            s.push_str(&format!(
                "{day} {h:02}:{m:02}:{sec:02}.600 2222 2222 E AndroidRuntime: Process: com.other.app, PID: 2222\n"
            ));
        }
    }
    if crash {
        let h = hour;
        s.push_str(&format!(
            "{day} {h:02}:35:21.987 29216 29216 E AndroidRuntime: FATAL EXCEPTION: main\n"
        ));
        s.push_str(&format!(
            "{day} {h:02}:35:21.987 29216 29216 E AndroidRuntime: Process: com.example.shop, PID: 29216\n"
        ));
        s.push_str(&format!(
            "{day} {h:02}:35:21.988 29216 29216 E AndroidRuntime: java.lang.IllegalStateException: cart is null\n"
        ));
    }
    s.push_str("------ DUMPSYS (/system/bin/dumpsys) ------\n");
    for i in 0..200 {
        s.push_str(&format!("  mServiceState{i}: running pid={}\n", 3000 + i));
    }
    s.push_str("------ KERNEL LOG (dmesg) ------\n");
    for i in 0..200 {
        s.push_str(&format!("<6>[  {i}.000000] init: service {i} started\n"));
    }
    s
}

fn write_zip(path: &Path, files: &[(String, String)]) {
    let f = std::fs::File::create(path).unwrap();
    let mut z = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default();
    for (name, body) in files {
        z.start_file(name.as_str(), opts).unwrap();
        z.write_all(body.as_bytes()).unwrap();
    }
    z.finish().unwrap();
}

fn zip_name(d: &Device) -> String {
    format!(
        "bugreport-{}-{}-{}.zip",
        d.device,
        d.build,
        d.captured.replace([' ', ':'], "-")
    )
}

/// Good: healthy MediaTek phone. Bad: Qualcomm phone with the app crash,
/// lshal / VINTF state that only it has, and a month-old ANR file.
fn make_pair(dir: &Path) -> (PathBuf, PathBuf) {
    let good = dir.join(zip_name(&MTK));
    let mut files = vec![
        (
            format!("{}.txt", zip_name(&MTK).trim_end_matches(".zip")),
            main_text(&MTK, false),
        ),
        (
            "lshal-debug/android.hardware.power@1.0::IPower_default.txt".to_owned(),
            "power hal ok\n".to_owned(),
        ),
    ];
    write_zip(&good, &files);

    let bad = dir.join(zip_name(&QCOM));
    files = vec![
        (
            format!("{}.txt", zip_name(&QCOM).trim_end_matches(".zip")),
            main_text(&QCOM, true),
        ),
        (
            "lshal-debug/android.hardware.wifi@1.5::IWifi_default.txt".to_owned(),
            (0..30)
                .map(|i| format!("debug() FAILED on wifi hal instance {i}: Status(-1, EX_SECURITY) fatal error\n"))
                .collect(),
        ),
        (
            "FS/vendor/etc/vintf/manifest/android.hardware.wifi.xml".to_owned(),
            "<manifest version=\"1.0\" type=\"device\">\n  <hal format=\"hidl\"><name>android.hardware.wifi</name></hal>\n</manifest>\n".to_owned(),
        ),
        (
            "FS/data/anr/anr_2026-03-01-10-00-00-000".to_owned(),
            "----- pid 4242 at 2026-03-01 10:00:00 -----\nCmd line: com.old.app\nSubject: Input dispatching timed out (com.old.app is not responding)\nFATAL: main thread blocked in com.old.app.Db.query\n\"main\" prio=5 tid=1 Blocked\n  at com.old.app.Db.query(Db.java:42)\n".to_owned(),
        ),
    ];
    write_zip(&bad, &files);
    (good, bad)
}

fn open(good: &Path, bad: &Path) -> Analysis {
    Analysis::open(
        vec![Input::Path(good.to_path_buf())],
        Input::Path(bad.to_path_buf()),
        &AnalysisOptions::default(),
    )
    .unwrap()
}

fn member_of(f: &IndexedLogFile, entry: usize) -> &str {
    f.meta
        .member_for_line(f.line_no(entry))
        .map_or("", |(m, _)| m.rel_path.as_str())
}

#[test]
fn device_facts_and_roles() {
    let dir = tempfile::tempdir().unwrap();
    let (good, bad) = make_pair(dir.path());
    let an = open(&good, &bad);

    let g = an.good()[0]
        .meta
        .bugreport
        .as_deref()
        .expect("good is a bugreport");
    assert_eq!(g.chip_vendor.as_deref(), Some("mediatek"));
    assert_eq!(g.device.as_deref(), Some("lancelot"));

    let b = an
        .bad()
        .meta
        .bugreport
        .as_deref()
        .expect("bad is a bugreport");
    assert_eq!(b.format, "dumpstate");
    assert_eq!(b.chip_vendor.as_deref(), Some("qualcomm"));
    assert_eq!(b.board_platform.as_deref(), Some("lito"));
    assert_eq!(b.model.as_deref(), Some("Pixel 5a"));
    assert_eq!(b.build_id.as_deref(), Some("SP2A.220305.012"));
    assert_eq!(b.android_version.as_deref(), Some("14"));
    assert_eq!(b.captured_at.as_deref(), Some("2026-03-31 16:39:37"));
    assert_eq!(b.captured_from.as_deref(), Some("header"));
    assert_eq!(b.uptime_secs, Some(7 * 3600 + 26 * 60));
    assert_eq!(b.booted_at.as_deref(), Some("2026-03-31 09:13:37"));
    assert_eq!(g.same_device(b), Some(false));
    let summary = b.summary();
    assert!(
        summary.contains("Pixel 5a") && summary.contains("qualcomm lito"),
        "{summary}"
    );

    // Member roles.
    let bad_f = an.bad();
    let role_of = |path: &str| {
        let i = bad_f
            .meta
            .members
            .iter()
            .position(|m| m.rel_path == path)
            .unwrap_or_else(|| panic!("no member {path}"));
        b.members[i].clone()
    };
    assert_eq!(role_of("bugreport/system_log.log").role, Role::Event);
    assert_eq!(
        role_of("lshal-debug/android.hardware.wifi@1.5::IWifi_default.txt").role,
        Role::Snapshot
    );
    assert_eq!(
        role_of("FS/vendor/etc/vintf/manifest/android.hardware.wifi.xml").role,
        Role::Snapshot
    );
    let anr = role_of("FS/data/anr/anr_2026-03-01-10-00-00-000");
    assert_eq!((anr.role, anr.kind), (Role::Event, "anr"));
    assert!(anr.time_ms.is_some());

    // JSON: device facts are serialized, internals are not; old JSON reads.
    let js = serde_json::to_string(&an.bad().meta).unwrap();
    assert!(js.contains("\"chip_vendor\":\"qualcomm\""), "{js}");
    assert!(!js.contains("captured_ms"));
    let old: logveer_core::models::FileIndexMeta = serde_json::from_str(
        r#"{"path":"x","size_bytes":1,"total_entries":1,"total_raw_lines":1,
            "start_timestamp_ms":null,"end_timestamp_ms":null}"#,
    )
    .unwrap();
    assert!(old.bugreport.is_none());
}

#[test]
fn recent_crash_outranks_snapshots_and_old_anr() {
    let dir = tempfile::tempdir().unwrap();
    let (good, bad) = make_pair(dir.path());
    let an = open(&good, &bad);
    let d = an.diff(&DiffConfig::default());
    let bad_f = an.bad();

    let rank_where = |pred: &dyn Fn(&str, &str) -> bool| {
        d.items.iter().position(|it| {
            it.template
                .first_bad_entry
                .is_some_and(|e| pred(member_of(bad_f, e), &bugreport::entry_text(bad_f, e)))
        })
    };
    // The app crash minutes before the capture: on the good phone a
    // different app crashed too (same template), so counts are not compared.
    let crash =
        rank_where(&|m, t| m == "bugreport/system_log.log" && t.contains("FATAL EXCEPTION"))
            .expect("crash ranked");
    assert!(crash < 3, "crash at rank {crash}");
    let it = &d.items[crash];
    assert_ne!(it.category, DiffCategory::Normal);
    // Its reported occurrence is the recent one (16:35), not the 14:xx one
    // the good phone also had.
    let e = it.template.first_bad_entry.unwrap();
    assert!(bugreport::entry_text(bad_f, e).contains("16:35:21"));

    for (what, member) in [
        ("lshal", "lshal-debug/"),
        ("old ANR", "FS/data/anr/"),
        ("vintf", "FS/vendor/etc/vintf/"),
    ] {
        if let Some(r) = rank_where(&|m, _| m.starts_with(member)) {
            assert!(r > crash, "{what} at rank {r}, crash at {crash}");
        }
    }
    // State snapshots are kept (only in the bad device), far down.
    let lshal = rank_where(&|m, _| m.starts_with("lshal-debug/")).expect("lshal kept");
    assert!(d.items[lshal].severity_score < d.items[crash].severity_score / 3.0);
}

#[test]
fn unsplit_main_text_gets_sections_and_line_numbers_stay() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir
        .path()
        .join("bugreport-lancelot-2026-10-06-09-11-08.txt");
    let bad = dir.path().join("dumpstate-2026-03-31-16-39-37.txt");
    std::fs::write(&good, main_text(&MTK, false)).unwrap();
    let text = main_text(&QCOM, true);
    std::fs::write(&bad, &text).unwrap();
    let an = open(&good, &bad);
    let f = an.bad();
    let info = f
        .meta
        .bugreport
        .as_deref()
        .expect("single bugreport text detected");
    assert!(!info.sections.is_empty());
    assert_eq!(info.captured_at.as_deref(), Some("2026-03-31 16:39:37"));
    assert_eq!(info.chip_vendor.as_deref(), Some("qualcomm"));
    // Line numbers are the file's own.
    assert_eq!(f.meta.total_raw_lines, text.lines().count());
    let line_of = |needle: &str| text.lines().position(|l| l.contains(needle)).unwrap() + 1;
    let dump = line_of("mServiceState7:");
    let log = line_of("cart is null");
    let header = line_of("Build fingerprint:");
    assert_eq!(info.part_at(f, dump).0, Role::Snapshot);
    assert_eq!(info.part_at(f, header).0, Role::Snapshot);
    assert_eq!(info.part_at(f, log).0, Role::Event);
    let w = bugreport::Weigher::new(f).unwrap();
    let entry_at = |line: usize| {
        f.entry_raw_line_no
            .partition_point(|&l| (l as usize) <= line)
            - 1
    };
    assert!(
        w.entry_weight(entry_at(log)) > 1.0,
        "recent event is weighted up"
    );
    // Entry 0 starts in the dumpstate header: state, not an event.
    assert!(w.entry_weight(0) < 0.2, "header is a snapshot");
}

#[test]
fn plain_logs_are_not_bugreports() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.log");
    let b = dir.path().join("b.log");
    std::fs::write(&a, "03-31 16:35:21.987 1 1 I Tag: hello\n").unwrap();
    std::fs::write(&b, "03-31 16:35:21.987 1 1 E Tag: FATAL EXCEPTION: main\n").unwrap();
    let an = open(&a, &b);
    assert!(an.bad().meta.bugreport.is_none());
    assert!(an.good()[0].meta.bugreport.is_none());
}
