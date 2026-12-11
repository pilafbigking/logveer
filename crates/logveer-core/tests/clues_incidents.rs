//! Incidents in clue packs: synthetic whole-device logcat (bugreport style,
//! `uid pid tid L tag:` after the time) with crashes of several processes.

use logveer_core::analysis::{Analysis, AnalysisOptions, Input};
use logveer_core::clues::{self, ClueOptions, ClueReason};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::hint::ProblemHint;
use logveer_core::incidents::{IncidentKind, TargetSource};
use std::fmt::Write as _;

struct Log {
    s: String,
    t: u32,
}

impl Log {
    fn new() -> Self {
        Self {
            s: String::new(),
            t: 0,
        }
    }
    /// One line, 50 ms after the previous one.
    fn l(&mut self, uid: &str, pid: u32, lv: char, tag: &str, msg: &str) {
        self.t += 50;
        let ms = self.t;
        let _ = writeln!(
            self.s,
            "11-27 03:{:02}:{:02}.{:03} {uid:>5} {pid:5} {pid:5} {lv} {tag:<8}: {msg}",
            ms / 60_000 % 60,
            ms / 1000 % 60,
            ms % 1000
        );
    }
    fn routine(&mut self, n: usize, seed: usize) {
        for i in 0..n {
            let k = i + seed;
            match k % 5 {
                0 => self.l(
                    "1000",
                    1500,
                    'I',
                    "ActivityManager",
                    &format!("Background start not allowed: service {k}"),
                ),
                1 => self.l(
                    "root",
                    0,
                    'I',
                    "healthd",
                    &format!("battery l={} v=4022 t=38.0", 50 + k % 7),
                ),
                2 => self.l(
                    "10100",
                    3000,
                    'D',
                    "Launcher",
                    &format!("onResume page {}", k % 3),
                ),
                3 => self.l(
                    "1000",
                    1500,
                    'D',
                    "ConnectivityService",
                    "NetReassign [no changes]",
                ),
                _ => self.l(
                    "10200",
                    4000,
                    'I',
                    "chatty",
                    &format!("uid=10200 identical {} lines", k % 4),
                ),
            }
        }
    }
    fn java_crash(
        &mut self,
        uid: &str,
        pid: u32,
        pkg: &str,
        exc: &str,
        frames: usize,
        cause_at: usize,
    ) {
        self.l(uid, pid, 'E', "AndroidRuntime", "FATAL EXCEPTION: main");
        self.l(
            uid,
            pid,
            'E',
            "AndroidRuntime",
            &format!("Process: {pkg}, PID: {pid}"),
        );
        self.l(uid, pid, 'E', "AndroidRuntime", exc);
        for i in 0..frames {
            if i == cause_at {
                self.l(uid, pid, 'E', "AndroidRuntime", "Caused by: android.os.TransactionTooLargeException: data parcel size 1101800 bytes");
                self.l(
                    uid,
                    pid,
                    'E',
                    "AndroidRuntime",
                    "\tat android.os.BinderProxy.transactNative(Native Method)",
                );
            }
            let f = if i == 7 {
                format!(
                    "\tat {pkg}.ui.PlaylistFragment.share(PlaylistFragment.kt:{})",
                    40 + i
                )
            } else {
                format!(
                    "\tat android.app.Instrumentation.execStartActivity{i}(Instrumentation.java:{})",
                    2000 + i
                )
            };
            self.l(uid, pid, 'E', "AndroidRuntime", &f);
        }
    }
    fn native_crash(&mut self, uid: &str, pid: u32, pkg: &str, short: &str, abort: &str) {
        self.l(uid, pid, 'F', "libc", &format!("Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid {pid} (RenderThread), pid {pid} ({short})"));
        self.l(
            "1058",
            740,
            'I',
            "tombstoned",
            &format!("received crash request for pid {pid}"),
        );
        let d = pid + 7;
        self.l(
            uid,
            d,
            'F',
            "DEBUG",
            "*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***",
        );
        self.l(
            uid,
            d,
            'F',
            "DEBUG",
            "Build fingerprint: 'acme/phone/phone:14/AP2A/1:user/release-keys'",
        );
        self.l(
            uid,
            d,
            'F',
            "DEBUG",
            &format!("pid: {pid}, tid: {pid}, name: RenderThread  >>> {pkg} <<<"),
        );
        self.l(
            uid,
            d,
            'F',
            "DEBUG",
            "signal 6 (SIGABRT), code -1 (SI_QUEUE), fault addr --------",
        );
        self.l(uid, d, 'F', "DEBUG", &format!("Abort message: '{abort}'"));
        self.l(
            uid,
            d,
            'F',
            "DEBUG",
            "    x0  0000000000000000  x1  000000000000205f  x2  0000000000000006",
        );
        self.l(uid, d, 'F', "DEBUG", "backtrace:");
        for k in 0..6 {
            self.l(
                uid,
                d,
                'F',
                "DEBUG",
                &format!("      #{k:02} pc 00000000000{k}9abc  /system/lib64/libc.so (abort+{k})"),
            );
        }
        self.l(uid, d, 'F', "DEBUG", &format!("      #06 pc 0000000000012345  /data/app/~~x/{pkg}-1/lib/arm64/libapp.so (render+8)"));
    }
}

fn input(name: &str, s: &str) -> Input {
    Input::Bytes {
        name: name.into(),
        bytes: s.as_bytes().to_vec(),
    }
}

/// Good: routine only. Bad: an old crash of another app, a native crash of
/// a third app, the target app's crash (with a binder error just before),
/// then a newer crash of another app.
fn logs() -> (String, String) {
    let mut g = Log::new();
    g.routine(600, 0);
    let mut b = Log::new();
    b.routine(100, 0);
    b.java_crash(
        "10300",
        5100,
        "com.other.news",
        "java.lang.IllegalStateException: feed not ready",
        6,
        99,
    );
    b.routine(100, 100);
    b.native_crash(
        "10400",
        6100,
        "org.game.engine",
        "game.engine",
        "GL context lost",
    );
    b.routine(100, 200);
    b.l(
        "root",
        0,
        'E',
        "binder_alloc",
        "2425: binder_alloc_buf size 1101816 failed, no address space",
    );
    b.l(
        "root",
        0,
        'I',
        "binder",
        "7300:7300 transaction failed 29201/-28, size 1101800-16 line 3283",
    );
    b.routine(3, 300);
    b.java_crash(
        "10189",
        7300,
        "org.music.player",
        "java.lang.RuntimeException: Failure from system",
        30,
        20,
    );
    b.routine(120, 400);
    b.java_crash(
        "10500",
        8100,
        "com.other.chat",
        "java.lang.NullPointerException: x is null",
        6,
        99,
    );
    b.routine(80, 600);
    (g.s, b.s)
}

fn pack(g: &str, b: &str, opts: ClueOptions) -> clues::CluePack {
    let an = Analysis::open(
        vec![input("good.log", g)],
        input("bad.log", b),
        &AnalysisOptions::default(),
    )
    .unwrap();
    let d = an.diff(&DiffConfig {
        hint: opts.hint.clone(),
        ..DiffConfig::default()
    });
    clues::build(&an, &d, &opts).unwrap()
}

fn line_of(b: &str, needle: &str) -> usize {
    b.lines().position(|l| l.contains(needle)).unwrap() + 1
}

#[test]
fn target_app_from_description_comes_first() {
    let (g, b) = logs();
    let p = pack(
        &g,
        &b,
        ClueOptions {
            hint: Some(ProblemHint {
                description: "org.music.player crashes when sharing a large playlist".into(),
                ..ProblemHint::default()
            }),
            ..ClueOptions::default()
        },
    );
    let t = p.target_app.as_ref().expect("target");
    assert_eq!(t.package, "org.music.player");
    assert_eq!(t.source, TargetSource::Description);
    let r = &p.regions[0];
    let inc = r.incident.as_ref().expect("incident region first");
    assert_eq!(inc.kind, IncidentKind::JavaCrash);
    assert!(inc.target);
    assert!(
        r.reasons
            .iter()
            .any(|x| matches!(x, ClueReason::Incident { target: true, .. }))
    );
    let shown: Vec<&str> = r.bad_excerpt.iter().map(|l| l.text.as_str()).collect();
    let has = |s: &str| shown.iter().any(|l| l.contains(s));
    assert!(has("Process: org.music.player"), "{}", p.markdown);
    assert!(has("Failure from system"));
    assert!(has("Caused by: android.os.TransactionTooLargeException"));
    assert!(
        has("org.music.player.ui.PlaylistFragment.share"),
        "{}",
        p.markdown
    );
    // The binder error just before the crash is part of the clue.
    assert!(
        has("binder_alloc_buf size 1101816 failed"),
        "{}",
        p.markdown
    );
    // Other apps' crashes are listed, not shown as regions.
    assert!(
        p.regions
            .iter()
            .filter_map(|r| r.incident.as_ref())
            .all(|i| i.target || i.kind == IncidentKind::SystemRestart)
    );
    assert!(p.markdown.contains("Target app: `org.music.player`"));
    assert!(p.markdown.contains("com.other.chat"), "{}", p.markdown);
    assert!(p.markdown_bytes <= 4096);
    let fl = line_of(&b, "Process: org.music.player");
    assert!(r.shown_ranges.iter().any(|&(s, e)| s <= fl && fl <= e));
}

#[test]
fn small_budget_keeps_cause_and_own_frames() {
    let (g, b) = logs();
    let p = pack(
        &g,
        &b,
        ClueOptions {
            app: Some("org.music.player".into()),
            budget_bytes: 1500,
            ..ClueOptions::default()
        },
    );
    assert!(p.markdown_bytes <= 1500, "{}", p.markdown);
    assert_eq!(p.target_app.as_ref().unwrap().source, TargetSource::Given);
    let r = &p.regions[0];
    assert!(r.incident.as_ref().is_some_and(|i| i.target));
    let text = r
        .bad_excerpt
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("Caused by: android.os.TransactionTooLargeException"),
        "{text}"
    );
    assert!(
        text.contains("org.music.player.ui.PlaylistFragment"),
        "{text}"
    );
    // Most generic frames are gone.
    assert!(!text.contains("execStartActivity25"), "{text}");
}

#[test]
fn latest_crash_guesses_the_target_and_native_records_merge() {
    let (g, b) = logs();
    // No hint: the latest crash's app is the target.
    let p = pack(&g, &b, ClueOptions::default());
    let t = p.target_app.as_ref().unwrap();
    assert_eq!(t.package, "com.other.chat");
    assert_eq!(t.source, TargetSource::LatestCrash);
    // The native crash is one incident with the full package from the
    // tombstone header.
    let n = p
        .incidents
        .iter()
        .find(|i| i.kind == IncidentKind::NativeCrash)
        .expect("native");
    assert_eq!(n.process.as_deref(), Some("org.game.engine"));
    assert!(n.headline.contains("Fatal signal 6"));

    // Named explicitly, the native crash shows its abort message and frames.
    let p = pack(
        &g,
        &b,
        ClueOptions {
            app: Some("org.game.engine".into()),
            ..ClueOptions::default()
        },
    );
    let r = &p.regions[0];
    let inc = r.incident.as_ref().unwrap();
    assert_eq!(inc.kind, IncidentKind::NativeCrash);
    let text = r
        .bad_excerpt
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains(">>> org.game.engine <<<"), "{text}");
    assert!(text.contains("Abort message: 'GL context lost'"), "{text}");
    assert!(text.contains("#00 pc"), "{text}");
    assert!(text.contains("libapp.so"), "{text}");
    // Registers are left out.
    assert!(!text.contains("x0  0000"), "{text}");
}

#[test]
fn system_restart_keeps_a_slot() {
    let (g, _) = logs();
    let mut b = Log::new();
    b.routine(200, 0);
    b.java_crash(
        "10189",
        7300,
        "org.music.player",
        "java.lang.RuntimeException: Failure from system",
        8,
        99,
    );
    b.routine(50, 300);
    b.l(
        "1000",
        1500,
        'E',
        "Watchdog",
        "*** WATCHDOG KILLING SYSTEM PROCESS: Blocked in handler on main thread",
    );
    for (k, app) in ["com.a.one", "com.b.two", "com.c.three"].iter().enumerate() {
        let pid = 9000 + k as u32;
        b.l("10100", pid, 'E', "AndroidRuntime", "FATAL EXCEPTION: main");
        b.l(
            "10100",
            pid,
            'E',
            "AndroidRuntime",
            &format!("Process: {app}, PID: {pid}"),
        );
        b.l(
            "10100",
            pid,
            'E',
            "AndroidRuntime",
            "DeadSystemException: The system died; earlier logs will point to the root cause",
        );
    }
    b.routine(100, 500);
    let p = pack(
        &g,
        &b.s,
        ClueOptions {
            app: Some("org.music.player".into()),
            ..ClueOptions::default()
        },
    );
    let kinds: Vec<IncidentKind> = p
        .regions
        .iter()
        .filter_map(|r| r.incident.as_ref().map(|i| i.kind))
        .collect();
    assert!(kinds.contains(&IncidentKind::SystemRestart), "{kinds:?}");
    assert!(kinds.contains(&IncidentKind::JavaCrash), "{kinds:?}");
    let sr = p
        .incidents
        .iter()
        .find(|i| i.kind == IncidentKind::SystemRestart)
        .unwrap();
    assert!(sr.headline.contains("WATCHDOG"), "{}", sr.headline);
    assert_eq!(sr.affected.len(), 3, "{sr:?}");
    // DeadSystemException crashes are not app crashes of their own.
    assert!(!p.incidents.iter().any(|i| i.kind == IncidentKind::JavaCrash
        && i.process.as_deref() == Some("com.a.one")));
}

#[test]
fn plain_logs_have_no_incidents() {
    let mut g = String::new();
    let mut b = String::new();
    for i in 0..300 {
        let _ = writeln!(
            g,
            "2025-01-01 10:00:{:02}.000 INFO [svc] step {i} ok",
            i % 60
        );
        let _ = writeln!(
            b,
            "2025-01-01 10:00:{:02}.000 INFO [svc] step {i} ok",
            i % 60
        );
    }
    b.push_str("2025-01-01 10:05:00.000 ERROR [svc] upstream timed out\n");
    let p = pack(&g, &b, ClueOptions::default());
    assert!(p.incidents.is_empty());
    assert!(p.target_app.is_none());
    assert!(p.regions.iter().all(|r| r.incident.is_none()));
    assert!(!p.markdown.contains("Target app"));
}

/// Bad: a crash of a shared Google process, then the app named in the
/// description loses its window and is killed by a package stop (no crash
/// record of its own).
fn killed_app_logs() -> (String, String) {
    let mut g = Log::new();
    g.routine(400, 0);
    let mut b = Log::new();
    b.routine(150, 0);
    b.l(
        "1000",
        1500,
        'I',
        "ActivityManager",
        "Start proc 9100:org.fit.trainer/u0a200 for pre-top-activity {org.fit.trainer/org.fit.trainer.Main}",
    );
    b.routine(60, 150);
    b.java_crash(
        "10165",
        5200,
        "com.google.process.gapps",
        "java.lang.SecurityException: not allowed",
        6,
        99,
    );
    b.routine(60, 250);
    b.l(
        "1000",
        1500,
        'I',
        "WindowManager",
        "WIN DEATH: Window{7e934d u0 org.fit.trainer/org.fit.trainer.Main}",
    );
    b.l(
        "1000",
        1500,
        'I',
        "ActivityManager",
        "Killing 9100:org.fit.trainer/u0a200 (adj 0): stop com.google.android.webview due to installPackageLI",
    );
    b.l(
        "1000",
        1500,
        'I',
        "ActivityManager",
        "Killing 9200:com.other.cache/u0a210 (adj 900): empty #17",
    );
    b.routine(80, 400);
    (g.s, b.s)
}

#[test]
fn described_package_beats_shared_process_and_kills_count() {
    let (g, b) = killed_app_logs();
    let p = pack(
        &g,
        &b,
        ClueOptions {
            hint: Some(ProblemHint {
                description: "Crash Report during a session (process: org.fit.trainer)".into(),
                ..ProblemHint::default()
            }),
            ..ClueOptions::default()
        },
    );
    let t = p.target_app.as_ref().expect("target");
    assert_eq!(t.package, "org.fit.trainer");
    assert_eq!(t.source, TargetSource::Description);
    let died: Vec<_> = p
        .incidents
        .iter()
        .filter(|i| i.kind == IncidentKind::ProcessDied)
        .collect();
    assert!(!died.is_empty(), "{:?}", p.incidents);
    assert!(
        died.iter()
            .all(|i| i.target && i.process.as_deref() == Some("org.fit.trainer")),
        "{:?}",
        died
    );
    let kill = line_of(&b, "Killing 9100:org.fit.trainer");
    let win = line_of(&b, "WIN DEATH: Window{7e934d");
    assert!(
        p.regions.iter().any(|r| r
            .shown_ranges
            .iter()
            .any(|&(s, e)| (s <= kill && kill <= e) || (s <= win && win <= e))),
        "{}",
        p.markdown
    );
}

#[test]
fn shared_process_crash_is_not_guessed_as_target() {
    let (g, b) = killed_app_logs();
    let p = pack(&g, &b, ClueOptions::default());
    assert_ne!(
        p.target_app.as_ref().map(|t| t.package.as_str()),
        Some("com.google.process.gapps")
    );
}

#[test]
fn anr_trace_subject_is_an_anr() {
    let mut g = Log::new();
    g.routine(300, 0);
    let mut b = Log::new();
    b.routine(200, 0);
    let mut bad = b.s.clone();
    bad.push_str("----- dumping ANR trace -----\n");
    bad.push_str(
        "Subject: Input dispatching timed out (a0f71a3 com.note.app/com.note.app.MainActivity is not responding. Waited 5001ms for MotionEvent).\n",
    );
    bad.push_str("RssHwmKb: 3059476\nRssKb: 2426500\n");
    let p = pack(&g.s, &bad, ClueOptions::default());
    let anr = p
        .incidents
        .iter()
        .find(|i| i.kind == IncidentKind::Anr)
        .unwrap_or_else(|| panic!("{:?}", p.incidents));
    assert_eq!(anr.process.as_deref(), Some("com.note.app"));
    assert_eq!(anr.start_line, line_of(&bad, "Subject: Input dispatching"));
}
