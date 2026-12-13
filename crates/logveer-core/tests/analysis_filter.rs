//! Process / tag filter: whole-device logcat where another process is noisy.

use logveer_core::analysis::{Analysis, AnalysisOptions, EntryFilter, FileRef, Input};
use logveer_core::diff_engine::DiffConfig;
use logveer_core::models::DiffCategory;

const WORDS: [&str; 6] = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"];

/// One run: system starts the app (pid `app`), the app logs a few steps
/// (an error when `fail`), a noise process logs words unique to `run`.
fn run(run: usize, app: u32, fail: bool) -> Vec<u8> {
    let mut s = String::new();
    let mut t = 0;
    let mut line = |pid: u32, tag: &str, msg: &str| {
        t += 7;
        s.push_str(&format!(
            "12-05 10:00:{:02}.{:03}  {pid:5}  {pid:5} I {tag}: {msg}\n",
            t / 1000,
            t % 1000
        ));
    };
    line(
        1000,
        "ActivityManager",
        &format!("Start proc {app}:com.example.app/u0a1 for activity"),
    );
    line(
        1000,
        "ActivityManager",
        &format!(
            "Start proc {}:com.example.app:sandboxed_process0/u0i1 for service",
            app + 1
        ),
    );
    for i in 0..30 {
        line(app, "AppNet", &format!("step {i} request sent"));
        line(app + 1, "AppRender", &format!("frame {i} drawn"));
        if fail && i == 20 {
            line(app, "AppNet", "load failed: ERR_INTERNET_DISCONNECTED");
            line(app, "AppNet", "  at net.Loader.fetch(Loader.java:42)");
        }
        // Unrelated background process: different words every run.
        line(
            777,
            "Background",
            &format!("{w} cache {w} rebuilt", w = WORDS[run]),
        );
    }
    s.into_bytes()
}

fn open(filter: EntryFilter) -> Analysis {
    let good = (0..3)
        .map(|r| Input::Bytes {
            name: format!("good{r}"),
            bytes: run(r, 2000 + 100 * r as u32, false),
        })
        .collect();
    let bad = Input::Bytes {
        name: "bad".into(),
        bytes: run(5, 3000, true),
    };
    let opts = AnalysisOptions {
        filter,
        ..AnalysisOptions::default()
    };
    Analysis::open(good, bad, &opts).unwrap()
}

#[test]
fn unfiltered_noise_competes_with_the_fault() {
    let a = open(EntryFilter::default());
    assert!(a.filter_stats().is_empty());
    let s = a.diff(&DiffConfig::default());
    assert!(
        s.items.len() > 1,
        "background noise should show up unfiltered"
    );
}

#[test]
fn app_filter_keeps_each_runs_own_pids_and_original_lines() {
    let a = open(EntryFilter {
        apps: vec!["com.example.app".into()],
        ..Default::default()
    });
    let st = a.filter_stats();
    assert_eq!(st.len(), 4);
    assert_eq!(st[0].pids, vec![2000, 2001]);
    assert_eq!(st[3].pids, vec![3000, 3001]);
    // 2 system `Start proc` lines naming the app + 30 + 30 steps + 1 error
    // (with its stack line)
    assert_eq!(st[3].kept_entries, 63);
    let s = a.diff(&DiffConfig::default());
    assert_eq!(
        s.items.len(),
        1,
        "{:?}",
        s.items
            .iter()
            .map(|i| &i.template.pattern)
            .collect::<Vec<_>>()
    );
    let it = &s.items[0];
    assert_eq!(it.category, DiffCategory::OnlyInBad);
    assert!(it.template.pattern.contains("ERR_INTERNET_DISCONNECTED"));
    // Line numbers refer to the unfiltered file: 2 start lines, 20 steps of
    // 3 lines, then the step's request and frame lines.
    let e = it.template.first_bad_entry.unwrap();
    assert_eq!(a.bad().entry_raw_line_no[e], 2 + 20 * 3 + 3);
    assert_eq!(s.first_divergence_bad_entry, Some(e));
    // Lines map back too: entry lookup by original line number.
    assert_eq!(a.entry_at_line(FileRef::Bad, 65).unwrap(), e);
    let page = a.lines_page(FileRef::Bad, e, 1, None).unwrap();
    assert!(
        page[0].text.contains("Loader.java:42"),
        "stack line stays with its entry"
    );
}

#[test]
fn tag_and_pid_filters() {
    let a = open(EntryFilter {
        tags: vec!["AppNet".into()],
        ..Default::default()
    });
    assert_eq!(a.filter_stats()[3].kept_entries, 31);
    assert_eq!(a.diff(&DiffConfig::default()).items.len(), 1);
    let a = open(EntryFilter {
        pids: vec![777],
        ..Default::default()
    });
    assert_eq!(a.filter_stats()[0].kept_entries, 30);
}

#[test]
fn unknown_app_is_an_error() {
    let good = vec![Input::Bytes {
        name: "g".into(),
        bytes: run(0, 2000, false),
    }];
    let bad = Input::Bytes {
        name: "b".into(),
        bytes: run(1, 2100, true),
    };
    let opts = AnalysisOptions {
        filter: EntryFilter {
            apps: vec!["com.other".into()],
            ..Default::default()
        },
        ..AnalysisOptions::default()
    };
    let e = Analysis::open(good, bad, &opts).err().unwrap().to_string();
    assert!(e.contains("Start proc"), "{e}");
}

fn logcat(lines: &[(u32, &str, &str)]) -> Vec<u8> {
    lines
        .iter()
        .enumerate()
        .map(|(i, (pid, tag, msg))| {
            format!("12-05 10:00:00.{i:03}  {pid:5}  {pid:5} I {tag}: {msg}\n")
        })
        .collect::<String>()
        .into_bytes()
}

#[test]
fn auto_app_picks_the_app_launched_in_every_run() {
    let a = open(EntryFilter {
        apps: vec!["auto".into()],
        ..Default::default()
    });
    assert_eq!(a.guessed_app(), Some("com.example.app"));
    assert_eq!(a.diff(&DiffConfig::default()).items.len(), 1);
    // Unfiltered: the same app is offered as a hint.
    let u = open(EntryFilter::default());
    assert_eq!(u.suggest_app().unwrap().as_deref(), Some("com.example.app"));
    assert_eq!(u.guessed_app(), None);
}

#[test]
fn auto_app_prefers_foreground_and_needs_every_file() {
    let run = |main: u32, extra: Option<&str>| {
        let mut l = vec![
            (
                1000,
                "ActivityManager",
                "Start proc 900:com.vendor.sync/u0a9 for service".to_owned(),
            ),
            (
                1000,
                "ActivityManager",
                format!("Start proc {main}:com.example.app/u0a1 for activity"),
            ),
            (
                1000,
                "ActivityTaskManager",
                "START u0 {act=android.intent.action.VIEW cmp=com.example.app/.Main} result code=0"
                    .to_owned(),
            ),
            (
                1000,
                "ActivityTaskManager",
                "Displayed com.example.app/.Main for user 0: +312ms".to_owned(),
            ),
            (main, "App", "hello".to_owned()),
        ];
        if let Some(x) = extra {
            l.push((
                1000,
                "ActivityManager",
                format!("Start proc 950:{x}/u0a5 for broadcast"),
            ));
        }
        let l: Vec<(u32, &str, &str)> = l.iter().map(|(p, t, m)| (*p, *t, m.as_str())).collect();
        logcat(&l)
    };
    // com.vendor.sync is started in every file too, but never shown.
    let good = vec![
        Input::Bytes {
            name: "g0".into(),
            bytes: run(2000, Some("com.once")),
        },
        Input::Bytes {
            name: "g1".into(),
            bytes: run(2100, None),
        },
    ];
    let bad = Input::Bytes {
        name: "b".into(),
        bytes: run(2200, None),
    };
    let opts = AnalysisOptions {
        filter: EntryFilter {
            apps: vec!["auto".into()],
            ..Default::default()
        },
        ..AnalysisOptions::default()
    };
    let a = Analysis::open(good, bad, &opts).unwrap();
    assert_eq!(a.guessed_app(), Some("com.example.app"));
    assert_eq!(a.filter_stats()[2].pids, vec![2200]);

    // No app started in every file: auto is an error, no hint.
    let only = |pid: u32, app: &str| {
        let m = format!("Start proc {pid}:{app}/u0a1 for activity");
        logcat(&[(1000, "ActivityManager", m.as_str()), (pid, "App", "hi")])
    };
    let mk = || {
        (
            vec![Input::Bytes {
                name: "g".into(),
                bytes: only(10, "com.a"),
            }],
            Input::Bytes {
                name: "b".into(),
                bytes: only(11, "com.b"),
            },
        )
    };
    let (g, b) = mk();
    let e = Analysis::open(g, b, &opts).err().unwrap().to_string();
    assert!(e.contains("auto"), "{e}");
    let (g, b) = mk();
    let u = Analysis::open(g, b, &AnalysisOptions::default()).unwrap();
    assert_eq!(u.suggest_app().unwrap(), None);
}

/// In a long log a pid is reused: lines with the app's pid before its
/// `Start proc` (an earlier process) or after it died (a later one) are not
/// the app's, while lines up to 2 s before the start are (forked first).
#[test]
fn app_filter_keeps_only_the_apps_own_run_of_a_reused_pid() {
    let at = |sec: u32, pid: u32, tag: &str, msg: &str| {
        format!(
            "12-05 10:{:02}:{:02}.000  {pid:5}  {pid:5} I {tag}: {msg}\n",
            sec / 60,
            sec % 60
        )
    };
    let log = |fail: bool| {
        let mut s = String::new();
        s += &at(0, 4242, "OtherProc", "earlier owner of the pid says hello");
        s += &at(30, 4242, "AppNet", "app forked, logs before Start proc");
        s += &at(
            31,
            1000,
            "ActivityManager",
            "Start proc 4242:com.example.app/u0a1 for activity",
        );
        s += &at(32, 4242, "AppNet", "step one");
        if fail {
            s += &at(33, 4242, "AppNet", "load failed: ERR_TIMED_OUT");
        }
        s += &at(
            34,
            1000,
            "ActivityManager",
            "Process com.example.app (pid 4242) has died: fg TOP",
        );
        s += &at(40, 4242, "LaterProc", "later owner of the pid says hello");
        s.into_bytes()
    };
    let opts = AnalysisOptions {
        filter: EntryFilter {
            apps: vec!["com.example.app".into()],
            ..Default::default()
        },
        ..AnalysisOptions::default()
    };
    let a = Analysis::open(
        vec![Input::Bytes {
            name: "good".into(),
            bytes: log(false),
        }],
        Input::Bytes {
            name: "bad".into(),
            bytes: log(true),
        },
        &opts,
    )
    .unwrap();
    // forked line, Start proc, step one, failure, has died
    assert_eq!(a.filter_stats()[1].kept_entries, 5);
    let s = a.diff(&DiffConfig::default());
    let pats: Vec<_> = s.items.iter().map(|i| &i.template.pattern).collect();
    assert!(pats.iter().any(|p| p.contains("ERR_TIMED_OUT")), "{pats:?}");
    assert!(!pats.iter().any(|p| p.contains("owner")), "{pats:?}");
}
