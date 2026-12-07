use logveer_core::analysis::{Analysis, AnalysisOptions, Input};
use logveer_core::decoder::DecoderRule;
use logveer_core::diff_engine::DiffConfig;
use logveer_core::models::DiffCategory;
use std::path::PathBuf;

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("lv-formats-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn jsonl_key_reordering_zero_fp_and_catches_status_and_drift() {
    let good = "\
{\"ts\":\"2026-12-07T10:00:00Z\",\"service\":\"order\",\"status\":200,\"latency_ms\":15,\"msg\":\"create order ok\"}
{\"ts\":\"2026-12-07T10:00:01Z\",\"service\":\"order\",\"status\":200,\"latency_ms\":18,\"msg\":\"create order ok\"}
{\"ts\":\"2026-12-07T10:00:02Z\",\"service\":\"order\",\"status\":200,\"latency_ms\":16,\"msg\":\"create order ok\"}
{\"ts\":\"2026-12-07T10:00:03Z\",\"service\":\"order\",\"status\":200,\"latency_ms\":17,\"msg\":\"create order ok\"}
";
    let bad = "\
{\"msg\":\"create order ok\",\"latency_ms\":16,\"status\":200,\"service\":\"order\",\"ts\":\"2026-12-07T10:00:00Z\"}
{\"msg\":\"create order ok\",\"latency_ms\":19,\"status\":200,\"service\":\"order\",\"ts\":\"2026-12-07T10:00:01Z\"}
{\"msg\":\"create order ok\",\"latency_ms\":21,\"status\":200,\"service\":\"order\",\"ts\":\"2026-12-07T10:00:02Z\"}
{\"msg\":\"create order ok\",\"latency_ms\":920,\"status\":503,\"service\":\"order\",\"ts\":\"2026-12-07T10:00:03Z\"}
";
    let an = Analysis::open(
        vec![Input::Bytes {
            name: "good.jsonl".into(),
            bytes: good.as_bytes().to_vec(),
        }],
        Input::Bytes {
            name: "bad.jsonl".into(),
            bytes: bad.as_bytes().to_vec(),
        },
        &AnalysisOptions::default(),
    )
    .unwrap();
    assert!(an.bad().entry_timestamps.get(0).is_some());
    assert_eq!(an.bad().entry_modules.get(0), Some("order"));
    let diff = an.diff(&DiffConfig::default());
    assert_eq!(diff.items.len(), 1, "expected only the 503 failure item");
    assert_eq!(diff.items[0].category, DiffCategory::OnlyInBad);
    assert!(diff.items[0].template.pattern.contains("status=503"));
}

#[test]
fn sql_and_xml_logs_cluster_without_false_positives() {
    let good = "\
2026-12-07T10:00:00Z INFO [db] SELECT id FROM items WHERE id IN (1, 2) AND tenant = 'alpha'
2026-12-07T10:00:01Z INFO [db] SELECT id FROM items WHERE id IN (3, 4, 5, 6) AND tenant = 'beta'
2026-12-07T10:00:02Z INFO [soap] <Envelope>
  <Body>
    <Status>OK</Status>
  </Body>
</Envelope>
";
    let bad = "\
2026-12-07T10:00:00Z INFO [db] SELECT id FROM items WHERE id IN (9, 10, 11) AND tenant = 'gamma'
2026-12-07T10:00:01Z INFO [soap] <Envelope>
  <Body>
    <Status>OK</Status>
  </Body>
</Envelope>
2026-12-07T10:00:02Z ERROR [db] SQLSTATE 40001 deadlock detected
";
    let an = Analysis::open(
        vec![Input::Bytes {
            name: "good.log".into(),
            bytes: good.as_bytes().to_vec(),
        }],
        Input::Bytes {
            name: "bad.log".into(),
            bytes: bad.as_bytes().to_vec(),
        },
        &AnalysisOptions::default(),
    )
    .unwrap();
    let diff = an.diff(&DiffConfig::default());
    assert_eq!(diff.items.len(), 1);
    assert_eq!(diff.items[0].category, DiffCategory::OnlyInBad);
    assert!(diff.items[0].template.pattern.contains("deadlock"));
}

#[test]
fn external_decoder_hook_decodes_custom_binary_files_end_to_end() {
    let dir = tmp_dir("decoder");
    let good = dir.join("good.mybin");
    let bad = dir.join("bad.mybin");
    std::fs::write(&good, "2026-12-07T10:00:00Z INFO [eth0] link up\n").unwrap();
    std::fs::write(
        &bad,
        "2026-12-07T10:00:00Z INFO [eth0] link up\n2026-12-07T10:00:01Z ERROR [eth0] tx timeout\n",
    )
    .unwrap();

    #[cfg(unix)]
    let cmd = "cat {input}".to_owned();
    #[cfg(windows)]
    let cmd = "type {input}".to_owned();

    let opts = AnalysisOptions {
        decoders: vec![DecoderRule {
            name: "mybin".into(),
            extensions: vec![".mybin".into()],
            command: cmd,
            enabled: true,
            timeout_secs: 15,
        }],
        ..AnalysisOptions::default()
    };
    let an = Analysis::open(vec![Input::Path(good)], Input::Path(bad), &opts).unwrap();
    assert_eq!(an.bad().meta.container_kind, "decoder:mybin");
    let diff = an.diff(&DiffConfig::default());
    assert_eq!(diff.items.len(), 1);
    assert!(diff.items[0].template.pattern.contains("tx timeout"));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn low_memory_mode_matches_default_diff_and_segments() {
    let mut good = String::new();
    let mut bad = String::new();
    for i in 0..120 {
        good.push_str(&format!(
            "2026-12-07T10:00:00Z INFO [worker] tick seq={i}\n"
        ));
        bad.push_str(&format!(
            "2026-12-07T10:00:00Z INFO [worker] tick seq={i}\n"
        ));
        if i == 80 {
            bad.push_str("2026-12-07T10:00:01Z ERROR [worker] panic: out of buffer\n");
        }
    }
    let an_norm = Analysis::open(
        vec![Input::Bytes {
            name: "g.log".into(),
            bytes: good.as_bytes().to_vec(),
        }],
        Input::Bytes {
            name: "b.log".into(),
            bytes: bad.as_bytes().to_vec(),
        },
        &AnalysisOptions::default(),
    )
    .unwrap();

    let mut low_opts = AnalysisOptions::default();
    low_opts.index.low_memory = true;
    let an_low = Analysis::open(
        vec![Input::Bytes {
            name: "g.log".into(),
            bytes: good.into_bytes(),
        }],
        Input::Bytes {
            name: "b.log".into(),
            bytes: bad.into_bytes(),
        },
        &low_opts,
    )
    .unwrap();

    let d_norm = an_norm.diff(&DiffConfig::default());
    let d_low = an_low.diff(&DiffConfig::default());
    assert_eq!(d_norm.items.len(), d_low.items.len());
    assert_eq!(
        d_norm.first_divergence_bad_entry,
        d_low.first_divergence_bad_entry
    );
    let sim = an_low
        .find_similar(logveer_core::analysis::FileRef::Bad, (78, 83), 3, false)
        .unwrap();
    assert!(!sim.is_empty());
}
