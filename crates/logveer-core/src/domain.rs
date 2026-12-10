//! Domain packs: what a user tells Logveer about *where* the logs come from.
//!
//! Picking a domain changes only the ranking of differences: lines carrying
//! that field's well-known failure signals move up, its routine chatter
//! (progress, health checks, periodic metrics) moves down. Indexing, the
//! categories and the first divergence are untouched, so a wrong pick can
//! reorder the list but never hides a difference.
//!
//! `Domain::detect` guesses a domain from the bad file's templates; callers
//! show it as a suggestion and never apply it on their own.

/// Fields a user can pick. `General` = no domain knowledge (the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    General,
    Android,
    Modem,
    Backend,
    Data,
    K8s,
    Network,
    Linux,
    Embedded,
    Ci,
}

impl Domain {
    pub const ALL: [Domain; 10] = [
        Domain::General,
        Domain::Android,
        Domain::Modem,
        Domain::Backend,
        Domain::Data,
        Domain::K8s,
        Domain::Network,
        Domain::Linux,
        Domain::Embedded,
        Domain::Ci,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Domain::General => "general",
            Domain::Android => "android",
            Domain::Modem => "modem",
            Domain::Backend => "backend",
            Domain::Data => "data",
            Domain::K8s => "k8s",
            Domain::Network => "network",
            Domain::Linux => "linux",
            Domain::Embedded => "embedded",
            Domain::Ci => "ci",
        }
    }

    /// Parse an id (case-insensitive); a few aliases are accepted.
    pub fn from_id(s: &str) -> Option<Domain> {
        let s = s.trim().to_ascii_lowercase();
        Some(match s.as_str() {
            "general" | "none" | "" => Domain::General,
            "android" | "mobile" => Domain::Android,
            "modem" | "3gpp" | "telecom" | "4g5g" => Domain::Modem,
            "backend" | "server" | "service" => Domain::Backend,
            "data" | "database" | "db" => Domain::Data,
            "k8s" | "kubernetes" | "cloud" => Domain::K8s,
            "network" | "proxy" | "net" => Domain::Network,
            "linux" | "kernel" | "os" => Domain::Linux,
            "embedded" | "iot" => Domain::Embedded,
            "ci" | "build" => Domain::Ci,
            _ => return None,
        })
    }

    fn pack(self) -> &'static Pack {
        match self {
            Domain::General => &GENERAL,
            Domain::Android => &ANDROID,
            Domain::Modem => &MODEM,
            Domain::Backend => &BACKEND,
            Domain::Data => &DATA,
            Domain::K8s => &K8S,
            Domain::Network => &NETWORK,
            Domain::Linux => &LINUX,
            Domain::Embedded => &EMBEDDED,
            Domain::Ci => &CI,
        }
    }

    /// Ranking multiplier for one difference, from its pattern text.
    /// 1.0 = no opinion. Signals win over noise when a line has both.
    pub fn weight(self, pattern: &str) -> f32 {
        let p = self.pack();
        if p.signal.is_empty() && p.noise.is_empty() {
            return 1.0;
        }
        let low = pattern.to_ascii_lowercase();
        if p.signal.iter().any(|w| low.contains(w)) {
            SIGNAL_MUL
        } else if p.noise.iter().any(|w| low.contains(w)) {
            NOISE_MUL
        } else {
            1.0
        }
    }

    /// Guess the field from the bad file's template patterns. Returns the
    /// domain and how many marker templates backed it; `None` when nothing
    /// stands out (fewer than 3 markers, or the runner-up is close).
    pub fn detect<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Option<(Domain, usize)> {
        let mut counts = [0usize; 10];
        for pat in patterns.into_iter().take(20_000) {
            let low = pat.to_ascii_lowercase();
            for (i, d) in Domain::ALL.iter().enumerate() {
                if d.pack().markers.iter().any(|m| low.contains(m)) {
                    counts[i] += 1;
                }
            }
        }
        let mut order: Vec<usize> = (1..10).collect();
        order.sort_by(|&a, &b| counts[b].cmp(&counts[a]));
        let (best, second) = (counts[order[0]], counts[order[1]]);
        (best >= 3 && best > second + second / 2).then(|| (Domain::ALL[order[0]], best))
    }
}

/// Chip / BSP vendor whose own tags and driver lines show in a device log.
/// Used by the diff engine to tell "only in this log because the phones run
/// on different chips" apart from real differences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Platform {
    Mediatek,
    Qualcomm,
    Exynos,
    Unisoc,
}

impl Platform {
    pub(crate) const ALL: [Platform; 4] = [
        Platform::Mediatek,
        Platform::Qualcomm,
        Platform::Exynos,
        Platform::Unisoc,
    ];

    /// Lower-case word prefixes that only this vendor's BSP prints
    /// (`mtk_charger`, `[mtk charger]`, `vendor.qti.hardware...`, `kgsl`).
    fn prefixes(self) -> &'static [&'static str] {
        match self {
            Platform::Mediatek => &[
                "mtk", "mediatek", "ccci", "mt65", "mt66", "mt67", "mt68", "mt69", "mt81", "mt83",
                "mtkcam", "aee", "mdlogger",
            ],
            Platform::Qualcomm => &[
                "qcom", "qti", "qualcomm", "msm", "adreno", "kgsl", "cnss", "wcnss", "qmi",
                "qcrild", "qcril", "qsee", "chre", "camx", "cam_",
            ],
            Platform::Exynos => &["exynos", "slsi", "sec_", "samsung_s"],
            Platform::Unisoc => &["sprd", "unisoc", "spreadtrum"],
        }
    }

    /// Vendor of a tag or line, from its words; `None` when nothing in it is
    /// vendor specific. Words are split on anything but letters, digits and
    /// `_`, so `vendor.qti.hardware` and `[mtk charger]` both match.
    pub(crate) fn of_text(text: &str) -> Option<Platform> {
        if !text.bytes().any(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        for w in text
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| w.len() >= 3)
        {
            let w = w.to_ascii_lowercase();
            for p in Platform::ALL {
                if p.prefixes().iter().any(|pre| {
                    w.starts_with(pre)
                        // Short prefixes that start ordinary words must be the
                        // whole word or `_`/digit-joined (`aee_dumpstate`,
                        // `qmi_fw`), so `aeeration` or `chrome` do not count.
                        && (!matches!(*pre, "aee" | "qmi" | "chre" | "msm")
                            || w.len() == pre.len()
                            || w.as_bytes()[pre.len()] == b'_'
                            || w.as_bytes()[pre.len()].is_ascii_digit())
                }) {
                    return Some(p);
                }
            }
        }
        None
    }
}

/// Tags of platform-neutral layers (Android framework, runtime, native crash
/// reporting, telephony): never treated as vendor noise even when a line
/// mentions a vendor component.
pub(crate) fn is_platform_neutral_tag(tag: &str) -> bool {
    const NEUTRAL: &[&str] = &[
        "activitymanager",
        "activitytaskmanager",
        "androidruntime",
        "libc",
        "debug",
        "crash_dump",
        "crash_dump64",
        "tombstoned",
        "inputdispatcher",
        "windowmanager",
        "packagemanager",
        "system.err",
        "art",
        "zygote",
        "zygote64",
        "rilj",
        "ril",
        "telephony",
        "servicestate",
        "connectivityservice",
        "wifiservice",
        "watchdog",
        "lowmemorykiller",
        "lmkd",
    ];
    let t = tag.trim().to_ascii_lowercase();
    NEUTRAL.contains(&t.as_str())
}

const SIGNAL_MUL: f32 = 1.6;
const NOISE_MUL: f32 = 0.4;

struct Pack {
    /// Lower-case substrings of well-known failure lines in this field.
    signal: &'static [&'static str],
    /// Lower-case substrings of routine lines that differ run to run.
    noise: &'static [&'static str],
    /// Substrings typical of this field's logs at all (for `detect`).
    markers: &'static [&'static str],
}

static GENERAL: Pack = Pack {
    signal: &[],
    noise: &[],
    markers: &[],
};

static ANDROID: Pack = Pack {
    signal: &[
        "fatal exception",
        "androidruntime",
        "anr in",
        "not responding",
        "beginning of crash",
        "abort message",
        "tombstone",
        "sigsegv",
        "sigabrt",
        "has died",
        "am_crash",
        "am_anr",
        "force finishing",
        "lowmemorykiller",
        "lmkd",
        "deadobjectexception",
        "securityexception",
        "caused by:",
        "binder transaction failed",
        "watchdog",
    ],
    noise: &[
        "chatty",
        "identical",
        "gc freed",
        "concurrent copying gc",
        "batterystats",
        "displaypowercontroller",
        "thermal",
        "wifi_rssi",
    ],
    markers: &[
        "activitymanager",
        "androidruntime",
        "dalvikvm",
        "zygote",
        "system_server",
        "packagemanager",
        "windowmanager",
        "choreographer",
        "logcat",
    ],
};

static MODEM: Pack = Pack {
    signal: &[
        "radio link failure",
        "rlf",
        "reestablishment",
        "attach reject",
        "registration reject",
        "service reject",
        "out of service",
        "handover failure",
        "beam failure",
        "rach failure",
        "t310",
        "detach",
        "sctp",
        "ngap",
        "s1ap",
        "pdu session",
        "sip/2.0 4",
        "sip/2.0 5",
        "3gpp:",
    ],
    noise: &[
        "rsrp",
        "rsrq",
        "sinr",
        "cqi",
        "scheduler metrics",
        "total_dl_brate",
        "nof_prbs",
        "cell_metrics",
        "print_timing",
    ],
    markers: &[
        "rrc", "nas", "ngap", "s1ap", "enb", "gnb", "ue ", "pdcp", "rlc", "mac ", "qmi", "ril",
        "modem",
    ],
};

static BACKEND: Pack = Pack {
    signal: &[
        "traceback",
        "caused by",
        "exception",
        "unhandled",
        "uncaught",
        "panic:",
        "goroutine ",
        "nullpointer",
        "status=5",
        " 500 ",
        " 502 ",
        " 503 ",
        " 504 ",
        "econnrefused",
        "econnreset",
        "connection reset",
        "deadline exceeded",
        "out of memory",
        "cuda error",
        "nccl",
    ],
    noise: &[
        "healthz",
        "readyz",
        "health check",
        "/metrics",
        "heartbeat",
        "favicon",
        "request completed",
        "listening on",
    ],
    markers: &[
        "http",
        "request",
        "response",
        "handler",
        "api/",
        "traceback",
        "goroutine",
        "uvicorn",
        "gunicorn",
        "express",
        "spring",
    ],
};

static DATA: Pack = Pack {
    signal: &[
        "deadlock",
        "lock wait timeout",
        "replication",
        "split brain",
        "leader election",
        "not leader",
        "under-replicated",
        "isr",
        "checksum",
        "corrupt",
        "no space left",
        "too many open files",
        "offset out of range",
        "outofmemoryerror",
        "gc overhead",
        "sqlstate",
        "duplicate key",
        "fatal:",
        "could not",
    ],
    noise: &[
        "checkpoint starting",
        "checkpoint complete",
        "autovacuum",
        "session established",
        "connection received",
        "connection authorized",
    ],
    markers: &[
        "postgres",
        "mysql",
        "mariadb",
        "redis",
        "mongo",
        "kafka",
        "zookeeper",
        "spark",
        "flink",
        "clickhouse",
        "cassandra",
        "sql",
        "replica",
        "partition",
    ],
};

static K8S: Pack = Pack {
    signal: &[
        "crashloopbackoff",
        "back-off restarting",
        "oomkilled",
        "evicted",
        "imagepullbackoff",
        "errimagepull",
        "failedscheduling",
        "insufficient",
        "probe failed",
        "failedmount",
        "unhealthy",
        "nodenotready",
        "not ready",
        "exit code",
        "x509",
        "forbidden",
        "webhook",
        "leader election lost",
    ],
    noise: &[
        "successfully assigned",
        "pulled image",
        "created container",
        "started container",
        "reflector",
        "informer",
        "caches populated",
        "waiting for caches",
    ],
    markers: &[
        "kubelet",
        "kube-",
        "pod",
        "namespace",
        "container",
        "deployment",
        "replicaset",
        "containerd",
        "cilium",
        "istio",
        "envoy",
    ],
};

static NETWORK: Pack = Pack {
    signal: &[
        "upstream",
        "connect() failed",
        "connection reset",
        "no live upstreams",
        "handshake",
        "certificate",
        "ssl_",
        "tls",
        "nxdomain",
        "servfail",
        "unreachable",
        "neighbor down",
        "peer down",
        "retransmi",
        "mtu",
        "dropped",
        "rate limit",
        " 502 ",
        " 503 ",
        " 504 ",
    ],
    noise: &[
        "keepalive",
        "health check",
        "hello",
        "stats",
        " 200 ",
        " 304 ",
    ],
    markers: &[
        "nginx",
        "haproxy",
        "envoy",
        "traefik",
        "coredns",
        "dns",
        "tcp",
        "udp",
        "bgp",
        "upstream",
        "proxy",
        "frr",
        "wireshark",
    ],
};

static LINUX: Pack = Pack {
    signal: &[
        "oops",
        "bug:",
        "call trace",
        "kernel panic",
        "hung task",
        "blocked for more than",
        "soft lockup",
        "hard lockup",
        "rcu",
        "oom-killer",
        "out of memory: kill",
        "segfault",
        "i/o error",
        "ext4-fs error",
        "machine check",
        "failed to start",
        "dependency failed",
        "core dumped",
        "firmware",
        "watchdog",
    ],
    noise: &[
        "audit:",
        "started session",
        "session opened",
        "session closed",
        "rsyslogd",
        "nm-dispatcher",
        "cron[",
    ],
    markers: &[
        "kernel:", "systemd", "journal", "dmesg", "udev", "acpi", "pci ", "usb ", "ext4", "xfs",
        "nvme", "qemu",
    ],
};

static EMBEDDED: Pack = Pack {
    signal: &[
        "watchdog",
        "brownout",
        "hard fault",
        "hardfault",
        "guru meditation",
        "stack overflow",
        "assert",
        "reset reason",
        "rst:",
        "panic",
        "probe",
        "failed with error",
        "nack",
        "crc",
        "ota",
        "bus",
    ],
    noise: &["free heap", "rssi", "sampling", "heartbeat", "uptime"],
    markers: &[
        "esp",
        "i2c",
        "spi",
        "uart",
        "gpio",
        "zephyr",
        "freertos",
        "px4",
        "ardupilot",
        "mavlink",
        "firmware",
        "sensor",
    ],
};

static CI: Pack = Pack {
    signal: &[
        "error:",
        "error[e",
        "fatal:",
        "failed",
        "failures:",
        "assertion",
        "undefined reference",
        "cannot find",
        "no such file",
        "not found",
        "npm err",
        "exit code",
        "build failed",
        "compilation failed",
        "timed out",
        "killed",
    ],
    noise: &[
        "##[group]",
        "##[endgroup]",
        "downloading",
        "downloaded",
        "fetching",
        "collecting",
        "installing",
        "requirement already satisfied",
        "compiling",
        "cache hit",
        "cache restored",
        "resolved",
        "progress",
    ],
    markers: &[
        "##[",
        "github actions",
        "runner",
        "npm ",
        "cargo",
        "gradle",
        "maven",
        "cmake",
        "pytest",
        "bazel",
        "make[",
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_aliases() {
        for d in Domain::ALL {
            assert_eq!(Domain::from_id(d.id()), Some(d));
        }
        assert_eq!(Domain::from_id("3GPP"), Some(Domain::Modem));
        assert_eq!(Domain::from_id("kubernetes"), Some(Domain::K8s));
        assert_eq!(Domain::from_id("nope"), None);
    }

    #[test]
    fn signals_beat_noise_and_general_is_neutral() {
        let k = Domain::K8s;
        assert!(k.weight("Back-off restarting failed container <*>") > 1.0);
        assert!(k.weight("Successfully assigned <*> to <*>") < 1.0);
        assert_eq!(k.weight("user logged in"), 1.0);
        assert_eq!(
            Domain::General.weight("Back-off restarting failed container"),
            1.0
        );
        assert!(Domain::Ci.weight("##[group]Run cargo test") < 1.0);
        assert!(Domain::Ci.weight("error[E0308]: mismatched types") > 1.0);
    }

    #[test]
    fn detects_kubernetes_and_stays_quiet_on_plain_text() {
        let k = [
            "kubelet: pod <*> started",
            "Back-off restarting failed container <*> in pod <*>",
            "containerd: shim <*> started",
            "deployment <*> scaled",
        ];
        assert_eq!(Domain::detect(k).map(|d| d.0), Some(Domain::K8s));
        assert_eq!(Domain::detect(["hello <*>", "world"]), None);
    }

    #[test]
    fn vendor_words_are_recognised() {
        use Platform::*;
        assert_eq!(Platform::of_text("mtk_charger"), Some(Mediatek));
        assert_eq!(Platform::of_text("[mtk charger] vbat=<*>"), Some(Mediatek));
        assert_eq!(Platform::of_text("MTK_CAM_HAL"), Some(Mediatek));
        assert_eq!(Platform::of_text("ccci_fsd"), Some(Mediatek));
        assert_eq!(Platform::of_text("mtkpower@impl"), Some(Mediatek));
        assert_eq!(
            Platform::of_text("vendor.qti.hardware.radio@1.0"),
            Some(Qualcomm)
        );
        assert_eq!(Platform::of_text("kgsl-3d0: ..."), Some(Qualcomm));
        assert_eq!(Platform::of_text("msm_vidc: open"), Some(Qualcomm));
        assert_eq!(Platform::of_text("ActivityManager"), None);
        assert_eq!(Platform::of_text("aeration started"), None);
        assert_eq!(Platform::of_text("chrome"), None);
        assert_eq!(Platform::of_text("message"), None);
        assert!(is_platform_neutral_tag("AndroidRuntime"));
        assert!(!is_platform_neutral_tag("mtk_charger"));
    }

    #[test]
    fn packs_are_lower_case() {
        for d in Domain::ALL {
            let p = d.pack();
            for w in p.signal.iter().chain(p.noise).chain(p.markers) {
                assert_eq!(*w, w.to_ascii_lowercase(), "{d:?}: {w}");
            }
        }
    }
}
