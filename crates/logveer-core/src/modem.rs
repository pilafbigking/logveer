//! 3GPP 4G/5G cellular & modem signaling canonicalizer for cross-platform
//! comparison across Qualcomm (QXDM/QCAT/MobileInsight), MediaTek (ELT/ERRC/EMM),
//! Apple (CommCenter/Baseband), and Android RIL/IMS logs.
//!
//! When `--profile 3gpp` is enabled, vendor-private chatter is filtered out and
//! standard 3GPP signaling events, cause codes, and RF measurements are mapped
//! onto a unified canonical vocabulary so a reference phone (e.g. iPhone or
//! Qualcomm) can be diffed directly against a test phone (e.g. MediaTek).

/// Canonicalize one raw modem log entry into a platform-agnostic 3GPP event
/// string, or return `None` when the entry carries no standard 3GPP signaling
/// or RF KPI information.
pub fn canonicalize_3gpp_entry(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let event = match_3gpp_event(&lower);
    let rf = extract_rf_kpis(&lower);

    if event.is_none() && rf.is_empty() {
        return None;
    }

    let (layer, ev_name) = event.unwrap_or(("RF", "RF_MEASUREMENT"));
    let mut out = String::with_capacity(96);
    out.push_str(layer);
    out.push(':');
    out.push_str(ev_name);

    if let Some(cause) = extract_cause(&lower) {
        out.push_str(" cause=");
        out.push_str(&cause);
    }
    for (k, v) in rf {
        out.push(' ');
        out.push_str(k);
        out.push('=');
        out.push_str(&v);
    }
    Some(out)
}

/// Map vendor-specific 4G/5G log text to `(layer, canonical_event_name)`.
/// Order matters: more specific / failure messages are matched before generic ones.
fn match_3gpp_event(lower: &str) -> Option<(&'static str, &'static str)> {
    // --- RRC (4G LTE & 5G NR) ---
    if lower.contains("rrcconnectionreject") || lower.contains("rrcreject") {
        return Some(("RRC", "RRC_REJECT"));
    }
    if lower.contains("radio link failure")
        || lower.contains("radiolinkfailure")
        || contains_word(lower, "rlf")
        || lower.contains("t310 expir")
    {
        return Some(("RRC", "RRC_RLF"));
    }
    if lower.contains("rrcconnectionreestablishmentreject")
        || lower.contains("rrcreestablishmentreject")
    {
        return Some(("RRC", "RRC_REESTABLISHMENT_REJECT"));
    }
    if lower.contains("rrcconnectionreestablishmentcomplete")
        || lower.contains("rrcreestablishmentcomplete")
    {
        return Some(("RRC", "RRC_REESTABLISHMENT_COMPLETE"));
    }
    if lower.contains("rrcconnectionreestablishmentrequest")
        || lower.contains("rrcreestablishmentrequest")
    {
        return Some(("RRC", "RRC_REESTABLISHMENT_REQ"));
    }
    if lower.contains("rrcconnectionreestablishment") || lower.contains("rrcreestablishment") {
        return Some(("RRC", "RRC_REESTABLISHMENT"));
    }
    if lower.contains("rrcconnectionreconfigurationcomplete")
        || lower.contains("rrcreconfigurationcomplete")
    {
        return Some(("RRC", "RRC_RECONFIG_COMPLETE"));
    }
    if lower.contains("rrcconnectionreconfiguration") || lower.contains("rrcreconfiguration") {
        return Some(("RRC", "RRC_RECONFIG"));
    }
    if lower.contains("rrcconnectionsetupcomplete") || lower.contains("rrcsetupcomplete") {
        return Some(("RRC", "RRC_SETUP_COMPLETE"));
    }
    if lower.contains("rrcconnectionsetup") || lower.contains("rrcsetup") {
        if lower.contains("request") {
            return Some(("RRC", "RRC_SETUP_REQ"));
        }
        return Some(("RRC", "RRC_SETUP"));
    }
    if lower.contains("rrcconnectionrequest") {
        return Some(("RRC", "RRC_SETUP_REQ"));
    }
    if lower.contains("rrcconnectionrelease") || lower.contains("rrcrelease") {
        return Some(("RRC", "RRC_RELEASE"));
    }
    if lower.contains("securitymodefailure") {
        return Some(("RRC", "SECURITY_MODE_FAILURE"));
    }
    if lower.contains("securitymodecomplete") {
        return Some(("RRC", "SECURITY_MODE_COMPLETE"));
    }
    if lower.contains("securitymodecommand") {
        return Some(("RRC", "SECURITY_MODE_CMD"));
    }
    if lower.contains("uecapabilityenquiry") {
        return Some(("RRC", "UE_CAP_ENQUIRY"));
    }
    if lower.contains("uecapabilityinformation") {
        return Some(("RRC", "UE_CAP_INFO"));
    }
    if lower.contains("measurementreport") {
        return Some(("RRC", "MEASUREMENT_REPORT"));
    }
    if lower.contains("systeminformationblocktype1") || lower.contains("sib1") {
        return Some(("RRC", "SIB1"));
    }
    if lower.contains("systeminformation") {
        return Some(("RRC", "SYSTEM_INFO"));
    }
    if lower.contains("handover") && (lower.contains("fail") || lower.contains("abort")) {
        return Some(("RRC", "HANDOVER_FAIL"));
    }
    if lower.contains("handover") && (lower.contains("complete") || lower.contains("succ")) {
        return Some(("RRC", "HANDOVER_COMPLETE"));
    }
    if contains_word(lower, "paging") {
        return Some(("RRC", "PAGING"));
    }

    // --- NAS (4G EMM/ESM & 5G 5GMM/5GSM) ---
    if lower.contains("attach reject") || lower.contains("attach_reject") || lower.contains("attachreject") {
        return Some(("NAS", "ATTACH_REJECT"));
    }
    if lower.contains("attach accept") || lower.contains("attach_accept") || lower.contains("attachaccept") {
        return Some(("NAS", "ATTACH_ACCEPT"));
    }
    if lower.contains("attach complete") || lower.contains("attach_complete") || lower.contains("attachcomplete") {
        return Some(("NAS", "ATTACH_COMPLETE"));
    }
    if lower.contains("attach request") || lower.contains("attach_request") || lower.contains("attachrequest") {
        return Some(("NAS", "ATTACH_REQ"));
    }
    if lower.contains("registration reject") || lower.contains("registration_reject") || lower.contains("registrationreject") {
        return Some(("NAS", "REGISTRATION_REJECT"));
    }
    if lower.contains("registration accept") || lower.contains("registration_accept") || lower.contains("registrationaccept") {
        return Some(("NAS", "REGISTRATION_ACCEPT"));
    }
    if lower.contains("registration complete") || lower.contains("registration_complete") || lower.contains("registrationcomplete") {
        return Some(("NAS", "REGISTRATION_COMPLETE"));
    }
    if lower.contains("registration request") || lower.contains("registration_request") || lower.contains("registrationrequest") {
        return Some(("NAS", "REGISTRATION_REQ"));
    }
    if lower.contains("deregistration") || lower.contains("detach request") || lower.contains("detach_request") {
        return Some(("NAS", "DETACH_OR_DEREG"));
    }
    if lower.contains("tracking area update reject") || lower.contains("tau reject") || lower.contains("tau_reject") {
        return Some(("NAS", "TAU_REJECT"));
    }
    if lower.contains("tracking area update accept") || lower.contains("tau accept") || lower.contains("tau_accept") {
        return Some(("NAS", "TAU_ACCEPT"));
    }
    if lower.contains("tracking area update request") || lower.contains("tau request") || lower.contains("tau_req") {
        return Some(("NAS", "TAU_REQ"));
    }
    if lower.contains("service reject") || lower.contains("service_reject") {
        return Some(("NAS", "SERVICE_REJECT"));
    }
    if lower.contains("service request") || lower.contains("service_request") {
        return Some(("NAS", "SERVICE_REQ"));
    }
    if lower.contains("authentication failure") || lower.contains("authentication reject") {
        return Some(("NAS", "AUTH_FAILURE"));
    }
    if lower.contains("authentication request") {
        return Some(("NAS", "AUTH_REQ"));
    }
    if lower.contains("authentication response") {
        return Some(("NAS", "AUTH_RESP"));
    }
    if lower.contains("pdu session establishment reject") || lower.contains("pdn connectivity reject") {
        return Some(("NAS", "PDU_SESSION_REJECT"));
    }
    if lower.contains("pdu session establishment accept") || lower.contains("activate default eps bearer context request") {
        return Some(("NAS", "PDU_SESSION_ACCEPT"));
    }
    if lower.contains("pdu session establishment request") || lower.contains("pdn connectivity request") {
        return Some(("NAS", "PDU_SESSION_REQ"));
    }
    if lower.contains("pdu session release") {
        return Some(("NAS", "PDU_SESSION_RELEASE"));
    }

    // --- IMS / VoLTE / VoNR (SIP) ---
    if let Some(sip) = match_sip_event(lower) {
        return Some(("IMS", sip));
    }

    // --- RIL / Baseband Data & Service State ---
    if lower.contains("out_of_service") || lower.contains("out of service") || lower.contains("no service") {
        return Some(("RIL", "OUT_OF_SERVICE"));
    }
    if lower.contains("lost_connection") || lower.contains("data call end") || lower.contains("ondatanetworkdisconnected") {
        return Some(("RIL", "DATA_DISCONNECTED"));
    }
    if lower.contains("setup_data_call") || lower.contains("activate_pdp") {
        return Some(("RIL", "SETUP_DATA_CALL"));
    }

    None
}

fn match_sip_event(lower: &str) -> Option<&'static str> {
    if !lower.contains("sip") && !lower.contains("ims") {
        return None;
    }
    if lower.contains("403 forbidden") || (lower.contains("sip") && contains_word(lower, "403")) {
        return Some("SIP_403_FORBIDDEN");
    }
    if lower.contains("408 request timeout") || (lower.contains("sip") && contains_word(lower, "408")) {
        return Some("SIP_408_TIMEOUT");
    }
    if lower.contains("480 temporarily") || (lower.contains("sip") && contains_word(lower, "480")) {
        return Some("SIP_480_UNAVAILABLE");
    }
    if lower.contains("486 busy") || (lower.contains("sip") && contains_word(lower, "486")) {
        return Some("SIP_486_BUSY");
    }
    if lower.contains("487 request terminated") {
        return Some("SIP_487_TERMINATED");
    }
    if lower.contains("500 server") || lower.contains("503 service unavailable") || lower.contains("504 server") {
        return Some("SIP_5XX_ERROR");
    }
    if contains_word(lower, "invite") {
        return Some("SIP_INVITE");
    }
    if lower.contains("183 session progress") {
        return Some("SIP_183_PROGRESS");
    }
    if lower.contains("180 ringing") {
        return Some("SIP_180_RINGING");
    }
    if lower.contains("200 ok") {
        return Some("SIP_200_OK");
    }
    if contains_word(lower, "register") {
        return Some("SIP_REGISTER");
    }
    if contains_word(lower, "bye") {
        return Some("SIP_BYE");
    }
    None
}

fn contains_word(haystack: &str, word: &str) -> bool {
    let b = haystack.as_bytes();
    let w = word.as_bytes();
    let mut pos = 0;
    while let Some(rel) = memchr::memmem::find(&b[pos..], w) {
        let i = pos + rel;
        let before_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let after = i + w.len();
        let after_ok = after >= b.len() || !b[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        pos = i + 1;
    }
    false
}

/// Extract standardized 3GPP cause value (e.g. `cause=11`, `cause=#17`, `cause=other`).
fn extract_cause(lower: &str) -> Option<String> {
    let lb = lower.as_bytes();
    for key in [
        "5gmm cause",
        "5gsm cause",
        "emm cause",
        "esm cause",
        "reject cause",
        "releasecause",
        "cause",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let idx = search_from + rel;
            search_from = idx + key.len();
            let before_ok = idx == 0
                || !(lb[idx - 1].is_ascii_alphanumeric() || lb[idx - 1] == b'_');
            let after_idx = idx + key.len();
            let after_ok = lb
                .get(after_idx)
                .is_some_and(|c| matches!(c, b' ' | b'\t' | b'=' | b':' | b'('));
            if !before_ok || !after_ok {
                continue;
            }
            let rest = &lower[after_idx..];
            let rest = rest
                .trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '=' | ':' | '#' | '('));
            let tok: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .collect();
            if !tok.is_empty() && tok.len() <= 24 {
                return Some(tok);
            }
        }
    }
    None
}

/// Extract RF measurement KPIs (`rsrp`, `rsrq`, `sinr`, `rssi`) within valid
/// 3GPP physical ranges, filtering out Android `CellInfo.UNAVAILABLE` (`2147483647`)
/// and out-of-range sentinel values.
fn extract_rf_kpis(lower: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (key, lo, hi) in [
        ("rsrp", -160.0_f64, 0.0_f64),
        ("rsrq", -40.0_f64, 0.0_f64),
        ("sinr", -30.0_f64, 50.0_f64),
        ("rssi", -150.0_f64, 0.0_f64),
    ] {
        let Some(idx) = lower.find(key) else {
            continue;
        };
        let before_ok = idx == 0 || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
        if !before_ok {
            continue;
        }
        let rest = &lower[idx + key.len()..];
        let rest = rest.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '=' | ':' | '('));
        let mut end = 0usize;
        let b = rest.as_bytes();
        if matches!(b.first(), Some(b'-' | b'+')) {
            end = 1;
        }
        let d_start = end;
        let mut dot = false;
        while end < b.len() && (b[end].is_ascii_digit() || (b[end] == b'.' && !dot)) {
            if b[end] == b'.' {
                dot = true;
            }
            end += 1;
        }
        if end > d_start
            && let Ok(v) = rest[..end].parse::<f64>()
            && (lo..=hi).contains(&v)
        {
            out.push((key, rest[..end].to_owned()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligns_qualcomm_mtk_and_apple_into_same_3gpp_events() {
        let qcom = "2024-03-15 10:00:01.100 [LTE_RRC_OTA_Packet] LTE_RRC_CSP_SM: rrcConnectionSetupComplete pci=192 rsrp=-88.5";
        let mtk = "2024-03-15 10:00:01.105 [ERRC] MOD_ERRC_CONN: UL_DCCH RRCConnectionSetupComplete RSRP: -87.0 dBm";
        let apple = "2024-03-15 10:00:01.112 [CommCenter] ARI_RRC: Sent RRCSetupComplete (rsrp=-89)";

        let c_q = canonicalize_3gpp_entry(qcom).unwrap();
        let c_m = canonicalize_3gpp_entry(mtk).unwrap();
        let c_a = canonicalize_3gpp_entry(apple).unwrap();

        assert_eq!(c_q, "RRC:RRC_SETUP_COMPLETE rsrp=-88.5");
        assert_eq!(c_m, "RRC:RRC_SETUP_COMPLETE rsrp=-87.0");
        assert_eq!(c_a, "RRC:RRC_SETUP_COMPLETE rsrp=-89");

        let fail_mtk = "2024-03-15 10:00:02.500 [EMM] MOD_EMM: Received Registration Reject (5GMM cause=#11)";
        assert_eq!(
            canonicalize_3gpp_entry(fail_mtk).as_deref(),
            Some("NAS:REGISTRATION_REJECT cause=11")
        );

        // Android CellInfo.UNAVAILABLE (2147483647) & non-boundary `cause_type`/`causes` must be ignored.
        let android_sentinel = "03-15 10:00:03.000 D RILJ: CellSignalStrengthLte: rssi=2147483647 rsrp=2147483647 rsrq=-12 cause_type=1";
        assert_eq!(
            canonicalize_3gpp_entry(android_sentinel).as_deref(),
            Some("RF:RF_MEASUREMENT rsrq=-12")
        );

        let ho_causes = "03-15 10:00:04.000 E RILJ: handover failed due to unknown causes";
        assert_eq!(
            canonicalize_3gpp_entry(ho_causes).as_deref(),
            Some("RRC:HANDOVER_FAIL")
        );

        let noise = "2024-03-15 10:00:01.200 [CommCenter] XPC client connected pid=412";
        assert_eq!(canonicalize_3gpp_entry(noise), None);
    }
}
