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
    // --- NR SA/NSA SCG & EN-DC ---
    if lower.contains("scgfailureinformation")
        || lower.contains("scg failure")
        || lower.contains("scg_fail")
        || lower.contains("scg-failure")
        || lower.contains("t313 expir")
        || (lower.contains("srb3") && lower.contains("fail"))
    {
        return Some(("RRC", "SCG_FAILURE"));
    }
    if lower.contains("scg release")
        || lower.contains("scg_release")
        || lower.contains("sgnb release")
        || lower.contains("endc release")
    {
        return Some(("RRC", "SCG_RELEASE"));
    }
    if lower.contains("secondarycellgroup")
        || lower.contains("sgnb addition")
        || lower.contains("nr_scg_add")
        || (contains_word(lower, "endc") && (lower.contains("setup") || lower.contains("add")))
    {
        return Some(("RRC", "SCG_ADD_OR_MOD"));
    }

    // --- RRC (4G LTE & 5G NR) ---
    if lower.contains("rrcconnectionreject") || lower.contains("rrcreject") {
        return Some(("RRC", "RRC_REJECT"));
    }
    if lower.contains("radio link failure")
        || lower.contains("radiolinkfailure")
        || contains_word(lower, "rlf")
        || lower.contains("t310 expir")
        || lower.contains("t311 expir")
        || lower.contains("maxretx")
        || lower.contains("max_retx")
        || lower.contains("rlc max retx")
        || lower.contains("out-of-sync")
        || lower.contains("out of sync")
        || contains_word(lower, "n310")
    {
        return Some(("RRC", "RRC_RLF"));
    }
    if lower.contains("t300 expir") {
        return Some(("RRC", "T300_EXPIRY"));
    }
    if lower.contains("t301 expir") {
        return Some(("RRC", "T301_EXPIRY"));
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
    if lower.contains("rrcresumerequest") || lower.contains("rrc resume request") {
        return Some(("RRC", "RRC_RESUME_REQ"));
    }
    if lower.contains("rrcresumecomplete") || lower.contains("rrc resume complete") {
        return Some(("RRC", "RRC_RESUME_COMPLETE"));
    }
    if lower.contains("rrcresume") {
        return Some(("RRC", "RRC_RESUME"));
    }
    if lower.contains("rrcsuspend") || lower.contains("rrc_inactive") {
        return Some(("RRC", "RRC_SUSPEND"));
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
    if (lower.contains("handover")
        || contains_word(lower, "ho_fail")
        || lower.contains("ho fail")
        || contains_word(lower, "irat"))
        && (lower.contains("fail") || lower.contains("abort"))
        || lower.contains("t304 expir")
        || lower.contains("synchreconfigfailure")
    {
        return Some(("RRC", "HANDOVER_FAIL"));
    }
    if (lower.contains("handover") || contains_word(lower, "ho"))
        && (lower.contains("complete") || lower.contains("succ"))
    {
        return Some(("RRC", "HANDOVER_COMPLETE"));
    }
    if lower.contains("mobilitycontrolinfo")
        || lower.contains("reconfigurationwithsync")
        || lower.contains("handover command")
        || lower.contains("ho_cmd")
    {
        return Some(("RRC", "HANDOVER_CMD"));
    }
    if lower.contains("handover required")
        || lower.contains("handover request")
        || lower.contains("ho_prep")
        || lower.contains("ho_start")
    {
        return Some(("RRC", "HANDOVER_REQ"));
    }
    if lower.contains("cell reselection") || lower.contains("cell_reselect") {
        return Some(("RRC", "CELL_RESELECTION"));
    }
    if lower.contains("redirectedcarrierinfo")
        || lower.contains("eps fallback")
        || contains_word(lower, "epsfb")
        || contains_word(lower, "csfb")
    {
        return Some(("RRC", "REDIRECTION_OR_FALLBACK"));
    }
    if contains_word(lower, "paging") {
        return Some(("RRC", "PAGING"));
    }

    // --- MAC / PHY (RACH, PRACH, HARQ, Slot) ---
    if (contains_word(lower, "rach")
        || contains_word(lower, "prach")
        || lower.contains("ra-response"))
        && (lower.contains("fail") || lower.contains("timeout") || lower.contains("problem"))
        || lower.contains("random access problem")
        || lower.contains("randomaccessproblem")
        || lower.contains("msg2 timeout")
        || lower.contains("msg4 timeout")
    {
        return Some(("MAC", "RACH_FAILURE"));
    }
    if contains_word(lower, "prach")
        || (contains_word(lower, "rach")
            && (lower.contains("preamble")
                || lower.contains("attempt")
                || lower.contains("complete")))
    {
        return Some(("MAC", "RACH_ATTEMPT"));
    }
    if lower.contains("skipped slot")
        || lower.contains("crc fail")
        || (contains_word(lower, "harq") && (lower.contains("fail") || lower.contains("max")))
        || ((lower.contains("ul_bler") || lower.contains("dl_bler")) && lower.contains("high"))
    {
        return Some(("PHY", "LINK_ERROR"));
    }

    // --- NAS (4G EMM/ESM & 5G 5GMM/5GSM) ---
    if (lower.contains("t3510")
        || lower.contains("t3511")
        || lower.contains("t3512")
        || lower.contains("t3410")
        || lower.contains("t3411")
        || lower.contains("t3412")
        || lower.contains("t3417"))
        && (lower.contains("expir") || lower.contains("timeout"))
    {
        return Some(("NAS", "NAS_TIMER_EXPIRY"));
    }
    if lower.contains("security mode reject")
        || lower.contains("integrity check fail")
        || lower.contains("wrong ksi")
        || (contains_word(lower, "ngksi")
            && (lower.contains("invalid") || lower.contains("wrong") || lower.contains("fail")))
    {
        return Some(("NAS", "SECURITY_REJECT"));
    }
    if lower.contains("pdu session modification reject")
        || lower.contains("modify eps bearer context reject")
    {
        return Some(("NAS", "PDU_MOD_REJECT"));
    }
    if lower.contains("5gmm status")
        || lower.contains("emm status")
        || lower.contains("5gsm status")
        || lower.contains("esm status")
    {
        return Some(("NAS", "NAS_STATUS_ERR"));
    }
    if lower.contains("attach reject")
        || lower.contains("attach_reject")
        || lower.contains("attachreject")
    {
        return Some(("NAS", "ATTACH_REJECT"));
    }
    if lower.contains("attach accept")
        || lower.contains("attach_accept")
        || lower.contains("attachaccept")
    {
        return Some(("NAS", "ATTACH_ACCEPT"));
    }
    if lower.contains("attach complete")
        || lower.contains("attach_complete")
        || lower.contains("attachcomplete")
    {
        return Some(("NAS", "ATTACH_COMPLETE"));
    }
    if lower.contains("attach request")
        || lower.contains("attach_request")
        || lower.contains("attachrequest")
    {
        return Some(("NAS", "ATTACH_REQ"));
    }
    if lower.contains("registration reject")
        || lower.contains("registration_reject")
        || lower.contains("registrationreject")
    {
        return Some(("NAS", "REGISTRATION_REJECT"));
    }
    if lower.contains("registration accept")
        || lower.contains("registration_accept")
        || lower.contains("registrationaccept")
    {
        return Some(("NAS", "REGISTRATION_ACCEPT"));
    }
    if lower.contains("registration complete")
        || lower.contains("registration_complete")
        || lower.contains("registrationcomplete")
    {
        return Some(("NAS", "REGISTRATION_COMPLETE"));
    }
    if lower.contains("registration request")
        || lower.contains("registration_request")
        || lower.contains("registrationrequest")
    {
        return Some(("NAS", "REGISTRATION_REQ"));
    }
    if lower.contains("deregistration")
        || lower.contains("detach request")
        || lower.contains("detach_request")
    {
        return Some(("NAS", "DETACH_OR_DEREG"));
    }
    if lower.contains("tracking area update reject")
        || lower.contains("tau reject")
        || lower.contains("tau_reject")
    {
        return Some(("NAS", "TAU_REJECT"));
    }
    if lower.contains("tracking area update accept")
        || lower.contains("tau accept")
        || lower.contains("tau_accept")
    {
        return Some(("NAS", "TAU_ACCEPT"));
    }
    if lower.contains("tracking area update request")
        || lower.contains("tau request")
        || lower.contains("tau_req")
    {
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
    if lower.contains("pdu session establishment reject")
        || lower.contains("pdn connectivity reject")
    {
        return Some(("NAS", "PDU_SESSION_REJECT"));
    }
    if lower.contains("pdu session establishment accept")
        || lower.contains("activate default eps bearer context request")
    {
        return Some(("NAS", "PDU_SESSION_ACCEPT"));
    }
    if lower.contains("pdu session establishment request")
        || lower.contains("pdn connectivity request")
    {
        return Some(("NAS", "PDU_SESSION_REQ"));
    }
    if lower.contains("pdu session release") {
        return Some(("NAS", "PDU_SESSION_RELEASE"));
    }

    // --- O-RAN E2AP / F1AP / XnAP & 5G Core / RAN Control Plane ---
    if lower.contains("e2setupfailure")
        || lower.contains("e2 setup failure")
        || lower.contains("e2setup response failure")
        || lower.contains("e2 setup response failure")
        || (lower.contains("e2setup") && (lower.contains("fail") || lower.contains("reject")))
    {
        return Some(("E2AP", "E2_SETUP_FAILURE"));
    }
    if lower.contains("e2setupresponse") || lower.contains("e2 setup response") {
        return Some(("E2AP", "E2_SETUP_OK"));
    }
    if lower.contains("ricsubscriptionfailure") || lower.contains("ric subscription failure") {
        return Some(("E2AP", "RIC_SUBSCRIPTION_FAILURE"));
    }
    if lower.contains("f1setupfailure") || lower.contains("f1 setup failure") {
        return Some(("F1AP", "F1_SETUP_FAILURE"));
    }
    if lower.contains("uecontextsetupfailure") || lower.contains("ue context setup failure") {
        return Some(("F1AP", "UE_CTX_SETUP_FAILURE"));
    }
    if lower.contains("xnsetupfailure") || lower.contains("xn setup failure") {
        return Some(("XNAP", "XN_SETUP_FAILURE"));
    }
    if lower.contains("ngsetupfailure")
        || lower.contains("ng setup failure")
        || lower.contains("s1setupfailure")
        || lower.contains("s1 setup failure")
    {
        return Some(("NGAP", "SETUP_FAILURE"));
    }
    if lower.contains("ngsetupresponse")
        || lower.contains("s1setupresponse")
        || lower.contains("f1setupresponse")
    {
        return Some(("NGAP", "SETUP_OK"));
    }
    if lower.contains("initialcontextsetupfailure")
        || lower.contains("initial context setup failure")
    {
        return Some(("NGAP", "CTX_SETUP_FAIL"));
    }
    if lower.contains("pathswitchrequestfailure") || lower.contains("handoverpreparationfailure") {
        return Some(("NGAP", "HO_FAILURE"));
    }
    if lower.contains("uecontextrelease") || lower.contains("ue context release") {
        return Some(("NGAP", "UE_CTX_RELEASE"));
    }
    if contains_word(lower, "sctp")
        && (lower.contains("disconnect")
            || lower.contains("abort")
            || lower.contains("reset")
            || lower.contains("error")
            || lower.contains("fail")
            || lower.contains("down")
            || lower.contains("closed"))
    {
        return Some(("NGAP", "SCTP_FAILURE"));
    }
    if contains_word(lower, "pfcp")
        && (lower.contains("reject")
            || lower.contains("fail")
            || lower.contains("timeout")
            || lower.contains("error")
            || lower.contains("no response"))
    {
        return Some(("PFCP", "PFCP_FAILURE"));
    }
    if lower.contains("pfcp session") {
        return Some(("PFCP", "PFCP_SESSION"));
    }
    if (contains_word(lower, "gtp") || lower.contains("gtpu") || lower.contains("gtp5g"))
        && (lower.contains("error")
            || lower.contains("fail")
            || lower.contains("drop")
            || lower.contains("timeout"))
    {
        return Some(("GTP", "GTP_ERROR"));
    }

    // --- IMS / VoLTE / VoNR (SIP & Android IMS) ---
    if let Some(sip) = match_sip_event(lower) {
        return Some(("IMS", sip));
    }

    // --- Vendor-Private Modem Crash / Reset ---
    if lower.contains("modem_ssr")
        || lower.contains("subsys-restart")
        || lower.contains("modem crash")
        || lower.contains("modem_reset")
        || lower.contains("radio_not_available")
        || lower.contains("cp crash")
        || lower.contains("cp_crash")
        || lower.contains("cp reset")
        || lower.contains("bbreset")
        || lower.contains("baseband reset")
        || (contains_word(lower, "ccci")
            && (contains_word(lower, "ee")
                || lower.contains("exception")
                || lower.contains("reset")
                || lower.contains("assert")))
    {
        return Some(("MODEM", "MODEM_RESET_OR_CRASH"));
    }

    // --- AT Registration Responses ---
    if (lower.contains("+cereg:") || lower.contains("+c5greg:") || lower.contains("+cgreg:"))
        && (lower.contains(",3") || lower.contains("stat=3") || lower.contains("stat: 3"))
    {
        return Some(("NAS", "REGISTRATION_REJECT"));
    }
    if (lower.contains("+cereg:") || lower.contains("+c5greg:") || lower.contains("+cgreg:"))
        && (lower.contains(",0") || lower.contains("stat=0") || lower.contains("stat: 0"))
    {
        return Some(("RIL", "OUT_OF_SERVICE"));
    }

    // --- RIL / Baseband Data & Service State ---
    if lower.contains("ril_e_generic_failure")
        || lower.contains("ril_e_modem_err")
        || lower.contains("ril_e_network_reject")
        || lower.contains("ril_e_sim_absent")
        || lower.contains("ril_e_internal_err")
        || lower.contains("ril_e_request_not_supported")
    {
        return Some(("RIL", "RIL_ERROR"));
    }
    if lower.contains("out_of_service")
        || lower.contains("out of service")
        || lower.contains("no service")
    {
        return Some(("RIL", "OUT_OF_SERVICE"));
    }
    if lower.contains("in_service") || lower.contains("srv_status=full") {
        return Some(("RIL", "IN_SERVICE"));
    }
    if lower.contains("lost_connection")
        || lower.contains("data call end")
        || lower.contains("ondatanetworkdisconnected")
        || lower.contains("wds_call_end")
        || lower.contains("call_end_reason")
        || lower.contains("deactivate_data_call")
        || (contains_word(lower, "pdp") && lower.contains("fail"))
    {
        return Some(("RIL", "DATA_DISCONNECTED"));
    }
    if lower.contains("setup_data_call") || lower.contains("activate_pdp") {
        return Some(("RIL", "SETUP_DATA_CALL"));
    }

    None
}

fn match_sip_event(lower: &str) -> Option<&'static str> {
    if lower.contains("srvcc") && (lower.contains("fail") || lower.contains("abort")) {
        return Some("SRVCC_FAIL");
    }
    if contains_word(lower, "srvcc") {
        return Some("SRVCC");
    }
    if lower.contains("rtp timeout")
        || lower.contains("rtcp timeout")
        || lower.contains("media timeout")
        || (lower.contains("dedicated bearer") && lower.contains("fail"))
    {
        return Some("MEDIA_OR_BEARER_FAIL");
    }
    if lower.contains("imsservice not up")
        || lower.contains("ims registration fail")
        || lower.contains("ims_reg_fail")
        || lower.contains("onderegistered")
        || lower.contains("ims_deregistered")
        || lower.contains("ims deregister")
    {
        return Some("IMS_DEREG_OR_FAIL");
    }
    if lower.contains("onregistered")
        || lower.contains("ims_registered")
        || lower.contains("ims registered")
        || lower.contains("volte_registered")
        || lower.contains("vonr_registered")
    {
        return Some("IMS_REGISTERED");
    }
    if lower.contains("onregistering") || lower.contains("ims registering") {
        return Some("IMS_REGISTERING");
    }

    if !lower.contains("sip") && !lower.contains("ims") {
        return None;
    }
    if lower.contains("401 unauthorized")
        || lower.contains("407 proxy")
        || (lower.contains("sip") && (contains_word(lower, "401") || contains_word(lower, "407")))
    {
        return Some("SIP_401_407_AUTH");
    }
    if lower.contains("403 forbidden") || (lower.contains("sip") && contains_word(lower, "403")) {
        return Some("SIP_403_FORBIDDEN");
    }
    if lower.contains("404 not found") || (lower.contains("sip") && contains_word(lower, "404")) {
        return Some("SIP_404_NOT_FOUND");
    }
    if lower.contains("408 request timeout")
        || (lower.contains("sip") && contains_word(lower, "408"))
    {
        return Some("SIP_408_TIMEOUT");
    }
    if lower.contains("480 temporarily") || (lower.contains("sip") && contains_word(lower, "480")) {
        return Some("SIP_480_UNAVAILABLE");
    }
    if lower.contains("481 call") || (lower.contains("sip") && contains_word(lower, "481")) {
        return Some("SIP_481_NO_TXN");
    }
    if lower.contains("486 busy") || (lower.contains("sip") && contains_word(lower, "486")) {
        return Some("SIP_486_BUSY");
    }
    if lower.contains("487 request terminated") {
        return Some("SIP_487_TERMINATED");
    }
    if lower.contains("488 not acceptable")
        || lower.contains("415 unsupported")
        || (lower.contains("sip") && (contains_word(lower, "488") || contains_word(lower, "415")))
    {
        return Some("SIP_488_CODEC_FAIL");
    }
    if lower.contains("491 request pending")
        || (lower.contains("sip") && contains_word(lower, "491"))
    {
        return Some("SIP_491_PENDING");
    }
    if lower.contains("500 server")
        || lower.contains("502 bad gateway")
        || lower.contains("503 service unavailable")
        || lower.contains("504 server")
    {
        return Some("SIP_5XX_ERROR");
    }
    if lower.contains("603 decline")
        || lower.contains("604 does not exist")
        || lower.contains("606 not acceptable")
        || (lower.contains("sip")
            && (contains_word(lower, "603")
                || contains_word(lower, "604")
                || contains_word(lower, "606")))
    {
        return Some("SIP_6XX_REJECT");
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
    if contains_word(lower, "cancel") {
        return Some("SIP_CANCEL");
    }
    if contains_word(lower, "prack") {
        return Some("SIP_PRACK");
    }
    if contains_word(lower, "subscribe") || contains_word(lower, "notify") {
        return Some("SIP_SUBSCRIBE_NOTIFY");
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
        "reject_cause",
        "releasecause",
        "fail_cause",
        "error_cause",
        "failuretype",
        "call_end_reason",
        "reason_code",
        "sip_code",
        "cause",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let idx = search_from + rel;
            search_from = idx + key.len();
            let before_ok =
                idx == 0 || !(lb[idx - 1].is_ascii_alphanumeric() || lb[idx - 1] == b'_');
            let after_idx = idx + key.len();
            let after_ok = lb
                .get(after_idx)
                .is_some_and(|c| matches!(c, b' ' | b'\t' | b'=' | b':' | b'('));
            if !before_ok || !after_ok {
                continue;
            }
            let rest = &lower[after_idx..];
            let delim = rest.as_bytes().first().copied().unwrap_or(b' ');
            let rest = rest.trim_start_matches([' ', '\t', '=', ':', '#', '(']);
            let tok: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                .collect();
            if !tok.is_empty() && tok.len() <= 24 && !is_cause_stopword(&tok) {
                // When bare "cause" is followed by whitespace in prose (e.g. "cause maximum",
                // "cause of", "cause radio_link_failure"), require a digit, `-`, or `_`.
                if key == "cause"
                    && matches!(delim, b' ' | b'\t')
                    && !tok
                        .bytes()
                        .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_'))
                {
                    continue;
                }
                return Some(tok);
            }
        }
    }
    None
}

fn is_cause_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "of" | "the"
            | "a"
            | "an"
            | "is"
            | "are"
            | "was"
            | "were"
            | "to"
            | "by"
            | "in"
            | "for"
            | "on"
            | "at"
            | "from"
            | "with"
            | "that"
            | "this"
            | "it"
            | "be"
            | "not"
            | "maximum"
            | "minimum"
            | "all"
            | "any"
            | "no"
            | "has"
            | "have"
            | "can"
            | "will"
            | "would"
            | "could"
            | "should"
            | "may"
            | "might"
            | "due"
            | "into"
            | "more"
            | "less"
            | "high"
            | "low"
            | "new"
            | "old"
    )
}

/// Extract RF measurement KPIs (`rsrp`, `rsrq`, `sinr`, `rssi`) within valid
/// 3GPP physical ranges, filtering out Android `CellInfo.UNAVAILABLE` (`2147483647`)
/// and out-of-range sentinel values.
fn extract_rf_kpis(lower: &str) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (key, out_key, lo, hi) in [
        ("ss_rsrp", "ss_rsrp", -160.0_f64, 0.0_f64),
        ("ss-rsrp", "ss_rsrp", -160.0_f64, 0.0_f64),
        ("ssrsrp", "ss_rsrp", -160.0_f64, 0.0_f64),
        ("ss_rsrq", "ss_rsrq", -40.0_f64, 0.0_f64),
        ("ss-rsrq", "ss_rsrq", -40.0_f64, 0.0_f64),
        ("ss_sinr", "ss_sinr", -30.0_f64, 50.0_f64),
        ("ss-sinr", "ss_sinr", -30.0_f64, 50.0_f64),
        ("rsrp", "rsrp", -160.0_f64, 0.0_f64),
        ("rsrq", "rsrq", -40.0_f64, 0.0_f64),
        ("sinr", "sinr", -30.0_f64, 50.0_f64),
        ("rssi", "rssi", -150.0_f64, 0.0_f64),
    ] {
        if out
            .iter()
            .any(|(k, _): &(&'static str, String)| *k == out_key)
        {
            continue;
        }
        let Some(idx) = lower.find(key) else {
            continue;
        };
        let before_ok = idx == 0
            || !(lower.as_bytes()[idx - 1].is_ascii_alphanumeric()
                || matches!(lower.as_bytes()[idx - 1], b'_' | b'-'));
        if !before_ok {
            continue;
        }
        let rest = &lower[idx + key.len()..];
        let rest = rest.trim_start_matches([' ', '\t', '=', ':', '(']);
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
            out.push((out_key, rest[..end].to_owned()));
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
        let apple =
            "2024-03-15 10:00:01.112 [CommCenter] ARI_RRC: Sent RRCSetupComplete (rsrp=-89)";

        let c_q = canonicalize_3gpp_entry(qcom).unwrap();
        let c_m = canonicalize_3gpp_entry(mtk).unwrap();
        let c_a = canonicalize_3gpp_entry(apple).unwrap();

        assert_eq!(c_q, "RRC:RRC_SETUP_COMPLETE rsrp=-88.5");
        assert_eq!(c_m, "RRC:RRC_SETUP_COMPLETE rsrp=-87.0");
        assert_eq!(c_a, "RRC:RRC_SETUP_COMPLETE rsrp=-89");

        let fail_mtk =
            "2024-03-15 10:00:02.500 [EMM] MOD_EMM: Received Registration Reject (5GMM cause=#11)";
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

    #[test]
    fn maps_nr_scg_ims_ran_core_and_vendor_modem_events() {
        assert_eq!(
            canonicalize_3gpp_entry("NR_RRC: SCGFailureInformation (failureType: t313-Expiry)")
                .as_deref(),
            Some("RRC:SCG_FAILURE cause=t313-expiry")
        );
        assert_eq!(
            canonicalize_3gpp_entry("MAC: Random Access Problem on PRACH preamble").as_deref(),
            Some("MAC:RACH_FAILURE")
        );
        assert_eq!(
            canonicalize_3gpp_entry("ImsPhone: onDeregistered SIP 403 Forbidden").as_deref(),
            Some("IMS:IMS_DEREG_OR_FAIL")
        );
        assert_eq!(
            canonicalize_3gpp_entry("IMS SIP: 488 Not Acceptable Here").as_deref(),
            Some("IMS:SIP_488_CODEC_FAIL")
        );
        assert_eq!(
            canonicalize_3gpp_entry("AMF NGAP: InitialContextSetupFailure cause=2").as_deref(),
            Some("NGAP:CTX_SETUP_FAIL cause=2")
        );
        assert_eq!(
            canonicalize_3gpp_entry("SMF PFCP: Session Modification Request timeout").as_deref(),
            Some("PFCP:PFCP_FAILURE")
        );
        assert_eq!(
            canonicalize_3gpp_entry("kernel: subsys-restart: modem_ssr triggered").as_deref(),
            Some("MODEM:MODEM_RESET_OR_CRASH")
        );
        assert_eq!(
            canonicalize_3gpp_entry("AT+C5GREG: 1,3 ss_rsrp=-98 ss_sinr=12.5").as_deref(),
            Some("NAS:REGISTRATION_REJECT ss_rsrp=-98 ss_sinr=12.5")
        );
    }

    #[test]
    fn hardens_cause_extraction_and_maps_oran_e2ap_f1ap() {
        // Must not treat English prose "cause maximum" as `cause=maximum`.
        assert_eq!(
            canonicalize_3gpp_entry("PHY: Radio Link Failure cause maximum retx").as_deref(),
            Some("RRC:RRC_RLF")
        );
        assert_eq!(
            canonicalize_3gpp_entry("RIC: E2setup Response Failure from gNB").as_deref(),
            Some("E2AP:E2_SETUP_FAILURE")
        );
        assert_eq!(
            canonicalize_3gpp_entry("DU: F1SetupFailure cause=21").as_deref(),
            Some("F1AP:F1_SETUP_FAILURE cause=21")
        );
    }
}
