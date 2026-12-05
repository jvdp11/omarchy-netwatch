function backend(info, id) {
    var entries = info && Array.isArray(info.backends) ? info.backends : []
    // Keep auto resolution in the helper, in the same order used for reviews.
    var effective = id === "omarchy" || id === "auto" ? info && info.effective && info.effective[id] : id
    if (effective !== "claude" && effective !== "ollama")
        return { available: false, label: "Unavailable", local: false }
    for (var entry of entries) {
        if (entry && entry.id === effective && entry.safe === true && entry.installed === true)
            return { available: true, label: effective === "ollama" ? "Ollama" : "Claude", local: effective === "ollama" }
    }
    return { available: false, label: "Unavailable", local: false }
}

function aiPrivacy(review, triage, triageId, checking, automatic) {
    if (checking) return "Checking installed review tools…"
    if (!review.available) return "Reviews are unavailable until an inference-only backend is installed and selected."
    var note
    if (!review.local || triageId === "claude") {
        var stage = !review.local ? (triageId === "claude" ? "Triage and review" : "Review")
            : "Triage, when used,"
        note = stage + " can send connection metadata to Claude, including app names, destinations, ports and volumes. No packet content is collected."
        if (review.local) note += " The final review is sent to Ollama on this machine."
    } else {
        note = "Review requests go to Ollama on this machine."
    }
    if (review.local || triageId === "ollama")
        note += " Ollama may download a model or use a cloud model, depending on its configuration."
    if (review.local && automatic)
        note += " Automatic backend selection can switch to Claude if available tools or the Omarchy default change."
    if (triageId !== "off" && !triage.available) note += " The selected triage backend was not detected; review can proceed without it."
    return note
}

function overview(s, ai) {
    function card(title, status, detail, tone) {
        return { title: title, status: status, detail: detail, tone: tone }
    }
    var collector = s.problem || s.failures >= 3
        ? card("Collector", "Needs attention", s.problem || "Repeated exits", "warning")
        : !s.running && (s.failures || s.sourcesKnown)
            ? card("Collector", "Restarting", "Waiting for a fresh sample", "warning")
            : s.running && s.samples > 0
                ? (s.socketScanFailed ? card("Collector", "Needs attention", "The socket scan failed", "warning")
                    : card("Collector", "Running", "Sampling connection metadata", "ok"))
                : card("Collector", "Starting", "Waiting for the first sample", "neutral")

    var dns = card("DNS names", "Checking", "Waiting for collector status", "neutral")
    var fresh = s.running && s.samples > 0 && !s.problem && s.failures < 3
    if (fresh) {
        if (s.dns === "ok") dns = card("DNS names", "Helper active", "Names from local DNS requests", "ok")
        else if (s.dns === "stale") dns = card("DNS names", "Helper stale",
            s.reverseDns ? "Reverse DNS can fill gaps" : "Reverse DNS is off", "warning")
        else dns = card("DNS names", s.reverseDns ? "Reverse DNS" : "Lookups off", "DNS helper is optional", "neutral")
    }

    var blocking = !s.helperChecked ? card("Blocking", "Checking", "Checking for the optional helper", "neutral")
        : s.helperInstalled ? card("Blocking", "Helper installed", "Authorization required to change rules", "ok")
        : card("Blocking", "Not set up", "Optional helper", "neutral")

    var geo = !fresh ? card("GeoIP", "Waiting", "No current collector status", "neutral")
        : s.geo === "ok" ? card("GeoIP", "Available", "Offline vendor and location data", "ok")
        : card("GeoIP", s.geo === "no-module" ? "Reader missing" : "Not downloaded", "Optional offline databases", "neutral")

    var review = !s.aiChecked ? card("AI review", "Checking", "Checking installed review tools", "neutral")
        : ai.available ? card("AI review", ai.local ? "Ollama endpoint" : "Cloud review",
            s.cloudTriage ? "Cloud triage enabled" : ai.local ? "Local endpoint, on demand" : "Claude, on demand", "ok")
        : card("AI review", "Unavailable", "Optional; select an installed backend", "neutral")
    return [collector, dns, blocking, geo, review]
}

if (typeof module !== "undefined") module.exports = { backend, aiPrivacy, overview }
