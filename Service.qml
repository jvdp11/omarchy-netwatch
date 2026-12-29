import QtQuick
import Quickshell
import Quickshell.Io
import "UiText.js" as UiText
import "SettingsModel.js" as SettingsModel

// Owns the netwatch collector for jvdp.netwatch, once for all bars/monitors.
// bin/netwatch-collect prints one JSON sample per tick; this keeps the latest
// sample and the settings, and the bar widgets read from here.
//
//   settings ~/.config/omarchy/omarchy-netwatch.json
//   history  ~/.local/state/omarchy-netwatch/history.json   (written by the collector)
//   IP data  ~/.local/share/omarchy-netwatch/*.mmdb         (bin/netwatch-update-db)
Item {
  id: root

  property var shell: null
  property var manifest: null
  property var barWidgetRegistry: null
  property var pluginRegistry: null

  readonly property string home: String(Quickshell.env("HOME") || "")
  readonly property string binDir: decodeURIComponent(String(Qt.resolvedUrl("bin")).replace(/^file:\/\//, ""))
  readonly property string settingsPath: home + "/.config/omarchy/omarchy-netwatch.json"
  readonly property string weatherPath: home + "/.local/state/omarchy/settings/weather.json"

  // ---- Settings -------------------------------------------------------------
  property real interval: 2           // seconds per sample
  property bool hideLan: false        // leave out connections to private/LAN addresses
  property bool reverseDns: true      // look up a name for addresses the DNS helper has none for
  property string barDisplay: "speeds" // speeds | graph | icon
  property string units: "bytes"      // bytes (MB/s) | bits (Mbit/s)
  property var customHome: null       // {name, lat, lon}; null = Weather location
  property bool notifyNew: true       // notification when an app talks to a new destination
  property bool notifyBlocked: true   // notification when an app tries a blocked domain
  property var mutedApps: []          // apps that never raise a new-destination notification
  property int uploadAlertMb: 200     // unusual-upload alert: MB in ten minutes; 0 = off
  property string defaultTab: "overview" // tab the panel opens on
  readonly property var tabs: ["overview", "connections", "log", "map", "security"]
  property string aiBackend: "omarchy" // omarchy (Omarchy's default agent) | claude | codex | ... | ollama
  property string aiModel: ""          // empty = the tool's default
  // CVEs: a watchlist of products/services, the KEV feed matched against it, and NVD search.
  property var cveWatch: []
  property var cveFeed: null
  property bool cveLoading: false
  property var cveResults: null
  property bool cveSearching: false
  property string cveError: ""
  property bool hideHelperNotice: false  // the "names are reverse DNS" notice on Connections was dismissed
  property string aiTriage: "off"      // first pass before the analysis: off | ollama (local) | claude (Haiku)
  property string aiTriageModel: ""    // empty = qwen3:14b (Ollama) / claude-haiku-5-5

  // ---- Latest sample --------------------------------------------------------
  property real rxRate: 0
  property real txRate: 0
  property real todayRx: 0
  property real todayTx: 0
  property var recentRx: []
  property var recentTx: []
  property var tenRx: []        // 4 h in 10-second buckets
  property var tenTx: []
  property var minuteRx: []     // 24 h per minute
  property var minuteTx: []
  property var conns: []
  property var apps: []
  property string dnsStatus: "missing"   // ok | stale | missing
  property string geoStatus: "missing"   // ok | missing | no-module
  property bool sourcesKnown: false       // the collector has reported once; before that "missing" means nothing
  property real lastSample: 0
  property real learnUntil: 0             // no new-destination alerts before this (epoch s)
  readonly property bool learning: learnUntil > (lastSample || Date.now() / 1000)  // re-checked every sample
  property var aiInfo: ({ backends: [] })  // netwatch-analyze --backends
  property bool aiChecked: false
  property var analysis: ({})             // last report (analysis.json)
  property bool analysing: false
  // The step the analysis is at (reading, triage, analysis) and when it started, for the panel.
  property string analysisStage: ""
  property real analysisStarted: 0
  property string analysisError: ""
  property real panelTabStamp: 0          // when IPC last chose a tab (beats defaultTab)

  // ---- Actions: accept, block, ask AI ------------------------------------------------
  readonly property string blockHelper: "/usr/local/lib/omarchy-netwatch/netwatch-block"
  property bool blockHelperInstalled: false
  property bool blockHelperChecked: false
  readonly property string appHelper: "/usr/local/lib/omarchy-netwatch/netwatch-apps"
  property bool appHelperInstalled: false
  property var appRules: []               // [{id, exe, kind: all|domain|ips, dest, ips, added}]
  property var appStatus: ({ rules: {} })  // rule id -> {attempts, last}
  readonly property string listHelper: "/usr/local/lib/omarchy-netwatch/netwatch-lists"
  property bool listHelperInstalled: false
  property var listConfig: ({ enabled: [], allow: [] })   // /etc/omarchy-netwatch/lists.json
  property var listStatus: ({ lists: {}, recent: [] })     // entries, updated, blocked; names blocked lately
  readonly property var blockLists: [
    { id: "ads", name: "Ads and trackers", about: "HaGeZi Pro mini. Rarely breaks a site." },
    { id: "malware", name: "Malware and phishing", about: "HaGeZi Threat Intelligence Feeds mini." },
    { id: "tiktok", name: "TikTok trackers", about: "HaGeZi TikTok. Trackers in other apps and sites; TikTok itself still opens." }
  ]
  property var blocklist: ({})            // domain -> {hosts, added, note}  (/etc/omarchy-netwatch)
  property var accepted: []               // [{app, dest, title, t}]
  property var advice: ({})               // key -> advice result, or {busy: true}
  property string blockError: ""
  property bool blockBusy: false
  property var blockedStats: ({ domains: {} })   // attempts per blocked domain (30 days)
  property var blockedDetail: ({})               // one domain: apps + recent attempts
  property string blockedDetailDomain: ""
  property string panelTab: ""          // set by IPC showTab; the panels follow it
  property var panelRequest: ({})       // filter, range, or Log navigation from IPC
  property string collectorError: ""
  property int samplesInARow: 0          // samples since the collector last exited
  property int collectorFailures: 0      // exits in a row without a sample in between
  property bool stale: false             // the collector runs but has stopped sending samples
  property real collectorStartedAt: 0
  property bool socketScanFailed: false
  // One line when the numbers can't be trusted; empty when all is well.
  readonly property string problem: collectorError !== "" ? collectorError
    : stale ? (samplesInARow > 0 ? "The collector has stopped sending data" : "The collector hasn't sent a first sample") : ""
  // Alerts raised while no panel was open; the bar shows a mark until one is.
  property int unseen: 0
  property int panelsOpen: 0
  onPanelsOpenChanged: if (panelsOpen > 0) {
    unseen = 0
    // The helpers are installed from a terminal while the shell runs: look again.
    helperCheck.running = true
    appHelperCheck.running = true
    listHelperCheck.running = true
  }

  property var weatherHome: null
  readonly property var homeLocation: customHome || weatherHome
  readonly property bool running: collector.running
  readonly property var settingsAi: SettingsModel.backend(aiInfo, aiBackend)
  readonly property var settingsTriage: SettingsModel.backend(aiInfo, aiTriage)
  readonly property string settingsAiPrivacy: SettingsModel.aiPrivacy(settingsAi, settingsTriage,
    aiTriage, !aiChecked, aiBackend === "omarchy" || aiBackend === "auto")
  readonly property var settingsOverview: SettingsModel.overview({
    running: running, samples: samplesInARow, failures: collectorFailures,
    problem: collectorError ? "The collector reported an error" : problem, socketScanFailed: socketScanFailed,
    sourcesKnown: sourcesKnown, dns: dnsStatus, reverseDns: reverseDns, geo: geoStatus,
    helperChecked: blockHelperChecked, helperInstalled: blockHelperInstalled, aiChecked: aiChecked,
    cloudTriage: settingsTriage.available && !settingsTriage.local
  }, settingsAi)

  // ---- Formatting (shared by the widgets) ------------------------------------

  function rate(bytesPerSec) {
    var v = Math.max(0, Number(bytesPerSec) || 0)
    if (units === "bits") {
      v *= 8
      if (v >= 1e9) return (v / 1e9).toFixed(v >= 1e10 ? 0 : 1) + " Gb/s"
      if (v >= 1e6) return (v / 1e6).toFixed(v >= 1e7 ? 0 : 1) + " Mb/s"
      if (v >= 1e3) return Math.round(v / 1e3) + " kb/s"
      return Math.round(v) + " b/s"
    }
    return size(v) + "/s"
  }

  // Short form for the bar, always 4 characters ("   0", "1.2K", "133K",
  // "9.9M", " 12M") so the bar widget never changes width.
  function shortRate(bytesPerSec) {
    var v = Math.max(0, Number(bytesPerSec) || 0) * (units === "bits" ? 8 : 1)
    var s
    if (v < 999.5) s = String(Math.round(v))
    else if (v < 9.95e3) s = (v / 1e3).toFixed(1) + "K"
    else if (v < 999.5e3) s = Math.round(v / 1e3) + "K"
    else if (v < 9.95e6) s = (v / 1e6).toFixed(1) + "M"
    else if (v < 999.5e6) s = Math.round(v / 1e6) + "M"
    else if (v < 9.95e9) s = (v / 1e9).toFixed(1) + "G"
    else s = Math.min(999, Math.round(v / 1e9)) + "G"
    return ("    " + s).slice(-4)
  }

  function size(bytes) {
    var v = Math.max(0, Number(bytes) || 0)
    if (v >= 1e12) return (v / 1e12).toFixed(1) + " TB"
    if (v >= 1e9) return (v / 1e9).toFixed(v >= 1e10 ? 0 : 1) + " GB"
    if (v >= 1e6) return (v / 1e6).toFixed(v >= 1e7 ? 0 : 1) + " MB"
    if (v >= 1e3) return Math.round(v / 1e3) + " KB"
    return Math.round(v) + " B"
  }

  // ---- Settings I/O --------------------------------------------------------------

  function setSetting(name, value) {
    if (name === "barDisplay" && ["speeds", "graph", "icon"].indexOf(value) < 0) return
    if (name === "units" && ["bytes", "bits"].indexOf(value) < 0) return
    if (name === "interval") value = Math.max(1, Math.min(10, Number(value) || 2))
    if (name === "uploadAlertMb") value = Math.max(0, Math.round(Number(value) || 0))
    if (name === "aiBackend") backendsProc.running = true
    var changed = JSON.stringify(root[name]) !== JSON.stringify(value)
    root[name] = value
    settingsFile.setText(JSON.stringify({
      interval: interval, hideLan: hideLan, reverseDns: reverseDns, barDisplay: barDisplay, units: units, home: customHome,
      notifyNew: notifyNew, notifyBlocked: notifyBlocked, mutedApps: mutedApps, uploadAlertMb: uploadAlertMb,
      defaultTab: defaultTab, aiBackend: aiBackend, aiModel: aiModel,
      aiTriage: aiTriage, aiTriageModel: aiTriageModel, cveWatch: cveWatch,
      hideHelperNotice: hideHelperNotice
    }, null, 2) + "\n")
    if (changed && (name === "interval" || name === "hideLan" || name === "reverseDns" || name === "uploadAlertMb")) restart()
  }

  function cleanList(list) {
    var clean = []
    for (var i = 0; i < list.length; i++) {
      var t = String(list[i]).trim()
      if (t !== "" && clean.indexOf(t) < 0) clean.push(t)
    }
    return clean
  }

  function homePoint(name, lat, lon) {
    if (typeof lat !== "number" || typeof lon !== "number" || !(lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180))
      return null
    return { name: typeof name === "string" && name ? name.slice(0, 100) : "Home", lat: lat, lon: lon }
  }

  function isMuted(app) { return mutedApps.indexOf(app) >= 0 }
  function muteApp(app) { if (app && !isMuted(app)) setSetting("mutedApps", mutedApps.concat([String(app)])) }
  function unmuteApp(app) { setSetting("mutedApps", mutedApps.filter(function(a) { return a !== app })) }

  function loadSettings(text) {
    var s = {}
    try { s = JSON.parse(text) } catch (e) { s = {} }
    if (!s || typeof s !== "object" || Array.isArray(s)) s = {}
    if (s.interval > 0) interval = Math.max(1, Math.min(10, s.interval))
    if (typeof s.hideLan === "boolean") hideLan = s.hideLan
    if (typeof s.reverseDns === "boolean") reverseDns = s.reverseDns
    if (["speeds", "graph", "icon"].indexOf(s.barDisplay) >= 0) barDisplay = s.barDisplay
    if (["bytes", "bits"].indexOf(s.units) >= 0) units = s.units
    customHome = s.home ? homePoint(s.home.name, s.home.lat, s.home.lon) : null
    if (typeof s.notifyNew === "boolean") notifyNew = s.notifyNew
    if (typeof s.notifyBlocked === "boolean") notifyBlocked = s.notifyBlocked
    if (Array.isArray(s.mutedApps)) mutedApps = cleanList(s.mutedApps.filter(function(t) { return typeof t === "string" }))
    if (typeof s.uploadAlertMb === "number" && s.uploadAlertMb >= 0) uploadAlertMb = Math.round(s.uploadAlertMb)
    // CVEs and Analyse were tabs of their own before they became Security.
    if (s.defaultTab === "cves" || s.defaultTab === "analyse") defaultTab = "security"
    else if (tabs.indexOf(s.defaultTab) >= 0) defaultTab = s.defaultTab
    if (typeof s.aiBackend === "string" && s.aiBackend !== "") aiBackend = s.aiBackend
    if (typeof s.aiModel === "string") aiModel = s.aiModel
    if (["off", "ollama", "claude"].indexOf(s.aiTriage) >= 0) aiTriage = s.aiTriage
    if (typeof s.aiTriageModel === "string") aiTriageModel = s.aiTriageModel
    if (typeof s.hideHelperNotice === "boolean") hideHelperNotice = s.hideHelperNotice
    if (Array.isArray(s.cveWatch)) cveWatch = s.cveWatch.filter(function(t) { return typeof t === "string" && t.trim() !== "" })
  }

  // ---- CVEs ----------------------------------------------------------------------

  function setWatchlist(list) {
    var clean = cleanList(list.map(function(t) { return String(t).toLowerCase() }))
    if (JSON.stringify(clean) === JSON.stringify(cveWatch)) return
    setSetting("cveWatch", clean)
    loadCveFeed()
  }

  property bool cveReloadWanted: false   // the watchlist changed while a feed was loading

  function loadCveFeed() {
    if (cveLoading) { cveReloadWanted = true; return }
    cveReloadWanted = false
    cveError = ""
    cveLoading = true
    var cmd = [root.binDir + "/netwatch-cve", "feed", "--limit", "60"]
    for (var i = 0; i < cveWatch.length; i++) cmd.push("--watch=" + cveWatch[i])  // "=": may start with "-"
    cveFeedProc.command = cmd
    cveFeedProc.running = true
  }

  function cveSearch(query) {
    cveSearchProc.latest++
    cveSearchProc.pending = null
    cveResults = null
    cveError = ""
    if (!query || query.trim() === "") { cveSearching = false; return }
    cveSearching = true
    var cmd = [root.binDir + "/netwatch-cve", "search", "--limit", "40", "--", query.trim()]
    if (cveSearchProc.running) { cveSearchProc.pending = cmd; return }
    cveSearchProc.active = cveSearchProc.latest
    cveSearchProc.command = cmd
    cveSearchProc.running = true
  }

  // Non-destructive scan of THIS machine for one CVE: read installed package
  // versions and compare them to the CVE's ranges. One at a time; results kept
  // per CVE id so a card can show its own verdict.
  property var cveDetections: ({})
  property string cveDetectingId: ""

  function cveDetect(id) {
    if (!id || cveDetectingId !== "") return
    cveDetectingId = id
    cveDetectProc.targetId = id
    cveDetectProc.command = [root.binDir + "/netwatch-cve", "detect", "--", id]
    cveDetectProc.running = true
  }

  // AI analysis of a CVE against this machine's scan (inference-only backend).
  property var cveAnalyses: ({})
  property string cveAnalysingId: ""

  function cveAnalyse(id) {
    if (!id || cveAnalysingId !== "") return
    cveAnalysingId = id
    cveAnalyseProc.targetId = id
    cveAnalyseProc.command = [root.binDir + "/netwatch-cve", "analyze",
                              "--backend=" + aiBackend, "--model=" + aiModel, "--", id]
    cveAnalyseProc.running = true
  }

  function restart() {
    restartTimer.restart()   // first, so the exit below isn't counted as a failure
    samplesInARow = 0
    collector.running = false
  }

  function updateDatabases() {
    dbProc.running = true
  }

  function refreshSettingsStatus() {
    backendsProc.running = true
  }

  function analyse(since) {
    if (analysing) return
    var span = Math.max(60, Math.round(Number(since) || 86400))
    analyseProc.command = [root.binDir + "/netwatch-analyze", "--since", String(span),
                           "--backend=" + aiBackend, "--model=" + aiModel,
                           "--triage=" + aiTriage, "--triage-model=" + aiTriageModel]
    analysisError = ""
    analysisStage = "reading"
    analysisStarted = Date.now()
    announceReview = true
    analysing = true
    analyseProc.running = true
  }

  // Label of the AI that "omarchy" resolves to, for the UI.
  function aiLabel(id) {
    var list = aiInfo.backends || []
    if (id === "omarchy") {
      var agent = aiInfo.omarchyAgent || ""
      return "Omarchy default" + (agent ? " (" + agent + (aiInfo.omarchySupported ? "" : ", not supported: first available") + ")" : "")
    }
    for (var i = 0; i < list.length; i++) if (list[i].id === id) return list[i].label
    return id
  }

  // Registrable part of a hostname: 8.stg.html-load.com -> html-load.com.
  function siteOf(name) {
    var parts = String(name).toLowerCase().replace(/\.$/, "").split(".")
    if (parts.length >= 3 && ["co", "com", "org", "net", "ac", "gov", "edu"].indexOf(parts[parts.length - 2]) >= 0
        && parts[parts.length - 1].length === 2)
      return parts.slice(-3).join(".")
    return parts.slice(-2).join(".")
  }

  // Domains mentioned in a finding's destination ("filen-1.net / filen.io" -> both).
  function domainsIn(text) {
    var found = String(text || "").toLowerCase().match(/[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]{1,62}/g) || []
    var out = []
    for (var i = 0; i < found.length; i++) {
      var s = siteOf(found[i])
      if (out.indexOf(s) < 0) out.push(s)
    }
    return out
  }

  function isBlocked(domain) { return Object.prototype.hasOwnProperty.call(blocklist, domain) }

  // Connection attempts to a blocked domain (recorded by the collector's sinkhole).
  function hitsFor(domain) {
    var map = blockedStats.domains || {}
    var d = Object.prototype.hasOwnProperty.call(map, domain) ? map[domain] : null
    return { hits: d ? d.attempts : 0, last: d ? d.last : 0 }
  }

  // ---- Blocklists (netwatch-lists): on|off ID, allow|disallow DOMAIN ----
  function changeList(verb, name) {
    if (!listHelperInstalled) return
    if ((verb === "allow" || verb === "disallow") && !isHostname(name)) { blockError = "Not a domain name: " + String(name).slice(0, 80); return }
    blockQueue = blockQueue.concat([{ list: [verb, name] }]).slice(0, 20)
    nextBlock()
  }

  // ---- Blocking for one program (netwatch-apps) ----
  function programOf(exe) { return String(exe).split("/").pop() }

  function appRule(exe, kind, dest) {
    for (var i = 0; i < appRules.length; i++) {
      var r = appRules[i]
      if (r.exe === exe && r.kind === kind && r.dest === dest) return r
    }
    return null
  }

  function appHits(id) {
    var s = (appStatus.rules || {})[id]
    return { hits: s ? s.attempts : 0, last: s ? s.last : 0 }
  }

  // kind: "all" (dest and ips unused), "domain", or "ips" (dest is only the label).
  function blockApp(exe, kind, dest, ips) {
    if (!appHelperInstalled || !exe) return
    var args = ["block", exe, kind]
    if (kind !== "all") args = args.concat([dest], (ips || []).slice(0, 200))
    queueApp(args)
  }

  function unblockApp(id) { if (appHelperInstalled) queueApp(["unblock", id]) }

  function queueApp(args) {
    blockQueue = blockQueue.concat([{ app: args }]).slice(0, 20)
    nextBlock()
  }

  function refreshBlocked() {
    appStatusFile.reload()
    listStatusFile.reload()
    if (blockedStatsProc.running) return
    blockedStatsProc.command = [root.binDir + "/netwatch-query", "--blocked", "--since", String(30 * 86400), "--limit", "1"]
    blockedStatsProc.running = true
  }

  function loadBlockedDetail(domain) {
    blockedDetailDomain = domain
    if (domain === "") { blockedDetail = {}; return }
    var cmd = [root.binDir + "/netwatch-query", "--blocked", "--domain=" + domain,
               "--since", String(30 * 86400), "--limit", "40"]
    if (blockedDetailProc.running) { blockedDetailProc.pending = cmd; blockedDetailProc.pendingDomain = domain; return }  // started from onExited
    blockedDetailProc.domain = domain
    blockedDetailProc.command = cmd
    blockedDetailProc.running = true
  }

  // Hostnames under a domain that Netwatch has seen (DNS helper + open connections).
  function hostsFor(domain) {
    var out = Object.create(null)
    function norm(v) { return String(v || "").trim().toLowerCase().replace(/\.+$/, "") }
    var ips = dnsFile.ips || {}
    if (typeof ips !== "object" || Array.isArray(ips)) ips = {}
    for (var ip in ips) {
      var n = norm(ips[ip] && ips[ip].name)
      if (n && (n === domain || n.endsWith("." + domain))) out[n] = true
    }
    for (var i = 0; i < conns.length; i++) {
      var d = norm(conns[i].domain)
      if (d && (d === domain || d.endsWith("." + domain))) out[d] = true
    }
    out["www." + domain] = true
    // These names come from the network: only plain hostnames go to the helper.
    return Object.keys(out).filter(function(h) { return h !== domain && root.isHostname(h) }).slice(0, 200)
  }

  // The helper checks every name again; this keeps junk (and anything that
  // could be read as an option) out of its command line in the first place.
  function isHostname(name) {
    return typeof name === "string" && name.length <= 253
      && /^(?!-)([a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$/.test(name) && name.indexOf("\n") < 0
  }

  // Every change is one pkexec call and asks for the password (auth_admin, not
  // remembered): several domains blocked together are one call and one prompt.
  property var blockQueue: []

  function block(domain, note) {
    blockMany([domain], note)
  }

  function blockMany(domains, note) {
    if (!blockHelperInstalled) return
    var wanted = (domains || []).map(function(d) { return String(d).trim().toLowerCase().replace(/\.+$/, "") })
      .filter(function(d, i, all) { return all.indexOf(d) === i && !isBlocked(d) }).slice(0, 50)
    if (wanted.length === 0) return
    var bad = wanted.filter(function(d) { return !isHostname(d) })
    if (bad.length > 0) { blockError = "Not a domain name: " + bad[0].slice(0, 80); return }
    blockQueue = blockQueue.concat([{ block: wanted, note: String(note || "").slice(0, 200) }]).slice(0, 20)
    nextBlock()
  }

  function nextBlock() {
    if (blockBusy || blockQueue.length === 0) return
    var job = blockQueue[0]
    blockQueue = blockQueue.slice(1)
    var cmd = ["pkexec", job.list ? listHelper : job.app ? appHelper : blockHelper]
    if (!job.unblock && !job.app && !job.list) dnsFile.refresh()
    if (job.list) {
      cmd = cmd.concat(job.list)
    } else if (job.app) {
      cmd = cmd.concat(job.app)
    } else if (job.unblock) {
      cmd = cmd.concat(["unblock", job.unblock])
    } else {
      cmd.push("block")
      for (var i = 0; i < job.block.length; i++) {
        if (i > 0) cmd.push("--also")
        cmd = cmd.concat([job.block[i]], hostsFor(job.block[i]))
      }
      if (job.note) cmd = cmd.concat(["--note", job.note])
    }
    blockError = ""
    blockBusy = true
    blockProc.command = cmd
    blockProc.running = true
  }

  function unblock(domain) {
    if (!blockHelperInstalled) return
    domain = String(domain).trim().toLowerCase()
    if (!isBlocked(domain)) return
    blockQueue = blockQueue.concat([{ unblock: domain }]).slice(0, 20)
    nextBlock()
  }

  // The review is written by an AI model that read hostnames and process names
  // from the network: keep only the shapes the panel expects, and a sane amount.
  function textList(v, max) {
    return Array.isArray(v) ? v.filter(function(x) { return typeof x === "string" || typeof x === "number" })
      .map(function(x) { return String(x).slice(0, 600) }).slice(0, max) : []
  }

  function cleanReport(a) {
    if (!a || typeof a !== "object" || Array.isArray(a)) return {}
    var out = Object.assign({}, a)
    out.findings = (Array.isArray(a.findings) ? a.findings : [])
      .filter(function(f) { return f && typeof f === "object" && !Array.isArray(f) }).slice(0, 30)
      .map(function(f) {
        var c = Object.assign({}, f)
        var keys = ["severity", "category", "title", "app", "dest", "evidence", "explanation", "recommendation"]
        for (var i = 0; i < keys.length; i++) c[keys[i]] = c[keys[i]] === undefined || c[keys[i]] === null ? "" : String(c[keys[i]]).slice(0, 2000)
        return c
      })
    out.privacy = (Array.isArray(a.privacy) ? a.privacy : [])
      .filter(function(p) { return p && typeof p === "object" && !Array.isArray(p) }).slice(0, 12)
      .map(function(p) {
        var c = {}
        var keys = ["app", "dest", "why"]
        for (var i = 0; i < keys.length; i++) c[keys[i]] = p[keys[i]] === undefined || p[keys[i]] === null ? "" : String(p[keys[i]]).slice(0, 2000)
        return c
      })
    out.notable = textList(a.notable, 12)
    out.stages = Array.isArray(a.stages) ? a.stages.filter(function(x) { return x && typeof x === "object" }).slice(0, 4) : []
    if (a.verdict !== undefined) out.verdict = String(a.verdict).slice(0, 40)
    if (a.summary !== undefined) out.summary = String(a.summary).slice(0, 4000)
    return out
  }

  function findingKey(app, dest) { return String(app) + "|" + String(dest) }

  function isAccepted(app, dest) {
    for (var i = 0; i < accepted.length; i++) if (accepted[i].app === app && accepted[i].dest === dest) return true
    return false
  }

  function accept(app, dest, title) {
    if (isAccepted(app, dest)) return
    accepted = [{ app: app, dest: dest, title: title || "", t: Date.now() / 1000 }].concat(accepted)
    saveDecisions()
  }

  function unaccept(app, dest) {
    accepted = accepted.filter(function(a) { return !(a.app === app && a.dest === dest) })
    saveDecisions()
  }

  function saveDecisions() {
    decisionsFile.setText(JSON.stringify({ accepted: accepted }, null, 2) + "\n")
  }

  // Ask the AI about one finding or blocked domain; result lands in advice[key].
  function ask(key, subject) {
    if (advice[key] && advice[key].busy) return
    var a = Object.assign({}, advice)
    a[key] = { busy: true }
    advice = a
    var proc = adviceComponent.createObject(root, { key: key })
    proc.command = [root.binDir + "/netwatch-analyze", "--advise", "--backend=" + aiBackend, "--model=" + aiModel]
    proc.input = JSON.stringify(subject)
    proc.running = true
  }

  function setAdvice(key, result) {
    var a = Object.assign({}, advice)
    // An AI answer: an object with text fields and lists of steps/alternatives, nothing else.
    var r = result && typeof result === "object" && !Array.isArray(result) ? Object.assign({}, result) : { ok: false, error: "no answer" }
    if (r.ok === true) {
      r.recommendation = String(r.recommendation || "").slice(0, 40)
      r.headline = String(r.headline || "").slice(0, 400)
      r.reasoning = String(r.reasoning || "").slice(0, 3000)
      r.impact = String(r.impact || "").slice(0, 1500)
      r.steps = textList(r.steps, 12)
      r.alternatives = textList(r.alternatives, 8)
    } else {
      r = { ok: false, error: String(r.error || "no answer").slice(0, 500) }
    }
    a[key] = r
    advice = a
  }

  function stopLearning() {
    if (collector.running) collector.write("stop-learning\n")
    learnUntil = Date.now() / 1000
  }

  // New destinations: up to 2 individual notifications a minute; anything beyond
  // that is collected and sent as one summary when the minute is over. Muted apps
  // raise none. An unusual upload always gets its own.
  property var notifyTimes: []
  property var pendingEvents: []
  property int overflowEvents: 0

  function handleEvents(events) {
    if (!events || events.length === 0) return
    var now = Date.now()
    notifyTimes = notifyTimes.filter(function(t) { return now - t < 60000 })
    for (var i = 0; i < events.length; i++) {
      var e = events[i]
      if (e.type === "upload") { notifyUpload(e); continue }
      if (!notifyNew || isMuted(e.app)) continue
      if (panelsOpen === 0) unseen += 1
      if (notifyTimes.length >= 2 || pendingEvents.length > 0) {
        if (pendingEvents.length < 50) pendingEvents = pendingEvents.concat([e])
        else overflowEvents++
        continue
      }
      notifyTimes = notifyTimes.concat([now])
      var where = [e.org, e.city, e.country].filter(function(v) { return !!v }).join(" · ")
      var site = e.domain ? siteOf(e.domain) : ""
      var actions = [["Show in log", "log"]]
      if (site !== "" && blockHelperInstalled) actions.push(["Block " + site, "block"])
      actions.push(["Mute " + e.app, "mute"])
      notify({
        glyph: "\u{F059F}", urgency: "normal", headline: e.app + " → " + e.dest,
        body: (e.domain && e.domain !== e.dest ? e.domain + "\n" : "") + (where ? where + "\n" : "") + e.ip + ":" + e.port,
        actions: actions, subject: [e.dest, e.app, site]
      })
    }
    if (pendingEvents.length > 0 && !summaryTimer.running) summaryTimer.start()
  }

  function flushPending() {
    if (pendingEvents.length === 0) return
    var list = pendingEvents, total = list.length + overflowEvents
    pendingEvents = []
    overflowEvents = 0
    notifyTimes = [Date.now()]
    notify({
      glyph: "\u{F059F}", urgency: "normal", headline: total + " new destinations",
      body: list.slice(0, 5).map(function(e) { return e.app + " → " + e.dest }).join("\n")
        + (total > 5 ? "\n\u2026 and " + (total - 5) + " more" : ""),
      actions: [["Show in log", "log"]], subject: ["", "", ""]
    })
  }

  Timer { id: summaryTimer; interval: 60000; onTriggered: root.flushPending() }

  function notifyUpload(e) {
    if (panelsOpen === 0) unseen += 1
    notify({
      glyph: "\u{F0552}", urgency: "critical", headline: e.app + " uploaded " + size(e.bytes),
      body: "In the last " + Math.round(e.window / 60) + " minutes, mostly to " + e.dest
        + (e.peak > 0 ? "\nIts most before: " + size(e.peak) : "\nIt never uploaded this much before"),
      actions: [["Show connections", "connections"], ["Show in log", "log"]], subject: [e.dest, e.app, ""]
    })
  }

  // An app that keeps trying a blocked domain is reported once a day per domain.
  property var blockedNotified: ({})

  function notifyBlockedAttempts(list) {
    if (!notifyBlocked) return
    var now = Date.now()
    for (var i = 0; i < list.length; i++) {
      var b = list[i]
      var prev = Object.prototype.hasOwnProperty.call(blockedNotified, b.domain) ? blockedNotified[b.domain] : 0
      if (now - prev < 86400000) continue
      blockedNotified[b.domain] = now
      notify({
        glyph: "\u{F0483}", urgency: "low", headline: b.app + " tried " + b.domain,
        body: "Blocked", actions: [["Show blocked", "blocked"]], subject: [b.domain, b.app, ""]
      })
    }
  }

  // The review takes minutes; say so when it's done and nobody is looking.
  property bool announceReview: false

  function reviewFinished() {
    if (!announceReview) return
    announceReview = false
    if (panelsOpen > 0) return
    var r = analysis || {}
    var n = r.findings ? r.findings.length : 0
    var failed = analysisError !== "" || r.ok === false
    notify({
      glyph: "\u{F06A9}", urgency: !failed && r.verdict === "suspicious" ? "critical" : "normal",
      headline: failed ? "Review failed" : "Review finished",
      body: failed ? (analysisError || r.error || "") : (r.verdict === "normal" || n === 0 ? "Looks normal"
        : (r.verdict === "suspicious" ? "Suspicious" : "Needs attention") + " · " + n + (n === 1 ? " finding" : " findings")),
      actions: [["Open", "security"]], subject: ["", "", ""]
    })
  }

  // Everything that varies goes after --with, each as one argument: never into a
  // command line. The buttons run bin/netwatch-open with a fixed first word.
  function notify(n) {
    // App and domain names end up in both texts, so UiText makes them safe as
    // positionals. Not --body-text: Omarchy 4.6 doesn't have it and sends nothing.
    var cmd = ["omarchy-notification-send", "--app-name", "Netwatch", "-g", n.glyph, "-u", n.urgency || "normal",
               UiText.notificationHeadline(n.headline), UiText.notificationBody(n.body)]
    var actions = n.actions || []
    for (var i = 0; i < actions.length; i++) cmd.push("--action", UiText.sharedText(actions[i][0]), root.binDir + "/netwatch-open", actions[i][1])
    if (actions.length > 0) cmd = cmd.concat(["--with"], (n.subject || ["", "", ""]).map(function(v) { return String(v || "") }))
    var proc = notifyComponent.createObject(root, { command: cmd })
    proc.running = true
  }

  function handleSample(line) {
    var d
    try { d = JSON.parse(line) } catch (e) { return }
    if (!d || typeof d !== "object" || !Array.isArray(d.conns) || !Array.isArray(d.apps)) return
    rxRate = d.rxRate || 0
    txRate = d.txRate || 0
    todayRx = d.todayRx || 0
    todayTx = d.todayTx || 0
    recentRx = d.recentRx || []
    recentTx = d.recentTx || []
    if (d.tenRx) { tenRx = d.tenRx; tenTx = d.tenTx }
    if (d.minuteRx) { minuteRx = d.minuteRx; minuteTx = d.minuteTx }
    conns = d.conns || []
    apps = d.apps || []
    if (d.learnUntil !== undefined) learnUntil = d.learnUntil
    if (d.blocked && d.blocked.length > 0) {
      notifyBlockedAttempts(d.blocked)
      refreshBlocked()
      if (blockedDetailDomain !== "") loadBlockedDetail(blockedDetailDomain)
    }
    handleEvents(d.events)
    var dns = d.dns || "missing"
    if (dnsStatus === "ok" && dns === "stale")
      notify({ glyph: "\u{F0026}", urgency: "low", headline: "Domain names have stopped",
               body: "The DNS helper is not writing. See Settings in the panel." })
    dnsStatus = dns
    geoStatus = d.geo || "missing"
    sourcesKnown = true
    socketScanFailed = d.socketScanOk === false
    lastSample = Date.now() / 1000
    collectorError = ""
    samplesInARow += 1
    if (samplesInARow >= 5) collectorFailures = 0  // one sample per restart is still a crash loop
    stale = false
  }

  // No sample for a while although the collector should be running.
  Timer {
    interval: 5000
    running: true
    repeat: true
    onTriggered: {
      var since = root.samplesInARow > 0 ? root.lastSample : root.collectorStartedAt
      root.stale = root.running && since > 0 && Date.now() / 1000 - since > Math.max(20, root.interval * 6)
    }
  }

  // ---- Processes and files -----------------------------------------------------

  Process {
    id: collector
    running: false
    command: [root.binDir + "/netwatch-collect", "--interval", String(root.interval),
              "--upload-alert-mb", String(root.uploadAlertMb)]
      .concat(root.hideLan ? ["--hide-lan"] : [])
      .concat(root.reverseDns ? [] : ["--no-rdns"])
    stdinEnabled: true
    stdout: SplitParser { onRead: function(line) { root.handleSample(line) } }
    stderr: StdioCollector {
      onStreamFinished: if (text.trim() !== "") root.collectorError = text.trim().split("\n").slice(-1)[0]
    }
    // Keep it running: restart a few seconds after an unexpected exit. The third
    // exit in a row without a sample is worth telling about, once.
    onRunningChanged: {
      if (running) { root.collectorStartedAt = Date.now() / 1000; root.stale = false; return }
      if (restartTimer.running) return
      root.samplesInARow = 0
      root.collectorFailures += 1
      if (root.collectorFailures === 3)
        root.notify({ glyph: "\u{F0026}", urgency: "critical", headline: "Netwatch has stopped collecting",
                      body: root.collectorError || "The collector keeps exiting." })
      restartTimer.restart()
    }
  }

  Timer {
    id: restartTimer
    interval: 3000
    onTriggered: collector.running = true
  }

  Component {
    id: notifyComponent
    Process { onRunningChanged: if (!running) destroy() }
  }

  Process {
    id: blockProc
    stdout: StdioCollector {
      onStreamFinished: {
        var r = {}
        try { r = JSON.parse(text) } catch (e) { r = {} }
        if (r.ok === false) root.blockError = r.error || "failed"
      }
    }
    onExited: function(code) {
      root.blockBusy = false
      // 126/127: pkexec was dismissed or not authorised. Any other failure:
      // the helper printed the reason (read above); stop the queue either way.
      if (code === 126 || code === 127) {
        root.blockError = "Not authorised (password dialog dismissed?)"
        root.blockQueue = []
      } else if (code !== 0) {
        if (!root.blockError) root.blockError = "The block helper failed (exit code " + code + ")"
        root.blockQueue = []
      }
      blocklistFile.reload()
      appRulesFile.reload()
      appStatusFile.reload()
      listConfigFile.reload()
      listStatusFile.reload()
      root.nextBlock()
    }
  }

  Process {
    id: blockedStatsProc
    stdout: StdioCollector { onStreamFinished: { try { root.blockedStats = JSON.parse(text) } catch (e) {} } }
  }

  Process {
    id: blockedDetailProc
    property var pending: null
    property string pendingDomain: ""
    property string domain: ""
    onExited: if (pending) { command = pending; domain = pendingDomain; pending = null; running = true }
    // Always a complete answer for the domain that was asked: no log yet, or a
    // failed query, is "nothing recorded", not a spinner that never ends.
    stdout: StdioCollector {
      onStreamFinished: {
        var d = null
        try { d = JSON.parse(text) } catch (e) {}
        if (!d || typeof d !== "object" || Array.isArray(d)) d = {}
        root.blockedDetail = {
          domain: blockedDetailProc.domain,
          apps: Array.isArray(d.apps) ? d.apps : [],
          recent: Array.isArray(d.recent) ? d.recent : []
        }
      }
    }
  }

  // Blocked attempts are shown in the panel only: refresh them while one is open.
  Timer { interval: 30000; running: root.panelsOpen > 0; repeat: true; triggeredOnStart: true; onTriggered: root.refreshBlocked() }

  Process {
    id: helperCheck
    command: ["test", "-x", root.blockHelper]
    onExited: function(code) { root.blockHelperInstalled = code === 0 }
    onRunningChanged: if (!running) root.blockHelperChecked = true
  }

  Process {
    id: appHelperCheck
    command: ["test", "-x", root.appHelper]
    onExited: function(code) { root.appHelperInstalled = code === 0 }
  }

  Process {
    id: listHelperCheck
    command: ["test", "-x", root.listHelper]
    onExited: function(code) { root.listHelperInstalled = code === 0 }
  }

  Component {
    id: adviceComponent
    Process {
      id: adviceProc
      property string key: ""
      property string input: ""
      property bool settled: false
      stdinEnabled: true
      onStarted: { write(input); stdinEnabled = false }
      stdout: StdioCollector {
        onStreamFinished: {
          var r
          try { r = JSON.parse(text) } catch (e) { r = { ok: false, error: "no answer" } }
          adviceProc.settled = true
          root.setAdvice(adviceProc.key, r)
        }
      }
      onRunningChanged: {
        if (!running) {
          if (!settled) {
            settled = true
            root.setAdvice(adviceProc.key, { ok: false, error: "no answer" })
          }
          destroy(1000)
        }
      }
    }
  }

  FileView {
    id: blocklistFile
    path: "/etc/omarchy-netwatch/blocklist.json"
    printErrors: false
    watchChanges: true
    onFileChanged: reload()
    onLoaded: { try { root.blocklist = JSON.parse(text()).domains || {} } catch (e) { root.blocklist = {} } }
    onLoadFailed: root.blocklist = ({})
  }

  FileView {
    id: appRulesFile
    path: "/etc/omarchy-netwatch/apps.json"
    printErrors: false
    watchChanges: true
    onFileChanged: reload()
    onLoaded: {
      try {
        var rules = JSON.parse(text()).rules
        root.appRules = (Array.isArray(rules) ? rules : []).filter(function(r) {
          return r && typeof r.id === "string" && typeof r.exe === "string" && typeof r.dest === "string"
        })
      } catch (e) { root.appRules = [] }
    }
    onLoadFailed: root.appRules = []
  }

  FileView {
    id: appStatusFile
    path: "/run/omarchy-netwatch-apps/status.json"
    printErrors: false
    onLoaded: { try { root.appStatus = JSON.parse(text()) || {} } catch (e) { root.appStatus = {} } }
    onLoadFailed: root.appStatus = ({})
  }

  FileView {
    id: listConfigFile
    path: "/etc/omarchy-netwatch/lists.json"
    printErrors: false
    watchChanges: true
    onFileChanged: reload()
    onLoaded: {
      var d = {}
      try { d = JSON.parse(text()) || {} } catch (e) {}
      root.listConfig = { enabled: Array.isArray(d.enabled) ? d.enabled : [], allow: Array.isArray(d.allow) ? d.allow : [] }
    }
    onLoadFailed: root.listConfig = ({ enabled: [], allow: [] })
  }

  FileView {
    id: listStatusFile
    path: "/run/omarchy-netwatch-lists/status.json"
    printErrors: false
    onLoaded: {
      var d = {}
      try { d = JSON.parse(text()) || {} } catch (e) {}
      root.listStatus = { lists: d.lists || {}, recent: Array.isArray(d.recent) ? d.recent : [] }
    }
    onLoadFailed: root.listStatus = ({ lists: {}, recent: [] })
  }

  FileView {
    id: dnsFile
    property var ips: ({})
    path: "/run/omarchy-netwatch/dns.json"
    printErrors: false
    // The names are only used to list the hosts under a domain being blocked,
    // so they are read at that moment and not on a timer.
    function refresh() {
      reload()
      waitForJob()
      try { ips = JSON.parse(text()).ips || {} } catch (e) { ips = {} }
    }
  }

  FileView {
    id: decisionsFile
    path: root.home + "/.local/state/omarchy-netwatch/decisions.json"
    printErrors: false
    atomicWrites: true
    onLoaded: {
      try {
        var d = JSON.parse(text())
        root.accepted = (Array.isArray(d.accepted) ? d.accepted : []).filter(function(a) {
          return a && typeof a === "object" && !Array.isArray(a) && typeof a.app === "string" && typeof a.dest === "string"
        })
      } catch (e) { root.accepted = [] }
    }
  }

  Process {
    id: cveFeedProc
    stdout: StdioCollector {
      onStreamFinished: {
        try { var d = JSON.parse(text); if (d.ok) root.cveFeed = d; else root.cveError = d.error || "CVE feed failed" }
        catch (e) { root.cveError = "Could not read the CVE feed" }
        root.cveLoading = false
      }
    }
    stderr: StdioCollector { onStreamFinished: if (text.trim() !== "") root.cveError = text.trim().split("\n").slice(-1)[0] }
    onExited: { root.cveLoading = false; if (root.cveReloadWanted) root.loadCveFeed() }
  }

  Process {
    id: cveSearchProc
    property var pending: null
    property int latest: 0
    property int active: 0
    stdout: StdioCollector {
      onStreamFinished: {
        if (cveSearchProc.active !== cveSearchProc.latest) return
        try { var d = JSON.parse(text); if (d.ok) root.cveResults = d.items || []; else root.cveError = d.error || "search failed" }
        catch (e) { root.cveError = "Could not read the search result" }
      }
    }
    stderr: StdioCollector { onStreamFinished: if (cveSearchProc.active === cveSearchProc.latest && text.trim() !== "") root.cveError = text.trim().split("\n").slice(-1)[0] }
    onExited: {
      if (pending) { active = latest; command = pending; pending = null; running = true }
      else root.cveSearching = false
    }
  }

  Process {
    id: cveDetectProc
    property string targetId: ""
    stdout: StdioCollector {
      onStreamFinished: {
        var id = cveDetectProc.targetId || root.cveDetectingId
        if (!id) return
        try {
          var d = JSON.parse(text)
          var next = Object.assign({}, root.cveDetections)
          next[id] = d.ok ? d : { ok: false, error: d.error || "scan failed" }
          root.cveDetections = next
        } catch (e) {
          var n2 = Object.assign({}, root.cveDetections)
          n2[id] = { ok: false, error: "Could not read the scan result" }
          root.cveDetections = n2
        }
      }
    }
    stderr: StdioCollector { onStreamFinished: if (text.trim() !== "") root.cveError = text.trim().split("\n").slice(-1)[0] }
    onExited: root.cveDetectingId = ""
  }

  Process {
    id: cveAnalyseProc
    property string targetId: ""
    stdout: StdioCollector {
      onStreamFinished: {
        var id = cveAnalyseProc.targetId || root.cveAnalysingId
        if (!id) return
        var next = Object.assign({}, root.cveAnalyses)
        try {
          var d = JSON.parse(text)
          next[id] = d.ok ? d : { ok: false, error: d.error || "analysis failed" }
        } catch (e) {
          next[id] = { ok: false, error: "Could not read the analysis" }
        }
        root.cveAnalyses = next
      }
    }
    stderr: StdioCollector { onStreamFinished: if (text.trim() !== "") root.cveError = text.trim().split("\n").slice(-1)[0] }
    onExited: root.cveAnalysingId = ""
  }

  Process {
    id: analyseProc
    stdout: SplitParser { onRead: function(line) { if (line.indexOf("@stage ") === 0) root.analysisStage = line.slice(7).trim() } }
    stderr: StdioCollector { onStreamFinished: if (text.trim() !== "") root.analysisError = text.trim().split("\n").slice(-1)[0] }
    onExited: function(exitCode) {
      // Killed before it could write a report: the file still holds the previous
      // review, which must not be announced as this one.
      if (exitCode !== 0 && root.analysisError === "") root.analysisError = "The review stopped before it finished"
      root.analysing = false; root.analysisStage = ""; reportFile.reload()
    }
  }

  Process {
    id: backendsProc
    property var result: null
    command: [root.binDir + "/netwatch-analyze", "--backends"]
    stdout: StdioCollector {
      onStreamFinished: {
        if (text.length > 16384) return
        try {
          var info = JSON.parse(text)
          if (info && Array.isArray(info.backends)) backendsProc.result = info
        } catch (e) {}
      }
    }
    onExited: function(code, status) {
      if (code !== 0 || status !== 0) result = null
    }
    onRunningChanged: {
      if (running) {
        root.aiChecked = false
        result = null
      } else {
        root.aiInfo = result || {backends: []}
        root.aiChecked = true
      }
    }
  }

  FileView {
    id: reportFile
    path: root.home + "/.local/state/omarchy-netwatch/analysis.json"
    printErrors: false
    onLoaded: {
      var a = {}
      try { a = JSON.parse(text()) } catch (e) { a = {} }
      root.analysis = root.cleanReport(a)
      root.reviewFinished()
    }
    onLoadFailed: root.reviewFinished()
  }

  Process {
    id: dbProc
    command: [root.binDir + "/netwatch-update-db"]
    onExited: root.restart()
  }

  FileView {
    id: settingsFile
    path: root.settingsPath
    printErrors: false
    atomicWrites: true
    onLoaded: root.loadSettings(text())
  }

  FileView {
    id: weatherFile
    path: root.weatherPath
    printErrors: false
    watchChanges: true
    onFileChanged: reload()
    onLoaded: {
      var w = {}
      try { w = JSON.parse(text()) } catch (e) { w = {} }
      root.weatherHome = w ? root.homePoint(w.name, w.latitude, w.longitude) : null
    }
  }

  Component.onCompleted: {
    if (root.home === "") return
    settingsFile.reload()
    weatherFile.reload()
    reportFile.reload()
    backendsProc.running = true
    blocklistFile.reload()
    appRulesFile.reload()
    listConfigFile.reload()
    decisionsFile.reload()
    helperCheck.running = true
    appHelperCheck.running = true
    listHelperCheck.running = true
    startTimer.start()
  }

  // Give the settings a moment to load so the collector starts with them.
  Timer { id: startTimer; interval: 400; onTriggered: collector.running = true }

  // omarchy-shell jvdp.netwatch <method>
  IpcHandler {
    target: "jvdp.netwatch"

    function restart(): void { root.restart() }
    // omarchy-shell jvdp.netwatch showTab map  (then: omarchy-shell shell toggle jvdp.netwatch)
    function showTab(name: string): void { root.panelTabStamp = Date.now(); root.panelTab = ""; root.panelTab = name }
    function openLog(destination: string, app: string): void {
      root.panelTabStamp = Date.now()
      root.panelRequest = { log: true, query: destination, app: app }
    }
    function analyse(hours: int): void { root.analyse(hours * 3600) }
    function block(domain: string): void { root.block(domain, "") }
    function unblock(domain: string): void { root.unblock(domain) }
    function search(text: string): void { root.panelRequest = { query: text } }
    function selectApp(name: string): void { root.panelRequest = { app: name } }
    function range(name: string): void { root.panelRequest = { range: name } }
    function updateDatabases(): void { root.updateDatabases() }
    function stopLearning(): void { root.stopLearning() }
    function muteApp(name: string): void { root.muteApp(name) }
    function unmuteApp(name: string): void { root.unmuteApp(name) }
    function status(): string {
      return JSON.stringify({
        running: collector.running, rxRate: root.rxRate, txRate: root.txRate,
        todayRx: root.todayRx, todayTx: root.todayTx, connections: root.conns.length,
        apps: root.apps.length, dns: root.dnsStatus, geo: root.geoStatus, error: root.problem
      })
    }
  }
}
