import QtQuick
import Quickshell.Io

// Each panel owns its filters and its result. Only the newest request can publish.
QtObject {
  id: root
  property string program: ""
  readonly property var result: response.data
  readonly property string resultKey: response.key
  readonly property bool busy: latest !== null
  readonly property int outputLimit: 2 * 1024 * 1024

  property var response: ({ key: "", data: {} })
  property var latest: null
  property var active: null
  property bool hasOutput: false

  function key(seconds, app, search, kind, value) {
    return JSON.stringify([seconds, app, search, kind, value])
  }

  function request(seconds, app, search, kind, value) {
    if (!program) return
    const filterKey = key(seconds, app, search, kind, value)
    if (latest && latest.key === filterKey) return
    // Keep connection metadata out of the process list and startup diagnostics.
    latest = {
      key: filterKey,
      command: [program, "--since", String(seconds), "--filters-stdin"],
      payload: JSON.stringify({ app: app, search: search, kind: kind, value: value }) + "\n"
    }
    startLatest()
  }

  function startLatest() {
    if (active || !latest) return
    active = latest
    hasOutput = false
    queryProcess.command = active.command
    queryProcess.stdinEnabled = true
    deadline.restart()
    queryProcess.running = true
  }

  function finish(data) {
    if (!active) return
    deadline.stop()
    if (active === latest) {
      response = { key: active.key, data: data }
      latest = null
    }
    active = null
    Qt.callLater(startLatest)
  }

  function failure() { return { ok: false, code: "query_failed" } }

  function stopQuery() {
    if (!queryProcess.running) finish(failure())
    // Never signal a process that has not acquired a PID.
    else if (queryProcess.processId > 0) queryProcess.signal(9)
    else queryProcess.running = false
  }

  function decode(text) {
    let data
    try { data = JSON.parse(text) } catch (_) { return failure() }
    if (data && data.ok === false && data.code === "missing") return { ok: false, code: "missing" }
    if (!data || data.ok !== true || !Array.isArray(data.recent) || !Array.isArray(data.apps)
        || !Array.isArray(data.dests) || !Array.isArray(data["new"])) return failure()
    return data
  }

  property Process queryProcess: Process {
    id: process
    stdout: StdioCollector {
      id: output
      waitForEnd: false
      onDataChanged: {
        root.hasOutput = true
        if (data.byteLength > root.outputLimit) root.stopQuery()
      }
    }
    onStarted: {
      process.write(root.active.payload)
      process.stdinEnabled = false
    }
    // Quickshell finishes collecting stdout before emitting exited. A failed
    // start only emits runningChanged with running false.
    onExited: function(exitCode, exitStatus) {
      root.finish(root.hasOutput && exitCode === 0 && exitStatus === 0 && output.data.byteLength <= root.outputLimit
        ? root.decode(output.text) : root.failure())
    }
    onRunningChanged: if (!running && root.active) root.finish(root.failure())
  }

  property Timer deadline: Timer {
    interval: 10000
    onTriggered: root.stopQuery()
  }
}
