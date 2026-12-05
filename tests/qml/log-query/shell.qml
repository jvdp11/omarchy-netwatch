import QtQuick
import Quickshell

ShellRoot {
  id: fixture
  readonly property string program: Quickshell.env("NETWATCH_TEST_PROGRAM")
  property string step: "latest"
  property bool secondDone: false

  function check(condition, message) {
    if (condition) return true
    console.error(message)
    Qt.exit(1)
    return false
  }

  function requestLatest() {
    first.request(604800, "-app", "latest", "domain", "-host")
  }

  LogQuery {
    id: first
    program: fixture.program
    onResponseChanged: {
      const data = response.data
      if (fixture.step === "latest") {
        if (!fixture.check(response.key === first.key(604800, "-app", "latest", "domain", "-host")
                           && data.ok && data.recent[0].id === "latest", "stale result or incorrect argv")) return
        fixture.step = "missing"
        Qt.callLater(function() { first.request(3600, "", "missing", "", "") })
      } else if (fixture.step === "missing") {
        if (!fixture.check(data.code === "missing", "missing history not distinguished")) return
        fixture.step = "malformed"
        Qt.callLater(function() { first.request(3600, "", "malformed", "", "") })
      } else if (fixture.step === "malformed") {
        if (!fixture.check(data.code === "query_failed", "malformed data not rejected")) return
        fixture.step = "failed-start"
        Qt.callLater(function() {
          first.program = fixture.program + ".absent"
          first.request(3600, "", "absent", "", "")
        })
      } else if (fixture.step === "failed-start") {
        if (!fixture.check(data.code === "query_failed", "failed start not reported")) return
        fixture.step = "timeout"
        Qt.callLater(function() {
          first.program = fixture.program
          first.deadline.interval = 500
          first.request(3600, "", "timeout", "", "")
        })
      } else if (fixture.step === "timeout") {
        if (!fixture.check(data.code === "query_failed", "hung query not stopped")) return
        fixture.step = "oversized"
        Qt.callLater(function() {
          first.deadline.interval = 10000
          first.request(3600, "", "oversized", "", "")
        })
      } else if (fixture.step === "oversized") {
        if (!fixture.check(data.code === "query_failed", "oversized output not stopped")) return
        fixture.step = "retry"
        Qt.callLater(function() {
          fixture.requestLatest()
        })
      } else if (fixture.step === "retry") {
        if (!fixture.check(secondDone && data.ok && data.recent[0].id === "latest", "retry failed")) return
        fixture.step = "empty"
        Qt.callLater(function() { first.request(3600, "", "empty", "", "") })
      } else if (fixture.step === "empty") {
        if (!fixture.check(data.code === "query_failed", "stdout reused across requests")) return
        Qt.callLater(function() {
          if (fixture.check(!first.busy && !second.busy, "query remained busy")) Qt.exit(0)
        })
      }
    }
  }

  LogQuery {
    id: second
    program: fixture.program
    onResponseChanged: {
      if (fixture.check(response.data.ok && response.data.recent[0].id === "second", "cross-panel result"))
        fixture.secondDone = true
    }
  }

  Component.onCompleted: {
    first.request(3600, "", "slow", "", "")
    first.request(86400, "", "intermediate", "", "")
    requestLatest()
    second.request(3600, "", "second", "", "")
  }
}
