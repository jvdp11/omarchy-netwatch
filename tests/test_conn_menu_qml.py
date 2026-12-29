"""The right-click menu of a connection, clicked offscreen with stand-ins for the shell's parts."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WIDGET = (ROOT / "BarWidget.qml").read_text()
ROW = """import QtQuick
Rectangle {
  id: row
  property string text; property bool checked
  readonly property real contentWidth: label.implicitWidth + 40
  signal triggered()
  height: 24
  Text { id: label; text: row.text }
  MouseArea { anchors.fill: parent; onClicked: row.triggered() }
}
"""


class ConnMenuTests(unittest.TestCase):
    def test_right_click_opens_and_runs(self):
        runner = "/usr/lib/qt6/bin/qmltestrunner"
        if not os.path.isfile(runner):
            runner = shutil.which("qmltestrunner")
        if not runner:
            self.skipTest("Qt qmltestrunner is not installed")
        start = WIDGET.index("      QQC.Popup {\n        id: connMenu")
        menu = WIDGET[start:WIDGET.index("      Column {\n        id: column\n", start)]
        menu = menu.replace("Style.", "testStyle.").replace("Commons.Color.", "testColor.")
        fixture = """import QtQuick
import QtQuick.Controls as QQC
import QtTest
Item {
  id: root
  width: 400; height: 300
  property real rad: 0
  property var ran: []
  property var given: null
  QtObject { id: testStyle; function space(n) { return n } }
  QtObject { id: testColor; property QtObject popups: QtObject { property color background: "black"; property color border: "white" } }
  function connActions(m) {
    given = m
    return ["one", "two", "a longer choice for the third row"].map(t => ({ text: t, on: t === "two", run: () => root.ran.push(t) }))
  }
  Item {
    id: keyCatcher
    anchors.fill: parent
    ListModel { id: rows; ListElement { app: "curl"; dest: "a.example"; head: false } }
""" + menu + """
    Repeater {
      model: rows
      MouseArea {
        id: area
        required property var model
        objectName: "row"
        width: 400; height: 300
        acceptedButtons: Qt.LeftButton | Qt.RightButton
        onClicked: function(mouse) { if (mouse.button === Qt.RightButton) connMenu.show(area.model, area, mouse.x, mouse.y) }
      }
    }
  }
  TestCase {
    name: "ConnMenu"; when: windowShown
    function test_menu() {
      for (const at of [[20, 20], [395, 295]]) {
        root.ran = []
        mouseClick(root, at[0], at[1], Qt.RightButton)
        tryCompare(connMenu, "opened", true)
        rows.clear()                         // the row goes away while the menu is open
        compare(root.given.app + root.given.dest + root.given.head, "curla.examplefalse")
        wait(30)
        verify(connMenu.width > 160 && connMenu.height >= 72, connMenu.width + "x" + connMenu.height)
        verify(connMenu.x >= 0 && connMenu.x + connMenu.width <= 400, "x " + connMenu.x)
        verify(connMenu.y >= 0 && connMenu.y + connMenu.height <= 300, "y " + connMenu.y)
        mouseClick(root, connMenu.x + 30, connMenu.y + 4 + 36)
        compare(root.ran, ["two"])
        tryCompare(connMenu, "opened", false)
        rows.append({ app: "curl", dest: "a.example", head: false })
        wait(30)
      }
    }
  }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "PopupMenuRow.qml").write_text(ROW)
            path = pathlib.Path(tmp) / "tst_menu.qml"
            path.write_text(fixture)
            result = subprocess.run([runner, "-input", str(path)], text=True, capture_output=True, timeout=30,
                                    env=dict(os.environ, QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software"))
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertNotIn("Binding loop", output)


if __name__ == "__main__":
    unittest.main()
