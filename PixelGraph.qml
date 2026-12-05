import QtQuick

// Dot-matrix traffic history in the style of Omarchy's visualiser: download
// grows up and upload grows down from the middle, in square "pixels", each
// half on its own scale. Hover a column for its time and speeds.
//
// `rx`/`tx` are evenly spaced samples (oldest first) covering `span` seconds;
// they're averaged into as many columns as fit.
Item {
  id: root

  property var rx: []
  property var tx: []
  property real span: 300              // seconds covered by the samples
  property color rxColor: "white"
  property color txColor: "gray"
  property color textColor: "white"
  property string fontFamily: "monospace"
  property real fontSize: 10
  property int cell: 4                 // pixel size
  property int gap: 1
  property bool labels: true           // peaks, time axis, hover
  property bool peakLabels: true       // hide overlays when the caller provides a chart legend
  property var formatRate: function(v) { return Math.round(v) + "" }

  readonly property int pitch: cell + gap
  readonly property int columns: Math.max(1, Math.floor((width + gap) / pitch))
  readonly property real axisHeight: labels ? fontSize + 6 : 0
  readonly property real graphHeight: height - axisHeight
  readonly property int midGap: labels ? 3 : 1
  readonly property int halfRows: Math.max(1, Math.floor((graphHeight - midGap) / 2 / pitch))
  readonly property var cols: resample()
  readonly property real peakRx: peak(cols.rx)
  readonly property real peakTx: peak(cols.tx)
  property int hover: -1

  function resample() {
    var n = columns, out = { rx: [], tx: [] }
    function bucket(src) {
      var res = [], len = src.length
      if (len === 0) return res
      // Fewer samples than columns: one sample per column, right-aligned.
      if (len <= n) return src.slice()
      for (var c = 0; c < n; c++) {
        var a = Math.floor(c * len / n), b = Math.max(a + 1, Math.floor((c + 1) * len / n))
        var s = 0
        for (var i = a; i < b; i++) s += src[i]
        res.push(s / (b - a))
      }
      return res
    }
    out.rx = bucket(rx || [])
    out.tx = bucket(tx || [])
    return out
  }

  function peak(list) {
    var m = 0
    for (var i = 0; i < list.length; i++) m = Math.max(m, list[i])
    return m
  }

  function ago(seconds) {
    var s = Math.round(seconds)
    if (s < 60) return s + "s ago"
    if (s < 3600) return Math.round(s / 60) + "m ago"
    var h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60)
    return h + "h" + (m > 0 ? (m < 10 ? "0" : "") + m : "") + " ago"
  }

  function spanLabel(seconds) {
    function fmt(v) { return Math.abs(v - Math.round(v)) < 0.05 ? String(Math.round(v)) : v.toFixed(1) }
    return seconds >= 3600 ? "-" + fmt(seconds / 3600) + "h" : "-" + fmt(seconds / 60) + "m"
  }

  onColsChanged: canvas.requestPaint()
  onHoverChanged: canvas.requestPaint()
  onRxColorChanged: canvas.requestPaint()
  onTxColorChanged: canvas.requestPaint()
  onWidthChanged: canvas.requestPaint()
  onHeightChanged: canvas.requestPaint()

  Canvas {
    id: canvas
    width: parent.width
    height: root.graphHeight
    renderStrategy: Canvas.Cooperative

    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      var n = root.columns, p = root.pitch, c = root.cell, rows = root.halfRows
      var mid = Math.floor(height / 2)
      var rxs = root.cols.rx, txs = root.cols.tx
      var x0 = Math.floor(width - n * p + root.gap)   // right-aligned grid

      function level(v, pk) {
        if (!(v > 0) || !(pk > 0)) return 0
        return Math.max(1, Math.round(v / pk * rows))
      }

      for (var col = 0; col < n; col++) {
        var x = x0 + col * p
        // Data is right-aligned: column col shows sample (len - n + col).
        var ir = rxs.length - n + col, it = txs.length - n + col
        var lr = ir >= 0 ? level(rxs[ir], root.peakRx) : 0
        var lt = it >= 0 ? level(txs[it], root.peakTx) : 0
        var hot = col === root.hover

        for (var r = 0; r < rows; r++) {
          // Download: upwards from the middle.
          var yu = mid - Math.floor(root.midGap / 2) - (r + 1) * p + root.gap
          if (r < lr) {
            ctx.globalAlpha = (r === lr - 1 || hot) ? 1 : 0.62
            ctx.fillStyle = root.rxColor
          } else {
            ctx.globalAlpha = hot ? 0.16 : 0.06
            ctx.fillStyle = root.textColor
          }
          ctx.fillRect(x, yu, c, c)

          // Upload: downwards from the middle.
          var yd = mid + Math.ceil(root.midGap / 2) + r * p
          if (r < lt) {
            ctx.globalAlpha = (r === lt - 1 || hot) ? 1 : 0.62
            ctx.fillStyle = root.txColor
          } else {
            ctx.globalAlpha = hot ? 0.16 : 0.06
            ctx.fillStyle = root.textColor
          }
          ctx.fillRect(x, yd, c, c)
        }
      }
    }
  }

  // Peaks (each half has its own scale).
  Text {
    textFormat: Text.PlainText
    visible: root.labels && root.peakLabels
    anchors.left: parent.left
    anchors.top: parent.top
    text: "↓ " + root.formatRate(root.peakRx)
    color: root.rxColor
    font.family: root.fontFamily
    font.pixelSize: root.fontSize
    style: Text.Outline
    styleColor: Qt.rgba(0, 0, 0, 0.35)
  }
  Text {
    textFormat: Text.PlainText
    visible: root.labels && root.peakLabels
    anchors.left: parent.left
    anchors.bottom: canvas.bottom
    text: "↑ " + root.formatRate(root.peakTx)
    color: root.txColor
    font.family: root.fontFamily
    font.pixelSize: root.fontSize
    style: Text.Outline
    styleColor: Qt.rgba(0, 0, 0, 0.35)
  }

  // Time axis.
  Item {
    visible: root.labels
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.bottom: parent.bottom
    height: root.axisHeight

    Text {

      textFormat: Text.PlainText
      anchors.left: parent.left
      anchors.bottom: parent.bottom
      text: root.spanLabel(root.span)
      color: root.textColor
      opacity: 0.5
      font.family: root.fontFamily
      font.pixelSize: root.fontSize
    }
    Text {
      textFormat: Text.PlainText
      anchors.horizontalCenter: parent.horizontalCenter
      anchors.bottom: parent.bottom
      text: root.spanLabel(root.span / 2)
      color: root.textColor
      opacity: 0.5
      font.family: root.fontFamily
      font.pixelSize: root.fontSize
    }
    Text {
      textFormat: Text.PlainText
      anchors.right: parent.right
      anchors.bottom: parent.bottom
      text: "now"
      color: root.textColor
      opacity: 0.5
      font.family: root.fontFamily
      font.pixelSize: root.fontSize
    }
  }

  // Hover: column under the pointer.
  MouseArea {
    enabled: root.labels
    anchors.fill: canvas
    hoverEnabled: true
    onPositionChanged: function(m) {
      var x0 = root.width - root.columns * root.pitch + root.gap
      var col = Math.floor((m.x - x0) / root.pitch)
      root.hover = col >= 0 && col < root.columns ? col : -1
    }
    onExited: root.hover = -1
  }

  Rectangle {
    readonly property int ir: root.cols.rx.length - root.columns + root.hover
    readonly property int it: root.cols.tx.length - root.columns + root.hover
    visible: root.hover >= 0 && (ir >= 0 || it >= 0)
    color: Qt.rgba(0, 0, 0, 0.72)
    radius: 3
    width: hoverText.implicitWidth + 12
    height: hoverText.implicitHeight + 8
    x: Math.min(root.width - width, Math.max(0, root.width - (root.columns - root.hover) * root.pitch + 8))
    y: 2
    Text {
      textFormat: Text.PlainText
      id: hoverText
      anchors.centerIn: parent
      color: "white"
      font.family: root.fontFamily
      font.pixelSize: root.fontSize
      text: root.hover < 0 ? "" : root.ago((root.columns - 1 - root.hover) / Math.max(1, Math.min(root.columns, Math.max(root.cols.rx.length, 1))) * root.span)
        + "\n↓ " + root.formatRate(parent.ir >= 0 ? root.cols.rx[parent.ir] : 0)
        + "   ↑ " + root.formatRate(parent.it >= 0 ? root.cols.tx[parent.it] : 0)
    }
  }
}
