import QtQuick
import qs.Commons
import qs.Ui
import "WorldMap.js" as World

// Pixel world map with live traffic. Land is a dot-matrix (finer as you zoom
// in); every place you're connected to gets a pixel trail from home, with
// "packets" flying along it while data flows (accent = download, foreground =
// upload). Scroll to zoom (around the pointer), drag to pan, ⟲ to reset.
// Hover a destination for details.
Item {
  id: root

  property var places: []
  property var homeLocation: null   // {name, lat, lon}
  property color landColor: "white"
  property color lineColor: "red"
  property color textColor: "white"
  property color tooltipBackground: "black"
  property string fontFamily: "monospace"
  property real fontSize: 11
  property bool animate: true
  property var formatSize: function(v) { return v + " B" }
  property var formatRate: function(v) { return v + " B/s" }

  // ---- View: zoom and centre ---------------------------------------------------
  readonly property real defaultLon: 10
  readonly property real defaultLat: (World.latTop + World.latBottom) / 2
  property real zoom: 1
  property real centerLon: defaultLon
  property real centerLat: defaultLat
  readonly property real maxZoom: 16
  // Degrees per pixel: at zoom 1 the whole map fits.
  readonly property real degPerPx: Math.max(360 / Math.max(1, width), (World.latTop - World.latBottom) / Math.max(1, height)) / zoom

  function px(lon) { return width / 2 + (lon - centerLon) / degPerPx }
  function py(lat) { return height / 2 - (lat - centerLat) / degPerPx }
  function lonAt(x) { return centerLon + (x - width / 2) * degPerPx }
  function latAt(y) { return centerLat - (y - height / 2) * degPerPx }

  function clampView() {
    var halfW = width / 2 * degPerPx, halfH = height / 2 * degPerPx
    centerLon = halfW >= 180 ? defaultLon : Math.max(-180 + halfW, Math.min(180 - halfW, centerLon))
    var span = World.latTop - World.latBottom
    centerLat = halfH * 2 >= span ? defaultLat : Math.max(World.latBottom + halfH, Math.min(World.latTop - halfH, centerLat))
  }

  function zoomAt(factor, x, y) {
    var lon = lonAt(x), lat = latAt(y)
    zoom = Math.max(1, Math.min(maxZoom, zoom * factor))
    centerLon = lon - (x - width / 2) * degPerPx
    centerLat = lat + (y - height / 2) * degPerPx
    clampView()
  }

  function resetView() {
    zoom = 1
    centerLon = defaultLon
    centerLat = defaultLat
  }

  readonly property real maxBytes: {
    var m = 1
    for (var i = 0; i < places.length; i++) m = Math.max(m, places[i].rx + places[i].tx)
    return m
  }

  property int hovered: -1
  property real phase: 0

  function repaintView() {
    land.requestPaint()
    traffic.requestPaint()
  }

  onZoomChanged: repaintView()
  onCenterLonChanged: repaintView()
  onCenterLatChanged: repaintView()
  onWidthChanged: { clampView(); repaintView() }
  onHeightChanged: { clampView(); repaintView() }
  onLandColorChanged: land.requestPaint()
  onLineColorChanged: traffic.requestPaint()
  onTextColorChanged: traffic.requestPaint()
  onHomeLocationChanged: traffic.requestPaint()
  onHoveredChanged: if (!frameTimer.running) traffic.requestPaint()
  onVisibleChanged: if (visible) repaintView()
  onPlacesChanged: if (!frameTimer.running) traffic.requestPaint()

  clip: true

  // ---- Land: dot matrix, repainted only when the view changes -------------------
  Canvas {
    id: land
    anchors.fill: parent
    renderStrategy: Canvas.Cooperative
    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      // Coarsen the grid until a cell is at least ~3.5 px, in powers of two.
      var cellDeg = World.step, step = 1
      while (cellDeg * step / root.degPerPx < 3.5 && step < 16) step *= 2
      var cellPx = cellDeg * step / root.degPerPx
      var size = Math.max(1, Math.floor(cellPx - (cellPx > 5 ? 1.5 : 1)))
      var lonMin = root.lonAt(0), lonMax = root.lonAt(width)
      var latMax = root.latAt(0), latMin = root.latAt(height)
      var c0 = Math.max(0, Math.floor((lonMin + 180) / cellDeg / step))
      var c1 = Math.min(Math.ceil(World.cols / step), Math.ceil((lonMax + 180) / cellDeg / step) + 1)
      var r0 = Math.max(0, Math.floor((World.latTop - latMax) / cellDeg / step))
      var r1 = Math.min(Math.ceil(World.rows / step), Math.ceil((World.latTop - latMin) / cellDeg / step) + 1)

      for (var r = r0; r < r1; r++) {
        // Sample the middle source row of this coarse row.
        var src = Math.min(World.rows - 1, r * step + Math.floor(step / 2))
        var spans = World.spans[src]
        var landCols = {}
        for (var i = 0; i < spans.length; i += 2) {
          for (var c = Math.floor(spans[i] / step); c <= Math.floor((spans[i + 1] - 1) / step); c++) landCols[c] = true
        }
        var y = Math.round(root.py(World.latTop - r * step * cellDeg))
        for (var col = c0; col < c1; col++) {
          var x = Math.round(root.px(-180 + col * step * cellDeg))
          if (landCols[col]) {
            ctx.globalAlpha = 0.20
            ctx.fillStyle = root.landColor
            ctx.fillRect(x, y, size, size)
          } else {
            ctx.globalAlpha = 0.035
            ctx.fillStyle = root.landColor
            ctx.fillRect(x, y, Math.max(1, size - 1), Math.max(1, size - 1))
          }
        }
      }
    }
  }

  // ---- Traffic: pixel trails, flying packets, blinking places --------------------
  Canvas {
    id: traffic
    anchors.fill: parent
    renderStrategy: Canvas.Cooperative
    onPaint: {
      var ctx = getContext("2d")
      ctx.reset()
      var home = root.homeLocation
      var q = 2   // pixel grid for everything on this layer
      function snap(v) { return Math.round(v / q) * q }
      function dot(x, y, s, color, alpha) {
        ctx.globalAlpha = alpha
        ctx.fillStyle = color
        ctx.fillRect(snap(x - s / 2), snap(y - s / 2), s, s)
      }
      var hx = home ? root.px(home.lon) : 0, hy = home ? root.py(home.lat) : 0

      var list = root.places.slice().sort(function(a, b) { return (a.rx + a.tx) - (b.rx + b.tx) })
      for (var i = 0; i < list.length; i++) {
        var p = list[i]
        var x = root.px(p.lon), y = root.py(p.lat)
        var share = Math.sqrt((p.rx + p.tx) / root.maxBytes)
        var live = (p.rxRate + p.txRate) > 0
        var s = 2 + Math.round(share * 3) * 2       // 2, 4, 6 or 8 px

        if (home) {
          // Quadratic arc bending upwards, sampled as a dotted pixel trail.
          var mx = (hx + x) / 2, d = Math.sqrt((x - hx) * (x - hx) + (y - hy) * (y - hy))
          var my = (hy + y) / 2 - d * 0.25
          var steps = Math.min(128, Math.max(4, Math.floor(d / 7)))
          function at(t) {
            var u = 1 - t
            return { x: u * u * hx + 2 * u * t * mx + t * t * x, y: u * u * hy + 2 * u * t * my + t * t * y }
          }
          for (var k = 1; k < steps; k++) {
            var pt = at(k / steps)
            dot(pt.x, pt.y, share > 0.5 ? 4 : 2, root.lineColor, live ? 0.45 : 0.18)
          }
          // Packets: download flies to home, upload flies out, faster with more data.
          if (live && root.animate) {
            var speed = 0.25 + Math.min(1.2, Math.log(1 + (p.rxRate + p.txRate) / 1024) / 8)
            var n = p.rxRate + p.txRate > 1e6 ? 3 : (p.rxRate + p.txRate > 5e4 ? 2 : 1)
            for (var j = 0; j < n; j++) {
              var t = (root.phase * speed + j / n + i * 0.137) % 1
              if (p.rxRate > 0) {
                for (var tail = 0; tail < 3; tail++) {
                  var a = at(Math.max(0, 1 - t + tail * 0.025))
                  dot(a.x, a.y, 4, root.lineColor, 1 - tail * 0.3)
                }
              }
              if (p.txRate > 0) {
                var tu = (t + 0.5) % 1
                for (var tail2 = 0; tail2 < 3; tail2++) {
                  var b = at(Math.max(0, tu - tail2 * 0.025))
                  dot(b.x, b.y, 4, root.textColor, 0.9 - tail2 * 0.3)
                }
              }
            }
          }
        }

        // Destination: square, blinking while live.
        var blink = live ? 0.65 + 0.35 * Math.sin(root.phase * 9 + i) : 0.55
        dot(x, y, s, root.lineColor, blink)
        if (i === list.length - 1 || root.hovered >= 0 && root.places[root.hovered] === p) {
          ctx.globalAlpha = 0.6
          ctx.strokeStyle = root.lineColor
          ctx.lineWidth = 1
          ctx.strokeRect(snap(x - s / 2) - 2.5, snap(y - s / 2) - 2.5, s + 5, s + 5)
        }
      }

      if (home) {
        dot(hx, hy, 6, root.textColor, 1)
        // Pulse: a square ring growing and fading.
        var pr = 4 + ((root.phase * 0.8) % 1) * 14
        ctx.globalAlpha = 1 - ((root.phase * 0.8) % 1)
        ctx.strokeStyle = root.textColor
        ctx.lineWidth = 2
        ctx.strokeRect(snap(hx - pr), snap(hy - pr), snap(pr * 2), snap(pr * 2))
      }
    }
  }

  Timer {
    id: frameTimer
    interval: 33
    repeat: true
    running: root.visible && root.animate && root.width > 0
    onTriggered: {
      root.phase += 0.033
      traffic.requestPaint()
    }
  }

  // ---- Interaction: drag to pan, wheel to zoom, hover for details --------------
  MouseArea {
    id: mouse
    anchors.fill: parent
    hoverEnabled: true
    acceptedButtons: Qt.LeftButton
    cursorShape: pressed ? Qt.ClosedHandCursor : (root.zoom > 1 ? Qt.OpenHandCursor : Qt.ArrowCursor)
    property real lastX: 0
    property real lastY: 0

    onPressed: function(m) { lastX = m.x; lastY = m.y }
    onPositionChanged: function(m) {
      if (pressed) {
        root.centerLon -= (m.x - lastX) * root.degPerPx
        root.centerLat += (m.y - lastY) * root.degPerPx
        lastX = m.x
        lastY = m.y
        root.clampView()
        return
      }
      var best = -1, bestD = 14 * 14
      for (var i = 0; i < root.places.length; i++) {
        var dx = root.px(root.places[i].lon) - m.x, dy = root.py(root.places[i].lat) - m.y
        var d = dx * dx + dy * dy
        if (d < bestD) { bestD = d; best = i }
      }
      root.hovered = best
    }
    onExited: root.hovered = -1
    onDoubleClicked: function(m) { root.zoomAt(2, m.x, m.y) }
    onWheel: function(w) {
      root.zoomAt(w.angleDelta.y > 0 ? 1.25 : 0.8, w.x, w.y)
      w.accepted = true
    }
  }

  // ---- Controls ------------------------------------------------------------------
  Row {
    anchors.top: parent.top
    anchors.right: parent.right
    anchors.margins: Style.space(6)
    spacing: Style.space(4)

    Button {
      iconText: "󰍴"
      tooltipText: "Zoom out"
      bordered: true
      foreground: root.textColor
      onClicked: root.zoomAt(0.66, root.width / 2, root.height / 2)
    }
    Button {
      iconText: "󰐕"
      tooltipText: "Zoom in (or scroll / double-click)"
      bordered: true
      foreground: root.textColor
      onClicked: root.zoomAt(1.5, root.width / 2, root.height / 2)
    }
    Button {
      iconText: "󰑓"
      tooltipText: "Reset view"
      bordered: true
      active: root.zoom > 1
      foreground: root.textColor
      onClicked: root.resetView()
    }
  }

  Rectangle {
    id: tip
    readonly property var place: root.hovered >= 0 && root.hovered < root.places.length ? root.places[root.hovered] : null
    visible: place !== null && !mouse.pressed
    color: root.tooltipBackground
    radius: 2
    border.color: root.lineColor
    border.width: 1
    width: tipText.implicitWidth + 16
    height: tipText.implicitHeight + 10
    x: place ? Math.min(root.width - width, Math.max(0, root.px(place.lon) + 12)) : 0
    y: place ? Math.min(root.height - height, Math.max(0, root.py(place.lat) - height - 10)) : 0

    Text {

      textFormat: Text.PlainText
      id: tipText
      anchors.centerIn: parent
      color: root.textColor
      font.family: root.fontFamily
      font.pixelSize: root.fontSize
      text: !tip.place ? "" : (tip.place.city || "?") + (tip.place.cc ? ", " + tip.place.cc : "")
        + "\n" + tip.place.orgs.slice(0, 4).join(", ") + (tip.place.orgs.length > 4 ? " +" + (tip.place.orgs.length - 4) : "")
        + "\n" + root.formatSize(tip.place.rx + tip.place.tx) + " · " + tip.place.conns + " connection" + (tip.place.conns === 1 ? "" : "s")
        + ((tip.place.rxRate + tip.place.txRate) > 0 ? " · " + root.formatRate(tip.place.rxRate + tip.place.txRate) : "")
    }
  }
}
