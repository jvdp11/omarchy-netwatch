const assert = require("node:assert/strict")
const { test } = require("node:test")
const { backend, aiPrivacy, overview } = require("../SettingsModel.js")

const info = {
    effective: { omarchy: "ollama", auto: "claude" },
    backends: [
        { id: "claude", label: "Claude", installed: true, safe: true, local: false },
        { id: "ollama", label: "Ollama", installed: true, safe: true, local: true },
        { id: "other", label: "Other", installed: true, safe: false, local: false }
    ]
}
const local = backend(info, "ollama")
const cloud = backend(info, "claude")
const absent = backend(info, "other")
const connected = {
    running: true, samples: 1, failures: 0, sourcesKnown: true, dns: "ok", geo: "ok",
    helperChecked: true, helperInstalled: false, aiChecked: true
}

test("effective backend respects the helper's resolution and won't advertise unsupported tools", () => {
    assert.deepEqual(backend(info, "omarchy"), local)
    assert.deepEqual(backend(info, "auto"), cloud)
    assert.equal(absent.available, false)
    assert.equal(backend({ ...info, effective: { omarchy: null } }, "omarchy").available, false)
    assert.equal(backend(null, "omarchy").available, false)
    assert.equal(backend({ backends: [{ installed: true, safe: true, local: true }] }, "omarchy").available, false)
    assert.equal(backend({ backends: [{ id: "claude", installed: true, safe: true, local: true }] }, "claude").local, false)
})

test("local review does not conceal configured cloud triage", () => {
    assert.match(aiPrivacy(local, cloud, "claude", false), /Triage, when used, can send .* to Claude/)
    assert.match(aiPrivacy(local, absent, "claude", false), /to Claude.*was not detected/)
    assert.match(aiPrivacy(cloud, local, "ollama", false), /Review can send .* to Claude/)
    assert.match(aiPrivacy(local, local, "ollama", false, true), /Ollama on this machine.*cloud model.*switch to Claude/)
    assert.match(aiPrivacy(absent, cloud, "claude", false), /unavailable/)
})

test("startup and a missing optional helper are not collector failures", () => {
    assert.deepEqual(overview({}, absent).map(card => card.status),
        ["Starting", "Checking", "Checking", "Waiting", "Checking"])
    const cards = overview(connected, local)
    assert.deepEqual(cards.map(card => card.status),
        ["Running", "Helper active", "Not set up", "Available", "Ollama endpoint"])
    assert.equal(cards[2].tone, "neutral")
})

test("socket failures and stale sources are distinguishable from healthy and disabled", () => {
    const cards = overview({ ...connected, socketScanFailed: true, dns: "stale", reverseDns: false }, cloud)
    assert.equal(cards[0].tone, "warning")
    assert.equal(cards[1].detail, "Reverse DNS is off")
    assert.equal(cards[4].status, "Cloud review")
    assert.equal(overview({ ...connected, dns: "missing" }, local)[1].status, "Lookups off")
    const offline = overview({ ...connected, running: false, problem: "No recent sample" }, local)
    assert.equal(offline[0].status, "Needs attention")
    assert.notEqual(offline[1].status, "Helper active")
    assert.notEqual(offline[3].status, "Available")
})
