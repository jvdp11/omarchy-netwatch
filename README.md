# ![Netwatch for Omarchy](assets/readme-banner.svg)

**See which apps are talking to the internet.** Netwatch is a
[Little Snitch](https://www.obdev.at/products/littlesnitch/)-style monitor for
the [Omarchy](https://omarchy.org) bar. Watch live speeds, inspect connections
per app, and see where your traffic goes on a pixel map. Netwatch reads
connection metadata, not packet contents.

[Install](#install) · [Usage](#usage) · [Settings](#settings) · [Blocking](#blocking) · [Privacy](#privacy-and-network)

![Netwatch Overview showing download and upload history, top apps, and top destinations](preview.png)

*Netwatch Overview with synthetic traffic and settings.*

- **Runs as your user.** No root is needed for monitoring, history, the map,
  alerts, the AI review or the CVE tab.
- **Reads metadata only.** No packet capture, no telemetry, and every outbound
  call is [listed](#privacy-and-network).
- **Root is optional and separate.** Real domain names and blocking use two
  small helpers that [you install yourself](#privileged-helpers-optional).

Built for the Omarchy 4.6 shell. The interface is in English.

## Contents

<details>
<summary>Open the full guide</summary>

- [Features](#features)
- [Requirements](#requirements)
- [Install](#install)
- [Usage](#usage)
- [How it works](#how-it-works)
- [Privileged helpers (optional)](#privileged-helpers-optional)
- [Blocking](#blocking)
- [AI review](#ai-review)
- [CVEs](#cves)
- [Privacy and network](#privacy-and-network)
- [Security model](#security-model)
- [Data sources and accuracy](#data-sources-and-accuracy)
- [Files](#files)
- [IPC](#ipc)
- [Troubleshooting](#troubleshooting)
- [Remove](#remove)
- [Develop](#develop)
- [License](#license)

</details>

## Features

| Area | What you get |
|---|---|
| **Bar** | `↓1.2M ↑80K`, a mini graph, or just an icon (right-click cycles). A dot when an alert or an open finding is waiting, a warning sign when the collector has a problem. Tooltip with speeds, connection count and today's totals. |
| **Overview** | Current speed, today's totals, a dot-matrix traffic chart (5m · 30m · 1h · 4h · 12h · 24h), and app and destination cards with live download/upload bars. Hover the chart for details. |
| **Connections** | One row per app; open it for its destinations, with how many connections each stands for: domain, port, city/country, vendor, live speed and data. Sort by app or by traffic. Right-click a destination to add its domain to the blocklist for every program, or for that program only, or to have your default Omarchy agent inspect it. Open it for addresses, ASN, process and where the name came from, and to show it in the log, block its domain or copy it. |
| **Log** | Local SQLite history (30 days). See per-app and per-destination totals, first-seen destinations, and recent connections with TCP/UDP badges over 1h / 24h / 7d / 30d. Open a recent row to inspect the recorded endpoint and traffic. |
| **Alerts** | After a 24-hour learning period: *"Zen → tracker.example (US · Fastly)"*, rate-limited and bundled, with buttons to show it in the log, block the domain or mute the app. Also when a blocked domain is tried (once a day per domain), when a review finishes while the panel is closed, and when the collector or the DNS helper stops. |
| **Unusual upload** | *"rclone uploaded 480 MB"*: an app that sends more than a limit you pick (50 MB, 200 MB, 1 GB) within ten minutes, and at least three times the most it ever sent in ten minutes before. The first day only learns. TCP to outside your network; UDP/QUIC has no byte counters. |
| **Map** | A pixel world with dotted trails from home to every destination and packets flying while data flows. Scroll to zoom, drag to pan, hover for details. |
| **Security · Review** | An AI review of the last 1h / 24h / 7d: a verdict, a summary, findings with severity, evidence and a concrete next step, and trackers/telemetry. |
| **Security · CVEs** | The CISA Known-Exploited feed with your watchlist first, plus NVD search by product or score. Per CVE: **Scan this machine** (a read-only comparison of installed package versions), **Ask AI** for a plain-language assessment, and a link to the NVD entry with the vendor advisories. Nothing is probed, tested or run against any machine. |
| **Act on findings** | **Accept** (future reviews stop reporting it), **Block** its domain system-wide, or **Ask AI** what blocking would break and what the alternatives are. |
| **Blocklists** | Switches for three lists by [HaGeZi](https://github.com/hagezi/dns-blocklists): ads and trackers, malware and phishing, TikTok trackers. Off by default. |
| **Blocking for one app** | Block one destination, or the whole network, for a single program; everything else keeps working. |
| **Blocking** | Domain blocking for every program, with **attempt counters per app** via a sinkhole. Unblock any time; a manual block field too. |
| **Search & filter** | Search by app, domain, vendor, country, IP, or port in Overview, Connections, Log, and Map. Clicking an app filters traffic; opening Log from a notification applies its filter to Log only. |

Friendly app names come for free: Teams profiles (`Teams · Work`), web apps
with a browser profile of their own (`whatsapp.com`), Electron and Node tools by their real name.
Other web apps share the browser's connections and are listed as the browser.

To act on a finding, see [Blocking](#blocking) and [AI review](#ai-review).

## Requirements

Netwatch works without any root part; see [Privileged helpers](#privileged-helpers-optional)
for what that adds.

| Needed | Why | Ships with Omarchy |
|---|---|---|
| Omarchy shell (Hyprland, Quickshell) | the plugin host | yes |
| systemd-resolved | looked-up domain names | yes |
| `ss` (iproute2), `python3` | the collector | yes |
| `python-maxminddb` | reads the offline IP databases (vendors, cities, map) | no: `omarchy pkg add python-maxminddb` |
| `curl`, `gunzip` | `netwatch-update-db` downloads the databases | yes |
| `pacman` | the CVE tab's read-only "Scan this machine" version check | yes |
| `wl-copy`, `xdg-open`, `omarchy-notification-send` | copy buttons, opening links, alerts | yes |
| `nft`, `pkexec` (polkit) | only for blocking, with the helpers installed | `nft`: check `command -v nft` |
| `claude` or [Ollama](https://ollama.com) | optional, the AI review and "Ask AI". Other agent CLIs are disabled until an inference-only mode can be enforced. | no |

## Install

```bash
omarchy plugin add https://github.com/jvdp11/omarchy-netwatch --enable
```

This is enough for monitoring and connection history. For vendor and location
labels and map points, optionally install the Python reader and offline
databases (about 65 MB):

```bash
omarchy pkg add python-maxminddb
~/.config/omarchy/plugins/jvdp.netwatch/bin/netwatch-update-db
omarchy-shell jvdp.netwatch restart
```

Real domain names and blocking need the optional root helpers; read
[Privileged helpers](#privileged-helpers-optional) before installing them.

## Usage

Click the bar widget to open the panel; right-click cycles the bar style
between speeds, a mini graph and an icon.

| Key | Action |
|---|---|
| `/` | Search |
| `1`-`6` or `←` `→` | Switch tabs |
| `↑` `↓` or scroll | Move through rows |
| `Enter` | Open or filter the row |
| `Delete` or `X` | Remove the exact destination filter in Log when not typing |
| `Esc` | Close |

In **Overview**, each live bar compares a row's current throughput with the
fastest row in the same card. The bar is split into download and upload; an
idle row has no fill, even if it shows transferred bytes.

To investigate something live, open a row in **Connections** and choose
**Show in log**. The Log keeps the exact app and destination (recorded domain,
otherwise vendor or IP) without filtering the other tabs. Remove the
destination chip to widen the view; the app and text filters work
independently. **First seen** is hidden for exact destinations because those
historical entries are grouped by site, vendor, or IP, not by exact host. LAN
connections aren't recorded in the log. If nothing matches, try a wider time
range or remove a filter.

Click a **Recent connections** row, or move to it with `↑`/`↓` and press
`Enter`, to see the remote IP, protocol and port, first and last observed
times, and recorded bytes received and sent. UDP byte counts aren't available.
This reads the existing local log and makes no lookup or AI request. The
panel sends filter values over a private subprocess pipe.

![Netwatch Log with an expanded connection showing its address, protocol, timestamps, and transferred bytes](assets/traffic-inspector.png)

### Settings

Open the gear to see collector health, DNS naming, blocking, offline GeoIP, and
the detected AI backend at a glance. An optional helper that isn't installed
doesn't mean the collector is broken. Use the jump buttons to reach:

| Section | What you can change |
|---|---|
| Display | Bar style, speed units, sample interval, and opening tab. |
| Monitoring & Alerts | LAN visibility, new-destination alerts, muted apps, blocked attempts, and upload thresholds. |
| Privacy & AI | Reverse DNS, review backend and model, and optional triage. The data-sharing note includes cloud triage even when the final review is sent to Ollama on this machine. |
| Data Sources & Maintenance | Optional helper status, offline IP databases, map location, and collector restart. |

Use **F6** and **Shift+F6** to focus settings controls, **Enter** to activate
them, and **↑/↓** to scroll when no control is focused. **Tab** keeps its
Omarchy panel-switching behavior.

Settings does not initiate a network lookup just by displaying the dashboard.
The AI status shows detected tools, not whether an account is signed in or a
model is ready. Automatic selection can change when tools or the Omarchy default
change. Ollama requests go to a local endpoint; Ollama can still use a cloud
model depending on its configuration. Reviews run on demand.

<details>
<summary>Settings screenshots (synthetic data)</summary>

![Dark Settings dashboard with collector, DNS, blocking, GeoIP and AI status cards](assets/settings.png)

![Compact light Settings showing reverse DNS and a cloud-triage disclosure](assets/settings-privacy.png)

</details>

Place the widget next to the network icon with:

```bash
omarchy bar move jvdp.netwatch --before omarchy.network
```

## How it works

```
                     ┌──────────────────────── your user ─────────────────────────┐
  ss, /proc/net/dev  │  netwatch-collect ──▶ JSON lines ──▶ Service.qml ──▶ bar   │
  DB-IP .mmdb ──────▶│        │  ▲                               │        + panel │
                     │        ▼  │ sinkhole :47777               ▼                │
                     │  netwatch.db (SQLite) ◀── netwatch-query / -analyze ──▶ AI │
                     └────────────▲───────────────────────────────────────────────┘
                                  │ dns.json (IP → looked-up name)
  ┌──────────── root (sandboxed, root-owned copies) ──────────────────────────────┐
  │ netwatch-dns-helper  ◀── resolvectl monitor                                   │
  │ netwatch-block (pkexec) ──▶ /etc/hosts section + nft table omarchy_netwatch   │
  └───────────────────────────────────────────────────────────────────────────────┘
```

## Privileged helpers (optional)

Everything above runs as your user. Two features need root, so they live in a
separate installer that **you run yourself with `sudo`**. The plugin never
installs or runs it for you. Without it you lose only these two things:

- Domain names fall back to reverse DNS, which for cloud addresses is mostly
  junk (`ec2-3-65-...amazonaws.com`). Whoever runs an address chooses that
  name, so Netwatch only shows one that also resolves back to the same
  address; the rest appear by vendor or IP.
- Blocking is unavailable.

Monitoring, history, the map, alerts, the AI review and the CVE tab all work
without it.

While the helpers are missing, the panel says so on the Connections tab, under
Security and in Settings, with the install command and a **Copy command**
button.

```bash
sudo ~/.config/omarchy/plugins/jvdp.netwatch/bin/netwatch-install-helpers
```

Read `bin/netwatch-install-helpers` first if you want to see exactly what it
does. It requires systemd-resolved to be running and `nft` (package
`nftables`), and installs:

| Where | What |
|---|---|
| `/usr/local/lib/omarchy-netwatch/` | root-owned copies of `netwatch-dns-helper` and `netwatch-block`, so root never runs a file you or a program in your home folder could change |
| `/etc/systemd/system/omarchy-netwatch-dns.service` | the DNS helper, enabled and started |
| `/etc/systemd/system/omarchy-netwatch-block.service` | re-applies your blocklist at boot; enabled, and only does something once `/etc/omarchy-netwatch/blocklist.json` exists |
| `/usr/local/lib/omarchy-netwatch/netwatch-apps`, `netwatch_apps.bpf.o` | the per-app helper and its eBPF program, compiled from `bpf/` during the install (needs `clang` and `libbpf`; skipped without them, or if the kernel fails its self test) |
| `/usr/local/lib/omarchy-netwatch/netwatch-lists` | the blocklist filter, its download and its switches |
| `/etc/systemd/system/omarchy-netwatch-lists.socket`, `.service`, `-fetch.service`, `-fetch.timer` | the filter and its weekly download, run by the system user `omarchy-netwatch`; not enabled until you switch a list on |
| `/usr/share/polkit-1/actions/org.omarchy.netwatch.lists.policy` | the same password rule for `netwatch-lists` |
| `/etc/systemd/system/omarchy-netwatch-apps.service` | enforces the per-app rules; enabled and started |
| `/usr/share/polkit-1/actions/org.omarchy.netwatch.apps.policy` | the same password rule for `netwatch-apps` |
| `/usr/share/polkit-1/actions/org.omarchy.netwatch.block.policy` | polkit action `org.omarchy.netwatch.block`: lets the active local user run `netwatch-block` through `pkexec` after the admin password, asked for every change (`auth_admin`, never remembered) |

Created later, only when you block a domain:

| Where | What |
|---|---|
| `/etc/omarchy-netwatch/blocklist.json` | the blocked domains with their sinkhole addresses (world-readable) |
| `/etc/hosts` | one marked section (`# >>> omarchy-netwatch blocklist` ... `# <<< omarchy-netwatch blocklist`); the rest of the file is never touched |
| nftables table `inet omarchy_netwatch` | redirects TCP to the sinkhole range `127.77.0.0/16` to the collector; independent of ufw |

### DNS helper

A connection only knows an IP address, so Netwatch asks systemd-resolved which
name your app looked up. Only root may read resolved's monitor stream
(`resolvectl monitor`).

| | |
|---|---|
| Service | `omarchy-netwatch-dns.service`: keeps *IP to looked-up name* for 24 h |
| Output | `/run/omarchy-netwatch/dns.json`: memory-backed (gone at reboot), mode `640`, group = your user group |
| Sandbox | no network (`PrivateNetwork`, `IPAddressDeny=any`), no capabilities, no `/home`, read-only system (`ProtectSystem=strict`), system-call filter |

It keeps only names and addresses and writes nothing to disk.

### Block helper

`netwatch-block` runs through `pkexec` whenever you block or unblock a domain
from Netwatch. See [Blocking](#blocking).

### Check and uninstall

```bash
systemctl status omarchy-netwatch-dns
sudo ~/.config/omarchy/plugins/jvdp.netwatch/bin/netwatch-install-helpers --uninstall
```

The uninstall unblocks every domain first (cleaning `/etc/hosts`), disables and
removes both units and the polkit policy, deletes the nftables table, and
removes `/usr/local/lib/omarchy-netwatch` and `/etc/omarchy-netwatch`.
If Netwatch can't safely clear its section of `/etc/hosts`, uninstall stops
and leaves the helpers installed so you can resolve the error and retry.

## Blocking

Blocking is by **domain**, for every program: the domain and every name under
it that Netwatch has seen go into a marked section of `/etc/hosts`, and
systemd-resolved's cache is flushed. Not by IP: trackers often share IPs with
thousands of sites on CDNs.

**Sinkhole, to see who tried.** IPv6 answers are `100::1` (RFC 6666 discard,
rejected by nftables so blocked traffic never connects to localhost `::1`). For IPv4 each blocked
domain gets its own address in `127.77.0.0/16`. One nftables rule (its own
table `inet omarchy_netwatch`, independent of ufw) redirects TCP to that range
to the collector on `127.0.0.1:47777`, for connections made by the user who
installed the helpers only. The collector reads the original address (so:
which domain), finds the app, records the attempt and resets the connection at
once (~20 ms, apps don't hang). Everything else to the range is refused: UDP,
and TCP from root or other accounts, which is blocked without being counted
and never reaches a port an unprivileged program could listen on. If Netwatch
isn't running, connections are simply refused: still blocked.

- **Safe input:** every name is validated as a plain hostname; domains the
  system needs (`github.com`, `archlinux.org`, …) are refused; the rest of
  `/etc/hosts` is left intact. If a step fails (for example `nft` is missing),
  Netwatch reports the error and attempts to restore the prior mappings and
  firewall state.
- **One password per change:** blocking or unblocking always asks for the
  admin password. Several domains blocked from one finding are one prompt.
- **Counters:** attempts per domain and per app, kept 30 days.
- **Limits:** browsers with *secure DNS* (DNS-over-HTTPS) bypass `/etc/hosts`;
  a subdomain Netwatch never saw isn't covered until you block again (no
  wildcards in `/etc/hosts`).

### Blocklists

**Security > Lists** has a switch per list. Switching one on downloads it from
GitHub (HaGeZi's lists, GPL-3.0; not part of this plugin) and then once a week.
Each change asks for the admin password.

The filter is a systemd-resolved hook (`io.systemd.Resolve.Hook`, systemd 259
or later): resolved asks it before each lookup, and a name on a list, or under
one, doesn't exist. Your DNS servers, a VPN or Tailscale stay as they are. If
the filter stops, lookups go on without it. **Always allow** exempts a domain
and the names under it. The names blocked lately are kept in memory only
(`/run/omarchy-netwatch-lists/status.json`, your user group only).

Not covered: programs with their own DNS, such as a browser with secure DNS.

### Blocking for one app

Open a row under **Connections**: the second row of buttons blocks that
destination, or everything, for that program only. The rules are listed under
**Security > Blocked**, with their attempts and an **Unblock** button. Each
change asks for the admin password.

A small eBPF program on the root cgroup (`bpf/netwatch_apps.bpf.c`) refuses the
program's new connections and UDP sends with "operation not permitted", and
connections that are already open are closed. The program is recognised by the
last three parts of its executable's path, as the kernel knows it. For a
domain, `omarchy-netwatch-apps.service` follows DNS lookups and covers each
address the domain and its subdomains resolve to, for 24 hours after it was
last seen. Rules are in `/etc/omarchy-netwatch/apps.json`.

- **An app is an executable.** Web apps are part of their browser, and scripts
  are part of `node` or `python3`: the button names the program that is really
  blocked. A tool whose folder has its version in it needs a new rule after an
  update.
- **Domains are blocked by address.** Another site on the same address (a CDN)
  is blocked for that program too. A program with its own secure DNS can reach
  addresses Netwatch hasn't seen. If the name isn't from a DNS lookup, only the
  addresses in the row are blocked.
- **DNS still works.** Loopback is never blocked, so a program without network
  can still look names up through systemd-resolved.
- **It isn't a sandbox.** A program can start another one, such as `curl`, that
  has no rule. Rules hold only while the service runs.

## AI review

`bin/netwatch-analyze` condenses the log for the period into app → destination
pairs and adds signals computed locally: destinations **new** in the period,
**beacons** (connections at very regular intervals), **upload-heavy** pairs,
**unusual ports**, **nameless** destinations, and pairs that **reached a
blocked domain**. It asks for a fixed JSON structure (verdict, summary,
findings, trackers, notes).

**Sending less.** Before anything leaves the machine:

- **Accepted** pairs go only as a count, unless they grew a lot (10× and
  +50 MB) or moved country; then they're sent again, marked as changed.
- **Delta:** pairs unchanged since the previous review of the same period and without strong
  signals go as per-app counts. A first 24 h review is ~10k tokens; later ones
  are often under 1k.
- **Blocked** domains go as names with their attempt counts.
- At most 80 pairs in detail; the rest is summarised per app. No cities.

**Triage (optional).** With more than 12 detailed pairs, a cheap model first
picks the pairs worth a closer look: *Ollama* (`qwen3:14b` by default) or *Haiku*
(`claude-haiku-5-5`). Pairs with strong signals are always kept. The strong
model reviews only those, and each review shows what was sent per stage.

**Backends.** *Omarchy default* follows `omarchy default agent`; or pick
Claude or **Ollama**, plus an optional model. Unsupported defaults fall back
to an installed inference-only backend. Claude is called lean: `claude -p` with a JSON schema and no
tools, MCP servers or skills.

**What cloud AI can receive**, during review or triage: app names, domains,
network owners, countries, ports, connection counts, data volumes and timing.

```bash
netwatch-analyze --show-context --since 3600   # exactly what would be sent
netwatch-analyze --triage ollama               # two-stage review from the shell
netwatch-analyze --backends                    # installed AI tools (JSON)
```

## CVEs

The Security tab lists the CISA Known-Exploited feed with your watchlist first,
and searches NVD by product or score. Per CVE you can:

- **Scan this machine:** reads installed package versions with `pacman -Q` and
  compares them with the version ranges NVD lists for the CVE. It is advisory:
  when NVD requires configuration conditions that a package version can't
  establish, the result is inconclusive.
- **Ask AI:** sends the CVE text and that scan result to your inference-only
  backend for a plain-language assessment and one recommended next step.
- **Open the entry:** the NVD page, with the vendor advisories, in your browser.

That is all it does. Netwatch does not probe services, does not connect to the
machines it reports on, and neither writes nor runs test or exploit code, on
this machine or any other.

## Privacy and network

- **No packet capture, no content.** Netwatch reads connection tables and
  kernel byte counters. The traffic itself is never touched.
- **Offline enrichment.** Vendors and places come from local DB-IP databases;
  names from your own DNS lookups. An address without a name is asked of your
  DNS resolver once (reverse DNS, and a forward lookup of the answer to
  confirm it); switch that off in Settings if you don't want your resolver to
  see those questions.
- **Private files.** The log and every other state file are readable by your
  user only.
- **AI only when you press the button.** No background or scheduled reviews.
- **Minimised context.** Accepted pairs go as counts, unchanged pairs since the
  last review as per-app summaries, no cities. See exactly what would be sent
  with `netwatch-analyze --show-context`.
- **Local option.** Select Ollama with a local model for review and turn triage
  off or select a local Ollama model for triage too.

Every outbound call the plugin makes:

| Call | When | What is sent |
|---|---|---|
| `https://download.db-ip.com/free/dbip-{asn,city}-lite-YYYY-MM.mmdb.gz` | `netwatch-update-db`, when you ask (the panel offers it when the files are old) | nothing but the request |
| `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | opening the CVE tab, pressing Refresh there, or changing the CVE watchlist; cached in `kev.json` for 6 hours | nothing but the request |
| `https://services.nvd.nist.gov/rest/json/cves/2.0` | CVE searches and lookups in the CVE tab | the CVE id or your search term |
| your DNS resolver (reverse lookup, then a forward lookup to confirm it) | when a connection's address has no name from the DNS helper; off with *Reverse DNS for unnamed addresses* in Settings | the IP address, then the name it returned |
| Claude (`claude -p`) | On-demand AI actions using Claude, or a review with Haiku triage enabled | the relevant context, including app names, domains or bare IP addresses, vendors, ports and volumes; for a CVE, its text and reported package versions |
| your default Omarchy agent | *Inspect with agent* in the right-click menu; opens in its own window | the program's path, name and process ids, and the domain, addresses, ports and vendor (for an app: up to 40 destinations). The agent then looks things up itself |
| Ollama at `127.0.0.1:11434` | On-demand AI actions using Ollama; Netwatch connects directly, without proxies or redirects | the relevant context goes to the local daemon; Ollama may download a model or use a cloud model depending on its configuration |

App names in that context are whatever the program calls itself (a Teams
profile title, the folder of a script), and names and CVE texts come from the
network: a hostile one can try to steer the model. The reply is only ever
shown as text, and nothing is blocked, run or accepted without you.

*Inspect with agent* is different: Omarchy starts its agent without permission
prompts, so it can run commands. The prompt tells it to only look, and gives
the names as cleaned, untrusted data, but a prompt is not a sandbox.

There is no telemetry and no other network access. Links you click in the CVE
tab open in your browser.

## Security model

- **Unprivileged by default.** The collector, the log, the panel and the AI
  review run as your user.
- **App names are labels, not identities.** A connection is attributed to the
  process the kernel reports, named after its executable; a program can call
  itself `firefox`. Open a row for its PID and judge by the destination.
- **Root code is small and separate.** Root only ever runs root-owned copies
  in `/usr/local/lib/omarchy-netwatch/`, never a file in your home folder. You
  install them yourself with `sudo`; the plugin never does.
- **The DNS helper is sandboxed.** It has no network, no capabilities, no
  `/home` and a read-only system.
- **Blocking goes through polkit.** `netwatch-block` runs through `pkexec`
  with its own polkit action, validates every name as a plain hostname and
  refuses domains the system needs. The admin password is asked for every
  change and is not remembered, so another program running as you (the
  `omarchy-shell jvdp.netwatch block` command is open to those) can make the
  password dialog appear, but cannot change the blocklist without you.
- **The installer runs from your plugin folder.** `sudo` executes
  `bin/netwatch-install-helpers` and copies the helper scripts from there (and compiles `bpf/`), so those
  files are only as trustworthy as your home folder at that moment: read them
  before you run it, as with any script you give root.
- **Untrusted text stays text.** Network metadata and AI replies are rendered
  as plain text.
- **AI backends are inference-only.** Analysis and CVE review
  follow your chosen backend/model and support only Claude (run in an empty
  working directory with tools, MCP and local settings disabled) or local
  Ollama (direct loopback, bypassing proxies). Other agent adapters fail closed,
  including previously configured backends. No review may grant an agent access
  to local tools or files. The one exception is *Inspect with agent*, which you
  choose per connection: it opens your default Omarchy agent, which can run
  commands (see [Privacy and network](#privacy-and-network)).
- **Per-app blocking and lists have a password prompt per change too.** The
  per-app service keeps only the capabilities it needs to load its eBPF program
  and close connections. The list filter and its download run as a system user
  without privileges; the filter has no network.
- **CVE checks are read-only.** The scan compares package versions; nothing is
  sent to, or run against, the software it reports on.

To report a vulnerability, open an issue on the repository, or a private
security advisory if the details should not be public.

## Data sources and accuracy

- **Connections:** `ss` (iproute2). Services owned by other users show as
  `system` (seeing their process needs root).
- **Log coverage:** Only non-LAN connections observed during a sample are
  recorded. Observations are batched for up to 10 seconds during normal
  operation; this is socket sampling, not packet capture.
- **Data per connection:** TCP byte counters from the kernel. **UDP/QUIC**
  (HTTP/3, calls) has no per-connection counters: shown as `–`, counted in the
  totals.
- **Totals and history:** the physical interfaces (`/proc/net/dev`); VPN
  traffic is counted once. Every sample for 5 min, 10 s buckets for 4 h,
  minutes for 24 h.
- **Vendors and places:** [DB-IP](https://db-ip.com) *IP to ASN Lite* and *IP
  to City Lite* (CC BY 4.0). Refresh monthly. Cloud services show up where
  their data centre is, not where the company is.
- **Map home:** the Omarchy weather location
  (`omarchy-weather-location --set NAME LAT,LON`).
- **World map:** [Natural Earth](https://www.naturalearthdata.com) 1:110m land
  (public domain), rasterised by `tools/make-worldmap.py`.

## Files

| File | What |
|---|---|
| `~/.config/omarchy/omarchy-netwatch.json` | Settings (set from the panel) |
| `~/.local/state/omarchy-netwatch/netwatch.db` | SQLite: `flows` (30 days), `blocked` attempts (30 days), `pairs` (app to destination), `meta` |
| `~/.local/state/omarchy-netwatch/history.json` | Speed history and today's totals |
| `~/.local/state/omarchy-netwatch/decisions.json` | Accepted findings |
| `~/.local/state/omarchy-netwatch/upload-peaks.json` | The most each app ever uploaded in ten minutes |
| `~/.local/state/omarchy-netwatch/analysis.json` | The latest AI review |
| `~/.local/state/omarchy-netwatch/review-baseline.json` | Pairs as of the last review of each period (for the delta) |
| `~/.local/state/omarchy-netwatch/kev.json` | Cached CISA Known-Exploited list (6 hours) |
| `~/.local/share/omarchy-netwatch/*.mmdb` | Offline IP databases |
| `/run/omarchy-netwatch/dns.json` | DNS helper output (memory, 24 h) |
| `/etc/omarchy-netwatch/blocklist.json` | Blocked domains with their sinkhole address |

## IPC

```bash
omarchy-shell jvdp.netwatch status            # JSON: speeds, totals, counts, data-source state
omarchy-shell jvdp.netwatch restart           # restart the collector
omarchy-shell jvdp.netwatch updateDatabases   # refresh the IP databases
omarchy-shell jvdp.netwatch showTab map       # overview | connections | log | map | security | settings; also findings | blocked | accepted | cves
omarchy-shell jvdp.netwatch openLog example.com Firefox # search Log without altering other tabs' filters
omarchy-shell jvdp.netwatch search teams      # set the search field
omarchy-shell jvdp.netwatch selectApp Zen     # filter on one app ("" to reset)
omarchy-shell jvdp.netwatch range 4h          # 5m | 30m | 1h | 4h | 12h | 24h
omarchy-shell jvdp.netwatch stopLearning      # start new-destination alerts now
omarchy-shell jvdp.netwatch muteApp Zen       # no new-destination alerts for this app (unmuteApp undoes it)
omarchy-shell jvdp.netwatch analyse 24        # AI review of the last N hours
omarchy-shell jvdp.netwatch block example.com # block a domain (asks for your password)
omarchy-shell jvdp.netwatch unblock example.com
omarchy-shell shell toggle jvdp.netwatch      # open/close the panel
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| No vendors, cities or map | Install `python-maxminddb` and run `netwatch-update-db` (see Install), then `omarchy-shell jvdp.netwatch restart`. |
| Domains look like `ec2-...amazonaws.com` | The DNS helper is not installed or not running: `systemctl status omarchy-netwatch-dns`. See [Privileged helpers](#privileged-helpers-optional). |
| Blocking does nothing or asks to install helpers | Install the helpers; blocking needs `pkexec` and `nft`. Browsers with secure DNS (DoH) bypass `/etc/hosts`. |
| Warning sign on the bar | The collector has a problem: `omarchy-shell jvdp.netwatch status`, then `omarchy-shell jvdp.netwatch restart`. |
| AI review unavailable | Install and sign in to `claude`, or run Ollama. Other agent CLIs are disabled. |
| CVE tab empty or failing | It needs internet access to CISA and NVD. |

## Remove

1. Remove the root helpers first, while the plugin files still exist:

   ```bash
   sudo ~/.config/omarchy/plugins/jvdp.netwatch/bin/netwatch-install-helpers --uninstall
   ```

2. Remove the plugin:

   ```bash
   omarchy plugin remove jvdp.netwatch
   ```

3. Delete what it left in your home folder:

   ```bash
   rm -r ~/.local/state/omarchy-netwatch
   rm -r ~/.local/share/omarchy-netwatch
   rm ~/.config/omarchy/omarchy-netwatch.json
   ```

## Develop

Clone the repo anywhere and run the offline tests:

```bash
python3 -B -m unittest discover -s tests
node --test tests/settings-model.test.js  # settings status and privacy copy
bin/netwatch-collect --once | jq .    # one sample from the collector
```

To run a checkout, symlink it as the plugin folder and restart the shell after
each change:

```bash
ln -s "$PWD" ~/.config/omarchy/plugins/jvdp.netwatch
omarchy plugin enable jvdp.netwatch
omarchy restart shell
```

Before sending a change, check the manifest with
`omarchy plugin validate "$PWD"` and follow the focused regression and review
workflow in [AGENTS.md](AGENTS.md).

| File | Role |
|---|---|
| `Service.qml` | Runs the collector, holds samples, settings and decisions, IPC |
| `BarWidget.qml` | Bar button and the panel (Overview, Connections, Log, Map, Security, Settings) |
| `LogQuery.qml` | Per-panel history query and latest-filter result handling |
| `SettingsModel.js` | Settings status cards and AI privacy disclosure |
| `PixelGraph.qml` | Dot-matrix download/upload history (also the bar's mini graph) |
| `MapView.qml` | Pixel world map: zoom/pan, animated traffic, hover details |
| `WorldMap.js` | Land mask (generated by `tools/make-worldmap.py`) |
| `bin/netwatch-collect` | Collector: `ss`, `/proc/net/dev`, DNS names, DB-IP, log, sinkhole, unusual uploads |
| `bin/netwatch-open` | What the notification buttons run: open the panel on something, block, mute |
| `bin/netwatch-query` | Reads the log for the Log and Blocked views (JSON) |
| `bin/netwatch-analyze` | AI review: context, signals, minimisation, triage |
| `bin/netwatch_ai.py` | Shared AI backends (inference-only Claude, Ollama) for the review and the CVE tab |
| `bin/netwatch-cve` | CVE tab: CISA KEV feed, NVD search, read-only "Scan this machine" |
| `bin/netwatch-update-db` | Downloads the DB-IP Lite databases |
| `bin/netwatch-dns-helper` | DNS helper (root system service) |
| `bin/netwatch-block` | Block helper: `/etc/hosts` section and nftables sinkhole (root via pkexec) |
| `bin/netwatch-install-helpers` | Installs/removes the helpers, services and polkit actions |
| `tests/` | Offline unit tests (`python3 -B -m unittest discover -s tests`) |
| `tools/make-worldmap.py` | Regenerates `WorldMap.js` from Natural Earth data |

Issues and pull requests are welcome. Keep root code small, validated and
sandboxed, keep the AI review on-demand, and keep to the
[security model](#security-model).

## License

[MIT](LICENSE). IP data (c) [DB-IP.com](https://db-ip.com) (CC BY 4.0). Map data:
[Natural Earth](https://www.naturalearthdata.com) (public domain). Not
affiliated with Objective Development (Little Snitch) or Omarchy.
