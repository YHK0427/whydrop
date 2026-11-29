**English** | [한국어](https://github.com/YHK0427/whydrop/blob/main/README.ko.md)

# Is it your Wi-Fi, your router, or your ISP — and what happened to the packets?

[![ci](https://github.com/YHK0427/whydrop/actions/workflows/ci.yml/badge.svg)](https://github.com/YHK0427/whydrop/actions/workflows/ci.yml) ![license](https://img.shields.io/badge/license-MIT-blue) ![python](https://img.shields.io/badge/python-3.11–3.15-blue)

whydrop is a self-hosted black box for a home connection. It probes every second over TCP and UDP, so it is built to catch even 3-second drops, and for each drop it tells you **where** on the path it broke, the **cause**, the **measurements that back it** and the causes they rule out, and what TCP and UDP did meanwhile.

[![The live demo: the path, the verdict for an 8-second drop, and its ±60 s packet timeline](https://raw.githubusercontent.com/YHK0427/whydrop/main/docs/media/demo.gif)](https://yhk0427.github.io/whydrop/)

A real 8-second stall from the demo, as whydrop reported it:

> **Home network slowed down for 8 s. In-home queueing.** *The delay starts before the router: check the Wi-Fi signal and heavy traffic from other devices at home.*
>
> **Measured**
> - ✓ Router check: 4 of 13 answered, usually 2.0 ms, up to 845.7 ms
> - ✓ Beyond the router: 173 probes, 82 on time, 76 late, 15 lost
> - ✓ TCP canary: retransmissions 1, RTO 0.22 → 5.79 s, no RST
>
> **Ruled out**
> - ✗ Not a router failure: 158 replies from beyond it crossed it, and it answered 4 of 13 checks itself
> - ✗ Not a line outage: 158 of 173 probes beyond the router were answered, 76 of them late
> - ✗ Not the Wi-Fi link, not DNS, not an IP change, not this device

Other verdicts: a line drop in the ISP segment, Wi-Fi, the cable, the router, a public IP change, NAT state lost or reset, DNS (router, ISP or public resolvers), a lossy line. Loss in precision mode is placed upload or download, per packet.

**[Live demo](https://yhk0427.github.io/whydrop/)**: the dashboard's public view over three days of real recordings, with faults injected on purpose (read-only, times relative to the recording).

## Quick start

**New here? [The step-by-step guide](https://github.com/YHK0427/whydrop/blob/main/docs/usage.md)** walks through every screen with real screenshots: install, cause a drop on purpose, read the verdict, and run precision mode on one laptop to watch the TCP/UDP protocol.

**On a laptop or desktop (Windows, Linux, macOS; no Docker).** Needs Git and Python 3.11 to 3.15.

Windows (PowerShell):

```powershell
git clone https://github.com/YHK0427/whydrop; cd whydrop
py -m venv .venv
.venv\Scripts\pip install ".[web]"
.venv\Scripts\whydrop agent
```

Linux:

```sh
git clone https://github.com/YHK0427/whydrop && cd whydrop
python3 -m venv .venv && .venv/bin/pip install '.[web]'
.venv/bin/whydrop agent
```

On Debian or Ubuntu, `python3 -m venv` needs `sudo apt install python3-venv`; Ubuntu 22.04's `python3` is 3.10, so install `python3.12` and use it instead.

Open <http://127.0.0.1:8790/> on the same machine (no token needed there). To see it work, press **Start a 2-minute test** and turn Wi-Fi off for about 10 seconds: the drop and its verdict show up on the dashboard. Ctrl+C stops it; the recording stays in `./whydrop-data`. On macOS use the Linux commands; it has not been tried on a real Mac yet, and Wi-Fi details aren't read there. Every step, with screenshots and videos ([laptop](https://github.com/YHK0427/whydrop/releases/download/v0.6.3/whydrop-laptop-demo.mp4), [full demo](https://github.com/YHK0427/whydrop/releases/download/v0.6.3/whydrop-demo.mp4)), is in the [usage guide](https://github.com/YHK0427/whydrop/blob/main/docs/usage.md).

**On an always-on Linux server (Docker).** This is where whydrop is meant to live, watching the connection around the clock. Docker Desktop on Windows/macOS and WSL are refused on purpose (they would measure their VM's network, not yours); use the steps above there.

```sh
git clone https://github.com/YHK0427/whydrop && cd whydrop
docker compose up -d
docker compose logs whydrop | grep dashboard     # open the link it prints (it carries a token)
docker compose exec whydrop cat /data/ui-token   # the token again later (it is logged only when generated)
```

That's basic mode: no account, no server, nothing to configure. Run it on a machine that stays on and uses the connection you care about (a home server, a Raspberry Pi, a NAS with Docker). For upload/download separation and TCP connection insight, add [precision mode](#precision-mode).

## What it tells you

- **Where it broke**, hop by hop: *this device → Wi-Fi or cable → router → internet line → DNS*. The dashboard draws that path as a cable that visibly breaks at the failing hop.
- **The likely cause**, from rules you can read in [docs/design](https://github.com/YHK0427/whydrop/blob/main/docs/design.md): Wi-Fi problem, wired link, the host's own network config, router, public IP change, NAT state lost or reset, DNS (router, ISP, public resolvers blocked, or all of them), a line drop in the ISP segment, a lossy line, or queueing. A cause is an inference, so every drop shows **why**: the measurements it rests on (the router's RTT, how many replies from beyond it came back and how late, upload vs. download loss, TCP retransmissions and RST) and the causes they rule out.
- **What to do next**, in one sentence per cause.
- **Rough patches** that aren't outages: packet loss, high latency from queueing, weak Wi-Fi signal, loss between Wi-Fi and the router.
- **Evidence you can hand over**: a plain-text summary for a support chat, CSV/JSON exports, a card image, and a public-view bug report with addresses removed.

How the decisions are made — quorum across independent providers, a gate so random loss isn't called an outage, an 80-second settle before a cause is final — is in [docs/how-it-works](https://github.com/YHK0427/whydrop/blob/main/docs/how-it-works.md).

## Precision mode

Basic mode can only see "a reply came back or it didn't". With a **reflector** — a tiny whydrop process on any cheap VPS (a free tier is enough) — the agent adds:

- **udp_stream**: 10 UDP packets a second with sequence numbers. The reflector reports what it received, so each lost packet is placed **upload or download**.
- **A hot TCP connection** with a heartbeat every second. During a drop you see what TCP itself did: stalls, retransmissions with the RTO doubling, resets, reconnects (from the kernel's `TCP_INFO` on Linux).
- **An idle TCP connection** that stays silent for minutes, to catch a NAT or firewall that silently forgets connections.

Both ends share a secret (`WHYDROP_SECRET`); every packet carries an HMAC, and the reflector never answers anything it can't verify. Setup: [docs/deploy-reflector](https://github.com/YHK0427/whydrop/blob/main/docs/deploy-reflector.md). Wire format: [docs/protocol](https://github.com/YHK0427/whydrop/blob/main/docs/protocol.md).

## nat-test

```sh
docker compose exec whydrop whydrop nat-test
```

Measures how long the NAT and firewalls on your path keep an idle UDP mapping (10 s – 10 min) and an idle TCP connection (1 min – 1 h), all delays in parallel, and recommends a keepalive: for example *"timeout between 90 s and 120 s; keepalive 70 s or less"* (a real home router). Needs precision mode.

Options: `--udp-only`, `--tcp-only`, `--max-delay N` (skip delays over N seconds), `--enable-7500` (also try 7500 s TCP, just over the 2 h 4 min that RFC 5382 sets as the minimum; the reflector must be started with `--enable-7500` too). `[nat] enable_7500 = true` in `whydrop.toml` does the same for this command and for the dashboard's NAT test button.

## Configuration

Everything is optional. Settings come from `WHYDROP_*` environment variables (in `.env` next to `compose.yaml`), then `whydrop.toml`, then defaults. [`whydrop.example.toml`](https://github.com/YHK0427/whydrop/blob/main/whydrop.example.toml) documents every key; [`.env.example`](https://github.com/YHK0427/whydrop/blob/main/.env.example) the environment. Alerts and most tuning live only in `whydrop.toml`: with Docker, put it next to `compose.yaml` and add `- ./whydrop.toml:/app/whydrop.toml:ro` under `volumes:`.

| Variable | What it does |
|---|---|
| `WHYDROP_REFLECTOR` | `host` or `host:port` of your reflector (turns on precision mode) |
| `WHYDROP_SECRET` | shared secret, ≥ 32 bytes; environment only, never in a file in the repo |
| `WHYDROP_WEB_BIND` | dashboard address; the compose default is `0.0.0.0:8790`, use `127.0.0.1:8790` to keep it local |
| `WHYDROP_UI_TOKEN` | your own dashboard token (otherwise one is generated and logged once) |
| `WHYDROP_AGENT_NAME` | this agent's name in the dashboard header and alert titles (default `home`) |

## Reading the dashboard

- **Now**: one sentence ("Everything is working." / "Internet line is down right now (32 s so far)."), the path diagram, your last drop, and three lanes on one time axis — packet loss (upload above the line, download below), latency with the usual range shaded, and the TCP connection's state.
- **Drops**: every drop; open one for its timeline, the per-packet strip (10 squares a second), *In protocol terms* (sequence numbers, retransmissions, RST or not), evidence and exports.
- **NAT timeouts**, **Protocol** (live packets as hex with every field named), **My network** (the mode, which targets were excluded and why, findings, availability this month).
- English and Korean, light and dark, phone-sized screens. **Start a 2-minute test** opens a 2-minute window labelled as your test, so you can prove it works before a real drop happens.

The dashboard needs a token when it listens beyond localhost. `?public=1` switches any page to the public view: addresses hidden, times relative — the same view the bug reports and alerts use.

## Alerts and export

- Webhooks (`notify.webhook_url`, format `json`, `ntfy` or `discord`) fire **when a drop is finalized**, 80 s after it ends (130 s when Wi-Fi, the cable or the router was down) — nothing can be sent through a dead line anyway. Failed deliveries are retried for 24 h (up to 100 waiting). At most 12 alerts an hour: when a flapping line finalizes more, the next alert says how many were held. Bodies use the public view; `notify.lang = "ko"` sends them in the dashboard's Korean, and titles name the agent (`agent_name`).
- **A report for your ISP**: on the Drops page, "Report for your ISP" opens a printable page (save it as PDF, or download it as text) with only what happened beyond the router (line drops, slowdowns, lossy periods, public IP changes, ISP DNS failures), each set against the router's answers at that same moment, so "please restart your router" is already answered. Home-network events and periods you marked as tests are counted, not listed. Also `GET /api/isp-report?lang=ko`.
- Optional Uptime Kuma push heartbeat (`notify.kuma_push_url`).
- **Prometheus / Grafana and Home Assistant**: `/api/metrics` (segment up/down, per-probe loss and RTT over the last minute, this month's availability, the last drop and its cause; no addresses in labels), a REST sensor and a webhook automation for Home Assistant. Copy-paste configs in [docs/integrations](docs/integrations.md).
- Exports: drops, rough patches, events and minute aggregates as CSV or JSON; a per-drop bug report (public view, ±10 min); `whydrop replay` re-runs the analysis over a recorded database (`--write` updates past verdicts after an upgrade, with a backup first); `whydrop export-static` writes a read-only public demo of the dashboard.

## Tools that work alongside

Checked 2026-11-17 (isitmyisp again on 2026-11-20); these change fast, so check them yourself.

| Tool | Good at | How whydrop differs |
|---|---|---|
| [isitmyisp](https://github.com/21Enzo17/isitmyisp) | Same question ("Is it your Wi-Fi, your router or your ISP?"); verdicts, ISP reports, CGNAT/double-NAT checks, PDF reports, Prometheus | Its documented incident rules use 30 s windows, so a single few-second drop opens no incident (read from its docs, not tested). whydrop probes every second, splits upload/download, measures NAT timeouts and tracks Wi-Fi re-associations |
| [Uptime Kuma](https://github.com/louislam/uptime-kuma) | Is a service up; great notifications | It monitors services, not the path; whydrop can push its heartbeat to Kuma |
| SmokePing / blackbox_exporter | Long-term latency and loss graphs | Interpretation is left to you; whydrop correlates TCP, UDP, DNS and Wi-Fi into a verdict |
| [irtt](https://github.com/heistp/irtt) | Precise one-off UDP RTT and up/down loss | A CLI for a test run; whydrop records continuously with causes and a dashboard |

## Privacy

Everything stays on your machine. whydrop never collects your Wi-Fi name; access-point identifiers are stored only as a salted hash with a local nickname. Logs mask your router's and ISP resolver's addresses. The public view — used by `?public=1`, alerts, bug reports and the static demo — hides your public IP, ports, ISP DNS, reflector address, hostnames and interface names, shows internal addresses as `x.x.x.N`, and makes times relative.

## FAQ

**Why no ICMP ping?** It needs privileges in a container and many networks rate-limit or drop it, which looks like loss that isn't there. whydrop uses UDP (STUN, DNS, its own reflector) and TCP. The one exception is the router check on Windows, where an unprivileged ICMP echo is the reliable way to tell the router is alive.

**Why Python, and how heavy is it?** Standard library only for the agent, the probes and the reflector (the dashboard adds FastAPI). Measured on a home server: about 19 MiB of memory for recording, about 39 MiB with the dashboard, about 55 MiB in precision mode once its 24-hour baselines have filled, about 2 % of one core. Traffic: about 6.5 kbit/s in basic mode (measured), about 18.5 kbit/s in precision mode (computed from measured packet sizes; the test suite keeps both under their budgets of 8 and 20 kbit/s).

**Does precision mode need a paid VPS?** No. The reflector needs a public IP and one open port (UDP and TCP 48100); a free-tier VM is enough.

**IPv6?** whydrop measures IPv4. Dual-stack networks work; the IPv6 path isn't judged separately yet.

**Docker Desktop, WSL or a VM?** whydrop refuses to start in a VM-backed Docker (Docker Desktop on Windows/macOS, WSL): it would be measuring the VM's virtual network, not yours. Use Linux with `network_mode: host`, or run it natively.

**Mesh Wi-Fi?** Roaming between nodes is recorded as a roam, not a drop; a roam with loss becomes a small point event.

**Unraid / Synology?** It should work anywhere Linux containers can use host networking, but it hasn't been tried on those systems yet; reports are welcome.

## Compatibility

| Where | Basic mode | Precision mode | Wi-Fi details |
|---|---|---|---|
| Linux (Docker, host network) | ✓ | ✓ | ✓ (`iw`) |
| Linux (from source: `pip install '.[web]'`) | ✓ | ✓ | ✓ |
| Windows (native, from source) | ✓ | ✓ (no `TCP_INFO`) | ✓ (`netsh`, English or Korean; other languages: associated or not, and which AP) |
| macOS (from source, Linux commands) | expected to work, not yet tried on a real Mac | expected (no `TCP_INFO`) | — (not yet) |
| macOS (from source, Linux commands) | expected to work, not yet tried on a real Mac | expected (no `TCP_INFO`) | — (not yet) |
| Docker Desktop / WSL | refused on purpose | — | — |
| Raspberry Pi and other arm64 / armv7 | images are built and smoke-tested under emulation on release; not yet tried on hardware | | |

"✓" means it runs in CI or was run on a real machine (a Linux home server on Wi-Fi, a Windows laptop). Precision mode is tested end to end against a real reflector process over loopback, with injected loss, stalls and resets, and it has run for days from the home server against a reflector on a cloud VM (the [demo](https://yhk0427.github.io/whydrop/) is that recording).

## How this was built

whydrop was written with an AI agent (Claude) under a human's direction: test-first, with independent AI reviewers before every merge and real measurements on a real network. What the agent did, what the human decided, and what the reviews caught is logged in [docs/ai-process](https://github.com/YHK0427/whydrop/blob/main/docs/ai-process.md).

## License

MIT. Bundled: uPlot (MIT), Pretendard (SIL OFL 1.1).
