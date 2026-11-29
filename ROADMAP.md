**English** | [한국어](ROADMAP.ko.md)

# Roadmap

Not in v0.6.4, in no particular order. Each becomes an issue; say which one you need.

- **A latency label for the path to the reflector.** Loss on that path gets its own verdict; a delay only there (seen with 400 ms injected) shows in the latency chart but gets no rough-patch label, because the line itself is fine.
- **IPv6 measurement.** whydrop measures IPv4 only; an IPv6 path is not judged.
- **A label for a lasting moderate slowdown.** A rough patch needs at least 3× the usual latency (and +50 ms) on two providers, so a clean, lasting doubling (15 → 30 ms) shows in the chart but gets no label. Raised in a reader's comment.
- **Telling the router's management side from its forwarding.** The router check is answered by the router's own management stack; if only forwarding stalls, the router still answers and the drop is placed on the line. The verdict should say it could be the router's forwarding or just past it. Raised in the same comment.
- **macOS, tried on a real Mac, and its Wi-Fi details.** The router and route detection is in, but it hasn't run on a real Mac, and there is no Wi-Fi probe there yet.
- **Plugin probes**, for checks specific to your network.
- **Applying the keepalive recommendation** automatically (whydrop only recommends).
- **Several agents in one view.** The database already has an `agent_id` column.
- **Logins and multiple users** (whydrop has a single token).
- **Verification on more hardware**: Raspberry Pi, Synology, Unraid, mesh Wi-Fi systems.
