# Grizzl-E local server

A drop-in replacement for the Grizzl-E Connect cloud that runs on your own network.
Nothing leaves your LAN: the charger talks to this container, and the
[Home Assistant integration](https://github.com/mclare/grizzl_e-for-HA) talks to this container
(for now with [a change that isn't released yet](#4-connect-home-assistant)).

```
 Grizzl-E Duo ──OCPP 1.6-J (WebSocket)──▶ grizzle-local ◀──REST (same API as the cloud)── Home Assistant
                                           │
                                           └─ /data: state.json + history.sqlite
```

- **OCPP 1.6-J central system** for the charger: BootNotification, StatusNotification,
  Authorize, Start/StopTransaction, MeterValues, Heartbeat, DataTransfer.
- **Charging modes the way the cloud does them.** A Grizzl-E Connect never starts a
  session on its own: it reports *Preparing* and waits for `RemoteStartTransaction`.
  *Active* answers immediately, *Inactive* never does (and stops a running session),
  *Schedule* only inside enabled windows.
- **Schedules and rate zones** in the app's `pricesByZone` format, evaluated in the
  station's timezone, with per-window current limits. Session cost is computed from
  the matching rate zone or the base price.
- **Current limit** via `SetChargingProfile` at stack level 0 (the only level the
  charger honours), re-applied after every reboot.
- **Tolerant framing.** Grizzl-E firmware replies to `GetConfiguration` with invalid
  JSON (`"configurationKey":]`). The server repairs or drops bad frames instead of
  letting the socket die.
- **Built-in web page** at `http://<server>:9000/` for live status, charging modes,
  schedules, electricity rates, statutory holidays, charger settings and session history
  with cost.
- **Statutory holidays** for 250 countries and their states or provinces, built into the
  server (no network needed). Each schedule and rate zone chooses how it treats a holiday,
  and a flat holiday price can replace the rate zones for the day.
- **REST API shaped like `connect-api.unitedchargers.com`**, so the Home Assistant
  integration only needs a different server URL. Plus a few `/local/...` extras:
  raw OCPP calls, the frame log, meter history.
- One small binary, one process, one port; state survives restarts. Since 0.9 the server is written
  in Rust: it starts in a fraction of a second and runs in about 10 MB of memory with a charger
  connected (the Python versions took about 45 MB). It uses the same data directory.
- **Built for a network you don't fully trust.** Everything a charger or an API client sends is
  validated and bounded; see [Security](#security) for what is and isn't protected.

> Reverse engineered from the Grizzl-E Connect app and community OCPP work. Not
> affiliated with United Chargers. MIT licensed. Confirmed connecting and controlling a real Grizzl-E
> Duo; see **Status** below for what has and hasn't been exercised yet.

## 1. Run it (TrueNAS SCALE or any Docker host)

A multi-arch image (amd64, arm64) is published to GitHub Container Registry on every
push to `main`: `ghcr.io/lunarminus/grizzle-local:latest`.

**TrueNAS SCALE:** *Apps → Discover Apps → ⋮ → Install via YAML*. Paste
[`docker-compose.yml`](docker-compose.yml), change `GRIZZLE_API_PASSWORD` and `TZ`, and
point the two volumes at a dataset, e.g. `/mnt/tank/apps/grizzle-local/data` and
`/mnt/tank/apps/grizzle-local/certs`. For the DNS-override setup put a certificate in the
`certs` folder first (see section 2). Save, and the app pulls the image and starts.

> **Port 443 is taken by the TrueNAS web UI**, so the app fails to start with
> "address already in use" until you free it. Either move the UI: *System → General
> Settings → GUI → Settings*, set **Web Interface HTTPS Port** to e.g. 9443 (the UI is then
> at `https://<nas-ip>:9443`); or give the container its own address: add an IP alias to
> the NIC under *Network → Interfaces*, set the GUI's **Web Interface IPv4 Address** to the
> NAS's primary IP, bind the port as `"<alias-ip>:443:8443"` in the compose file, and point
> the DNS override at the alias IP.

**Any Docker host:**

```bash
git clone https://github.com/lunarminus/grizzle-local-server.git && cd grizzle-local-server
# edit docker-compose.yml: password, timezone
scripts/make-cert.sh ./certs
docker compose up -d
curl http://localhost:9000/health
```

To build from source instead of pulling, swap `image:` for `build: .` in the compose file
and run `docker compose up -d --build`.

The container starts as root only to take over the data volume (older images wrote it as root),
then runs the server as the unprivileged user `grizzle` (uid 10001). Files in `./data` are owned by
that uid and readable only by it: `state.json` holds the API sessions and the charger's cloud Auth
key. If the volume can't be handed over (a read-only or root-squashed mount) the server says so in
the log and stays root rather than fail to start; `GRIZZLE_RUN_AS=root` keeps root on purpose.
`user: "10001:10001"` in the compose file works too, and is what to use together with
`cap_drop: [ALL]` (to switch user by itself the container needs the SETUID, SETGID and CHOWN
capabilities, which Docker grants by default).

Environment variables (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `TZ` / `GRIZZLE_TIMEZONE` | `UTC` | Timezone schedules are evaluated in (new stations inherit it) |
| `GRIZZLE_PORT` | `9000` | WebSocket + REST port |
| `GRIZZLE_API_EMAIL`, `GRIZZLE_API_PASSWORD` | `admin@local`, `grizzle` | Login for the REST API (what Home Assistant uses). **Change the password**: the server warns at every start while it is a well-known default. Changing either signs out all existing sessions. An empty password lets nobody in |
| `GRIZZLE_OCPP_PASSWORD` | unset | If set, the charger's HTTP Basic password ("Auth key") must match; this is the strongest option. Without it, each station is pinned to the first Auth key it presents (see below) |
| `GRIZZLE_ALLOWED_CHARGERS` | unset | Serial numbers of the only chargers that may connect, comma separated, exactly as the charger sends them (the web page and the log show them). Unset: any serial may. It keeps every other serial out; it does not by itself stop something else on your network from presenting a listed serial (see "Who may connect as a charger") |
| `GRIZZLE_MAX_STATIONS` | `16` | How many stations may exist. A serial nobody has seen is added on its first connection, so the number is bounded; further unknown serials are refused (HTTP 503) until you delete a station or raise this |
| `GRIZZLE_FRAME_ANCESTORS` | `'self'` | Who may show the web page in a frame (CSP `frame-ancestors`). To embed it in Home Assistant, name Home Assistant's origin, e.g. `http://homeassistant.local:8123` |
| `GRIZZLE_ALLOWED_HOSTS` | unset | Extra host names under which browsers may use the page and API. IP addresses, names without a dot (`nas`) and names with a LAN-only ending (`.local`, `.lan`, `.home`, `.home.arpa`, `.internal`, `.intranet`, `.corp`, `.localdomain`, `.test`) always work. Any other name with a dot has to be listed, including router and VPN names such as `nas.fritz.box` or `nas.tailnet.ts.net`, and a reverse proxy's public name: to a server they look the same as a hostile site's (comma separated; `.example.com` allows every name under it; `*` allows all). The refusal names the exact value to set |
| `GRIZZLE_TRUSTED_PROXIES` | unset | Addresses or networks of reverse proxies in front of the server (`172.18.0.2`, `10.0.0.0/8`). Only from these is `X-Forwarded-For` believed, so the sign-in limit counts the real client instead of locking everyone behind the proxy out together |
| `GRIZZLE_HEARTBEAT_INTERVAL` | `300` | Seconds, pushed to the charger at boot |
| `GRIZZLE_METER_INTERVAL` | `30` | Seconds between MeterValues while charging |
| `GRIZZLE_ID_TAG` | `uc_default_auth` | idTag used for RemoteStartTransaction |
| `GRIZZLE_MIN_CURRENT`, `GRIZZLE_MAX_CURRENT` | `6`, `40` | Bounds for unknown models (Duo is detected as 16–40 A, 2 connectors) |
| `GRIZZLE_TLS_PORT`, `GRIZZLE_TLS_CERT`, `GRIZZLE_TLS_KEY` | `8443`, `/certs/fullchain.pem`, `/certs/privkey.pem` | `wss://` listener; enabled automatically when both files exist |
| `LOG_LEVEL` | `info` | `debug` logs every OCPP frame |

## 2. Point the charger at it: DNS override

The charger does **not** use `connect-api.unitedchargers.com`; that is the phone app's
REST API. The charger is an OCPP client connecting to `wss://ocpp.unitedchargers.com/ocpp1.6`,
and the Connect/Duo firmware gives you no way to change that address (the app has no OCPP
settings screen and the web interface has no OCPP page unless the vendor unlocks it). So we
answer to that name instead: make `ocpp.unitedchargers.com` resolve to the server on your
LAN. The charger opens `wss://` to port 443 on the server, which needs a certificate for
that name. `scripts/make-cert.sh` writes a self-signed one and the server turns TLS on
automatically when the files exist (the compose file maps `443:8443` and mounts `./certs`).
A Duo on firmware `UDGRW070L-04.03.2` does not verify the certificate, so this works.

```bash
scripts/make-cert.sh ./certs
docker compose up -d
docker compose logs -f        # look for "and wss:// on 8443"
```

**OPNsense / Unbound** (the typical setup):

1. *Services → Unbound DNS → Overrides → Host Overrides → +*: Host `ocpp`, Domain
   `unitedchargers.com`, Type `A`, IP = the server's LAN address. Save, Apply.
2. Check the charger actually uses OPNsense for DNS: *Services → DHCPv4 → Leases*,
   find the charger, and make sure the DHCP server hands out OPNsense as the DNS server
   (the default). If the firmware ignores DHCP DNS and uses 8.8.8.8 or similar, force it
   with a NAT port forward: *Firewall → NAT → Port Forward → +*, interface LAN,
   protocol TCP/UDP, source = the charger's IP (or any), destination = *invert* "LAN address",
   port 53, redirect target 127.0.0.1 port 53. Also block outbound TCP 853 (DNS over TLS).
3. Verify from any LAN machine: `dig ocpp.unitedchargers.com @<opnsense-ip>` returns the
   server IP. Then power-cycle the charger so it drops its cached address.
4. Watch `docker compose logs -f`:
   - `TLS: connection from <charger-ip>`, `handshake … OK`, then `GRD-… booted`: it works.
   - `TLS: <charger-ip> REJECTED OUR CERTIFICATE`: that firmware verifies certificates and
     this approach can't work on it. Open a United Chargers support ticket asking for OCPP
     configuration to be enabled on your serial.
   - `handshake … OK` but no `booted`: TLS is fine and the problem is at the OCPP level;
     set `LOG_LEVEL=debug`.
   - Nothing at all: the charger isn't resolving the name to us. Recheck step 2, or run
     `tcpdump -ni <lan> host <charger-ip> and port 53` on OPNsense.

Other DNS servers (Pi-hole, AdGuard Home, a router's local DNS) work the same way: add a
local A record for `ocpp.unitedchargers.com` pointing at the server.

Overriding `connect-api.unitedchargers.com` is not needed for normal operation: Home
Assistant is pointed at the server directly, and the phone app can't be made to work this
way anyway (it uses HTTPS with normal certificate checks). Block that host at the firewall
if you want the app silenced. Once the charger is on the local server the vendor app stops
seeing it.

**Optional — keep third-party OCPP "unlocked".** Newer Grizzl-E firmware gates custom OCPP
backends behind a check the charger makes to `connect-api.unitedchargers.com/commercial/
ext-ocpp-check/<serial>`. The check carries no server secret (the expected answer is just a
hash of the public serial), so this server can satisfy it: add a **second** DNS override so
`connect-api.unitedchargers.com` also resolves to the server (same TLS listener on 443; the
charger does not verify the certificate), and the built-in `GET /commercial/ext-ocpp-check/
{serial}` endpoint answers it. On by default; set `GRIZZLE_OCPP_UNLOCK=0` to disable. Leave
it off unless your firmware actually enforces the unlock — if local OCPP already works, you
don't need it.

**Who may connect as a charger.** A charger is identified by its serial (the last path segment, else
the HTTP Basic user), which must match `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}`.

- With `GRIZZLE_ALLOWED_CHARGERS` set, a connection under any serial that is not listed is refused
  (`rejected connection ... not in GRIZZLE_ALLOWED_CHARGERS` in the log), and no station is created
  for it. A station that already exists but is not listed stays in the list of stations, still
  counts towards `GRIZZLE_MAX_STATIONS`, and can no longer connect; delete it if it was never yours.
  The server says at every start which chargers may connect. This is a filter, not proof of
  identity: a serial is printed on the charger, so anything that knows it can present it. What
  keeps an impostor from being taken for a listed charger is the next two points, with two limits.
  The pin belongs to whatever first presented a key under that serial, and there is none at all if
  something connected under it without a key first: after your charger's first connection look for
  `<serial>: pinned to the Auth key it presented` in the log, and if it says `not pinning it`
  instead, call `DELETE /local/stations/{serial}/auth-key` while only the charger can reach the
  server. And on the plain `ws://` port the Auth key (or `GRIZZLE_OCPP_PASSWORD`) is sent in the same
  request as the serial, so whoever can read that traffic has both; over `wss://` a passive listener
  sees neither. A charger that sends no id appears as `unknown-<address>`; you can list that name,
  but it stands for whatever connects without an id.
- With `GRIZZLE_OCPP_PASSWORD` set, the Basic password must equal it.
- Without it, the first Auth key (Basic password) a station presents is pinned and saved at once.
  From then on a connection for that serial with a different key, or none, is refused
  (`rejected connection ... Auth key does not match` in the log). If you change the charger's Auth key
  or replace the charger, call `DELETE /local/stations/{serial}/auth-key`; the charger is
  disconnected and its reconnect pins the new key. Whoever connects first under a serial the server
  has never seen gets to pin it, so connect your charger before exposing the server to other devices.
- A station whose charger connects without a key is never pinned automatically, so nobody can lock
  it out by presenting a key while it's offline. Such a connection can't be authenticated: it may add a
  new station, and may replace a station's existing connection only if that one stops answering
  (a 5 s probe). Set `GRIZZLE_OCPP_PASSWORD` if your charger sends no key.
- WebSocket handshakes carrying an `Origin` header (that is, from a browser) are refused; the
  charger's firmware doesn't send one.
- A serial the server has never seen (with `GRIZZLE_ALLOWED_CHARGERS` set: only a listed one)
  becomes a new station, and there may be at most `GRIZZLE_MAX_STATIONS` (16) of those. If something
  on your network fills the station list with invented serials, delete them
  (`DELETE /local/stations/{serial}`) and set `GRIZZLE_ALLOWED_CHARGERS` or `GRIZZLE_OCPP_PASSWORD`.

You can test the whole chain without the real charger: `tools/fake_charger.py` (a Python
script for your own machine; it needs `pip install aiohttp`) accepts `wss://…` URLs with
`--insecure`. The plain `ws://` listener on port 9000 also accepts
chargers, for firmware that does let you set a server URL.

## 3. Open the web page

Browse to `http://<server-ip>:9000/` and sign in with `GRIZZLE_API_EMAIL` /
`GRIZZLE_API_PASSWORD`.

![The web page: connectors, schedules, rates, sessions and settings](docs/web-ui.png)

- **Connectors**: live power, current, voltage, temperature and the running session, with
  an On / Off / Scheduled switch per connector.
- **Charging schedules**: windows in which a connector set to *Scheduled* may charge, with
  days, an optional connector and an optional current limit for that window. Days are
  calendar days: "weekdays 20:00-06:00" covers 00:00-06:00 and 20:00-24:00 of each weekday,
  so it includes Monday's small hours and stops at midnight on Friday. A window's current
  limit applies to the whole charger for as long as the window is in force, whatever mode the
  connectors are in (the charger takes one limit, not one per connector): with several windows
  in force the lowest of their limits applies, and when the last one ends the charger goes
  back to its own limit, or to its full current if it has none.
- **Electricity rates**: a base price plus time-of-use zones, typed in cents per kWh.
  Session cost is computed from whichever price applies as energy is delivered.
- **Statutory holidays**: pick a country and region to load its holidays, untick the ones
  your utility doesn't count, add your own dates, and optionally set a flat holiday price.
  Every schedule and rate zone then has an *On statutory holidays* choice: treat it like
  any other day (the default), not on holidays, on its days and every holiday too, or only
  on holidays. For example "Peak, weekdays, not on holidays" plus a holiday price gives the
  usual utility rule that holidays are off-peak all day.
- **Sessions**: every session with duration, energy and cost, and totals for today, the
  last 7 and 30 days, and all time. **Recalculate costs** reprices every recorded session
  with the current base price, rate zones and holidays, using the stored meter readings, so
  sessions recorded before you set (or after you changed) your rates come out right.
- **Charger settings**: name, current limit (bounded by the DIP switch), base price,
  currency and the timezone schedules are evaluated in.

The page is a single self-contained file (no external scripts or fonts), follows the
browser's light or dark theme and works on a phone. To show it inside Home Assistant, add
a *Webpage* card pointing at the same address and tell the server who may frame it:
`GRIZZLE_FRAME_ANCESTORS=http://homeassistant.local:8123` (the address you open Home Assistant
under; by default no other site may show the page in a frame). It only works when Home Assistant
itself is opened over plain `http://`, because browsers won't embed an `http://` page in an
`https://` one.

The same page and API are also served over TLS on the `wss://` port (`https://<server-ip>/` with the
compose file's `443:8443` mapping; self-signed, so the browser asks once). Use that address if you
don't want the password and session token to cross the network in the clear.

## 4. Connect Home Assistant

The integration is [Grizzl-E EV](https://github.com/mclare/grizzl_e-for-HA). Its released version
(1.7) reads the charger's own web page and can't use this server. That needs the **Server URL**
setting from [mclare/grizzl_e-for-HA#51](https://github.com/mclare/grizzl_e-for-HA/pull/51), which
isn't merged yet. Until it is released, copy `custom_components/grizzl_e` from
[that pull request's branch](https://github.com/lunarminus/grizzl_e-for-HA/tree/self-hosted-server-url)
into Home Assistant's `custom_components` folder and restart Home Assistant.

When you add the integration, choose *Grizzl-E Connect cloud*, set **Server URL** to
`http://<nas-ip>:9000` and log in with `GRIZZLE_API_EMAIL` / `GRIZZLE_API_PASSWORD`.
Everything else (modes, current limit, schedules, rates, reboot) works
unchanged. Station ids are the charger serial, which is also the device identity, so
a charger that was previously added through the cloud keeps the same entities when you
switch.

## REST API

Same paths and bodies as the cloud, Bearer-token auth (`Authorization: Bearer <token>`; a token
in the query string is not accepted). A token works for 7 days and its refresh token for 30;
`POST /client/auth/logout` ends the session (named by its token, or by `{"refreshToken"}`; it
needs no valid token, so a session can still be ended after its token has expired). Ten failed
sign-ins from one address (one /64 for IPv6) within five minutes get `429` with `Retry-After`; a
flood of failures from many addresses closes sign-in for a while to every address that has never
signed in successfully. Input that doesn't make sense is answered with `400` and a `message`,
and changes nothing.

| Method & path | Body |
|---|---|
| `POST /client/auth/login` | `{"emailOrPhone", "password"}` → `{token, refreshToken, user}` |
| `POST /client/auth/refresh-token` | `{"refreshToken"}` |
| `GET /client/stations` | → `{"stations": [...], "groups": []}` |
| `GET /client/stations/{serial}` | |
| `POST /client/stations/{serial}/mode` | `{"mode": "Active"\|"Inactive"\|"Schedule", "connectorId": 0..n}` (0 = all) |
| `PUT /client/stations/{serial}/currentLimit` | `{"value": amps}` |
| `POST /client/stations/{serial}/scheduleUpdate` | `{"price": {...}}` charging window; returns the station plus `_id` of the window |
| `POST /client/stations/{serial}/pricesByZoneUpdate` | `{"price": {...}}` rate zone |
| `POST /client/stations/{serial}/scheduleEnable` | `{"_id", "scheduleEnabled"}` |
| `DELETE /client/stations/{serial}/scheduleDelete/{id}`, `.../pricesByZoneDelete/{id}` | |
| `PUT /client/stations/{serial}/rate` | `{"priceKW": 0.12}` |
| `POST /client/stations/{serial}/reboot` | → OCPP `Reset` result |
| `GET /client/stations/{serial}/events` | completed sessions |

Local extras (same auth):

| Method & path | Purpose |
|---|---|
| `POST /local/stations/{serial}/ocpp` | `{"action": "GetConfiguration", "payload": {}}`: send any OCPP call, get the raw reply |
| `GET /local/stations/{serial}/sessions?limit=100` | session history incl. sessions in progress, plus totals (what the web page shows) |
| `POST /local/stations/{serial}/sessions/recalculate` | reprice all sessions with the current rates; returns `{sessions, cost_before, cost_after}` |
| `GET` / `PUT /local/stations/{serial}/holidays` | holiday settings: `{"enabled", "country", "subdivision", "observed", "priceKW", "excludedNames", "extraDates"}`; returns them with the next 12 months of holidays |
| `POST /local/stations/{serial}/holidays/preview` | the same response for settings you haven't saved |
| `GET /local/holidays/countries` | supported countries and subdivisions |
| `GET /local/stations/{serial}/log` | the last 200 OCPP frames in either direction |
| `GET /local/stations/{serial}/samples?since=ISO&connector=1` | meter history (kept 90 days, and at most a million readings per station) |
| `PUT /local/stations/{serial}/settings` | `{"displayName", "timezone", "currency", "connectorCount", "maxCurrent", "minCurrent", "dipSwitchCurrentLimit"}`; checked as a whole, applied only if all of it is valid |
| `DELETE /local/stations/{serial}` | forget a station (only while it's disconnected), together with its recorded sessions and samples |
| `DELETE /local/stations/{serial}/auth-key` | forget the Auth key the station is pinned to and drop its connection; the charger's reconnect pins its key again |
| `GET /health` | no auth: `{"status", "version", "time", "stationCount", "stationsOnline"}`. With a token it also lists `stations` (serial → online); serials are not shown to strangers |

Prices in the API are per kWh in the main currency unit (`0.0923`), as in the cloud; only the web
page shows cents. Schedules and rate zones (the `price` object) accept one field the cloud doesn't have:
`"holidays": "same" | "skip" | "also" | "only"`. Stations also report `holidaysSettings`,
the upcoming `holidays` and `holidayToday`.

## Security

What the server assumes and what it does about it:

- **The REST API and web page are protected by one password.** Sign-in attempts are throttled per
  client address, sessions end on sign-out and when the email or password changes, and a browser
  page opened under a name that could be a public one is refused (that is what both a hostile site
  posting to your server and a DNS-rebinding attack look like; see `GRIZZLE_ALLOWED_HOSTS`). The
  check is on the `Origin` header, which browsers send with every request that changes anything;
  Home Assistant and other non-browser clients are not affected. Whoever is signed in controls
  the charger completely, including raw OCPP calls, so choose a real password. Plain `http://` on
  port 9000 does not hide it from someone who can sniff your LAN; the TLS port does.
- **Chargers are untrusted.** Unless `GRIZZLE_OCPP_PASSWORD` is set, anything that can reach the
  port can connect as a charger with a serial the server has never seen. So every OCPP message is
  type-checked and bounded (connector ids 1-8, 256 KiB frames, at most ~10 frames a second after
  a burst), a misbehaving station can't stall or corrupt the others, and the number of stations is
  capped. It can still fill *its own* station with nonsense; delete it and set the password.
  `GRIZZLE_ALLOWED_CHARGERS` keeps every serial but the ones you name out altogether. A serial is no
  secret, though, so that does not replace the password or a pinned Auth key.
- **A charger's identity is its serial plus its Auth key.** The first key a serial presents is
  pinned. A charger that sends no key can't be authenticated at all (see section 2); `/health`
  therefore doesn't list serials to callers who aren't signed in.
- **The DNS-override setup works only because the charger does not verify TLS certificates.**
  That is a weakness of the charger which this project relies
  on: anything else on the charger's network that can answer its DNS or sit in its path can
  impersonate the cloud the same way. Keep the charger on a network you control.
- **`/data` is sensitive.** `state.json` holds live API sessions and the charger's cloud Auth key;
  it and `history.sqlite` are created owner-only (mode 600).
- **Logs** escape control characters in everything that came off the network, so a serial or OCPP
  field can't forge a log line.

### Upgrading from 0.8 (the Python versions)

0.9 is the same server rewritten in Rust. Pull the new image and start it on the data directory you
have: `state.json` and `history.sqlite` are read and written in the same format, stations, schedules,
rates, pinned Auth keys and recorded sessions carry on, and whoever is signed in stays signed in.
Every setting keeps its name and meaning. What is different:

- **The image holds the server and nothing else.** There is no Python in it any more, so
  `docker exec grizzle-local python tools/...` no longer works: run `tools/fake_charger.py` and
  `tools/firmware_capture.py` on your own machine (the latter reads a copy of `data/state.json`).
  If you wrote your own `healthcheck:` in compose, the command is now `grizzle-local healthcheck`.
- **Statutory holidays come from a table inside the binary**, worked out ahead of time with the
  same Python `holidays` package the old server used, for the years 2000 to 2100. Every date is the
  one the old server gave; nothing is computed, and nothing needs installing, when the server runs.
- **Requests must be proper JSON.** `NaN` and `Infinity` in a request body used to be read and then
  refused with a message about the field; now the body as a whole is refused (`400`, `invalid JSON`).
- **Log lines** have the same shape; the name after the level is now a Rust module
  (`grizzle_local::controller`). `LOG_LEVEL=debug` logs every OCPP frame.
- **Time zones.** As before, a zone's rules are read from the system's time zone database when it
  has that zone, and otherwise from a copy the server carries (now inside the binary; it is updated
  with the server). `TZ` and a station's timezone take the same names as before.
- **Going back** to a 0.8 image works on the same data directory (tried in both directions: the
  stations, zones, rates, holiday settings, sessions and sign-ins one version wrote are what the
  other serves).

### Upgrading from 0.6.0

Nothing needs to be migrated by hand, but a few things behave differently on purpose:

- **Container user.** The data volume is handed over to uid 10001 on first start and its files
  become owner-only. Reading `data/state.json` from the host (for `tools/firmware_capture.py`, say)
  now needs that user or `sudo`.
- **Saved state is repaired on load.** Values the old version stored as it received them (an
  impossible connector count, a schedule with something other than a time in it) are mended or
  dropped, with a warning in the log saying what and why. Recorded sessions, schedules, rates and
  pinned Auth keys are kept.
- **Framing.** Other sites can no longer show the web page in a frame. For a Home Assistant
  *Webpage* card set `GRIZZLE_FRAME_ANCESTORS` to Home Assistant's address.
- **Host names.** Opening the page by IP address, by a name without a dot or by a name ending in
  `.local`, `.lan` and the like needs nothing. Under any other name (`nas.fritz.box`, a Tailscale
  name, a reverse proxy's public name) the page loads but signing in answers 403 until the name
  is in `GRIZZLE_ALLOWED_HOSTS`; the message and the log say exactly what to set. Behind a reverse
  proxy also set `GRIZZLE_TRUSTED_PROXIES`.
- **Everyone signs in again, once.** Sessions saved by 0.6.0 are ended on the first start (nothing
  recorded which password they belonged to). Home Assistant signs in again by itself.
- **API details.** `/health` lists serials only for a signed-in caller; `?token=` in the URL no
  longer authenticates; a refresh token expires after 30 days; changing the password signs
  everyone out; requests that used to be accepted and then misbehave (a connector that doesn't
  exist, a schedule with `"days": [7]`, a price of `NaN`) now get a `400`. Deleting a station
  deletes its history too.
- **Stations.** At most 16 can exist unless `GRIZZLE_MAX_STATIONS` says otherwise.
- **Host networking.** With `network_mode: host` and a port below 1024 the server keeps the one
  capability it needs to bind it; nothing to change.

## Development

```bash
cargo test                                   # unit tests, and the server end to end against pretend chargers
GRIZZLE_DATA_DIR=./data GRIZZLE_PORT=9000 cargo run --release
python tools/fake_charger.py ws://localhost:9000/ocpp1.6/GRD-FAKE0001 --plug-in 5
```

Building needs a Rust toolchain (1.85 or later), a C compiler, `pkg-config` and OpenSSL's headers
(`libssl-dev`); SQLite is compiled in.

```
src/
├── ocpp.rs        # OCPP-J framing, call/result matching, malformed-frame repair
├── controller.rs  # message handlers, mode/schedule enforcement, commands
├── state.rs       # what is known about a station; reading and repairing state.json
├── schedules.rs   # pricesByZone window evaluation, next change, price lookup
├── holidays.rs    # statutory holidays per country/region, from the built-in table holidays.bin
├── zone.rs        # time zones by name: the system's rules, or the copy built into the binary
├── api.rs         # REST API, sessions and sign-in limits, station JSON in the cloud's shape
├── store.rs       # state.json + history.sqlite
├── config.rs      # env vars
├── server.rs      # the listeners: HTTP, WebSocket upgrade, wss:// with handshake logging
├── healthcheck.rs # `grizzle-local healthcheck`: asks /health wherever the server listens
├── value.rs, timeutil.rs, net.rs, crypto.rs, logging.rs   # small helpers the others share
├── web/index.html # the built-in web page (inline CSS and JS, no build step)
└── main.rs        # the binary
tests/                  # integration tests: the server on a port of its own, real sockets
tools/fake_charger.py   # simulated Grizzl-E (Python), for trying the server without a charger
tools/firmware_capture.py   # fetches the firmware image the cloud offers your charger
tools/gen_holidays.py   # writes src/holidays.bin from the Python `holidays` package
tools/tests/            # tests of the tools and the shell scripts (pytest)
scripts/make-cert.sh    # self-signed certificate for ocpp.unitedchargers.com
scripts/container-smoke-test.sh   # builds nothing; starts an image and checks it end to end (CI runs it)
docker-entrypoint.sh    # hands the volumes to the unprivileged user, then drops root
```

Dependencies are locked. `Cargo.lock` pins every crate the server is built from, with its checksum,
and the image builds with `--locked`. The Python tools have their own lock files:
`requirements.txt` (compiled from `requirements.in` with every package pinned and hashed) and
`requirements-dev.txt` for their tests and the linter; install both with
`pip install --require-hashes -r requirements.txt -r requirements-dev.txt` and run `pytest`.

**The holiday table.** `src/holidays.bin` (about 350 KB) holds every holiday of every country and
region the Python `holidays` package knows, with and without observed days, for 2000 to 2100.
`python tools/gen_holidays.py` rewrites it from the version of the package pinned in
`requirements.txt`; `--check` (which CI runs) fails if the file is not what that version gives, so
an update of the package, which may correct or add holidays, cannot go unnoticed. CI also checks
the other half, that the server reads out of the table exactly what the package said:
`python tools/gen_holidays.py --dump calendars.jsonl` writes the package's answers to a file, and
`HOLIDAYS_DUMP=calendars.jsonl cargo test --release --lib every_calendar -- --ignored` compares
every calendar with it (some 180,000: each country and region, with and without observed days,
every year).

## Status

Verified against a real Grizzl-E Duo 40A (`GRD 40A 2025`, firmware `UDGRW070L-04.03.2`)
on 2026-11-08, connected through the DNS override:

- The charger **does not verify the server certificate**: it completed a TLS 1.2
  handshake against the self-signed cert and connected, so the DNS override works.
- It connects to path `/ocpp1.6` with no station id in the URL and identifies itself with
  HTTP Basic auth (user = serial), which the server uses as the charge point id.
- BootNotification, StatusNotification (connectors 0, 1, 2), RemoteStartTransaction
  (Accepted), StartTransaction, MeterValues every 30 s and GetConfiguration (34 keys,
  valid JSON on this firmware) all behave.
- MeterValues carry Current.Import (A), Voltage (V), Energy.Active.Import.Register (Wh),
  Power.Active.Import (**kW**) and Temperature (Celsius). The energy register in
  MeterValues is **relative to the session start** (begins at 0) while
  `StartTransaction.meterStart` is the lifetime register in Wh; the server detects this and
  reports session energy and lifetime totals correctly.
- Useful configuration keys the charger exposes: `DipSwitchCurrentLimit` (read
  automatically into the station, so the HA slider gets the right maximum),
  `NumberOfConnectors`, `AuthTag` (`uc_default_auth`), `ChargeProfileMaxStackLevel` 4,
  `ChargingScheduleAllowedChargingRateUnit` Current, `AuthorizeRemoteTxRequests` false,
  `Autostart` false, `SupportedFeatureProfiles` Core, FirmwareManagement, SmartCharging,
  RemoteTrigger.

The details above were recorded with the Python versions of the server (up to 0.8). The Rust server
(0.9) has since been run against the real charger too, and these work:

- a full charging session;
- changing the current limit, which changes what the car draws;
- *Inactive* mode, which stops a running session;
- *Schedule* mode, which starts and stops charging as a window opens and closes.

Only a Duo has been tried. On another model, or after upgrading, the first thing to look for in the
log is `TLS: handshake with … OK` followed by the charger's BootNotification.

Open question: whether DataTransfer is ever used by this firmware (none seen so far; it
would be logged and kept in the station's `dataTransfers`).
