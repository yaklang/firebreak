<p align="center">
  <a href="https://firebreak.yaklang.com/ce/"><img src="./firebreak-frontend/static/mark.svg" width="60" alt="FireBreak"></a>
</p>

<h1 align="center">FireBreak Community Edition</h1>

<p align="center">
  <strong>A self-hosted platform for active web defense.</strong><br>
  Protect a site, follow automated visitors through decoys, and respond locally.
</p>

<p align="center">
  <a href="https://firebreak.yaklang.com/ce/"><strong>Community website</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="https://firebreak.yaklang.com/ce/#start">Online demo</a> ·
  <a href="https://firebreak.yaklang.com/docs/community/">Deployment guide (中文)</a> ·
  <a href="#license">AGPLv3</a> ·
  <a href="./README.zh-CN.md">简体中文</a>
</p>

[![FireBreak CE dashboard showing traffic, detection counts and gateway actions for a demo site](./docs/images/ce-overview-en.webp)](https://firebreak.yaklang.com/ce/)

*Overview in English with simulated traffic. The console is also available in [Simplified Chinese](./README.zh-CN.md).*

Look up [sample order #1](https://shop.firebreak.yaklang.com/?order=1) without signing in. The [CE console](https://ce.firebreak.yaklang.com/) requires a demo account.

FireBreak brings HTTP inspection, deception and incident review together on one host. Run it in front of a live site, add decoys on isolated paths, or dedicate the entire listener to a honeypot. The gateway, detection engine and local console ship in one binary.

| What you want to know | Where to look |
| --- | --- |
| Did a request reach my application? | Compare traffic by source IP with the action recorded by the web application firewall (WAF). [SecVec](https://github.com/yaklang/secvec) shows which field triggered a detection. Test custom FireTpl rules locally. |
| What did an automated visitor do next? | Follow a session across simulated services. Each honeypot can report interactions to a timeline, including visits from automated tools and AI agents. |
| How can I respond? | Review evidence, set a time-limited IP rule, or let selected honeypot signals trigger a temporary block for this site. |
| What changed while I was away? | Review traffic trends and event history. Optional AI patrols summarize activity and offer read-only advice. Detection and honeypots work without a model. |

## Quick start

Build once, then choose **[a site with an origin](#protect-a-site)** or **[a standalone honeypot](#run-a-standalone-honeypot)**. Both examples run on loopback, use separate data directories and need no DNS changes. Run one at a time.

**Build requirements** — Linux or macOS, Git, Make, Go 1.22.12 or a compatible newer version, a C compiler for CGO, Node.js 22.12+ and npm. The first build downloads dependencies. The binary runs without Node.js. Use curl for verification and Python 3 for the optional demo origin.

```sh
git clone https://github.com/yaklang/firebreak.git
cd firebreak
make build
```

Both examples accept traffic at `127.0.0.1:28080`. The [local console](http://127.0.0.1:29080/) runs separately on `127.0.0.1:29080`.

### Protect a site

**Start a demo origin** in another terminal. Serve only a temporary directory so that your working files stay private.

```sh
origin_dir="$(mktemp -d)" &&
printf 'FireBreak origin OK\n' > "$origin_dir/index.html" &&
python3 -m http.server 13000 --bind 127.0.0.1 --directory "$origin_dir"
```

**Start FireBreak** from the repository root. The new site uses observation mode.

```sh
./bin/firebreak-community --data .data/demo \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080 \
  --site demo.test --origin http://127.0.0.1:13000 --enforce=false
```

**Verify forwarding** from a third terminal.

```sh
curl -fsS -H 'Host: demo.test' http://127.0.0.1:28080/
```

You should see **`FireBreak origin OK`**. After [signing in](#open-the-console), check **Overview**. A normal request increases the request count without necessarily producing an alert. When you finish, press `Ctrl+C` in both server terminals.

### Run a standalone honeypot

No origin is needed. Stop the other instance first, then start a dedicated listener from the repository root.

```sh
./bin/firebreak-community --data .data/honeypot \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080 \
  --mode honeypot
```

In another terminal, verify the default response.

```sh
curl -fsS http://127.0.0.1:28080/
```

A standalone honeypot needs no `--site`. It accepts HTTP requests for any IP or domain on the listening port. The example is local only. For other devices, select **All IPv4 interfaces** in the honeypot endpoint settings or start a fresh instance with `--listen 0.0.0.0:28080`. Open `http://<server-ip>:28080/` or use a domain pointing to the server. The console (`--admin`) always requires a loopback IP. Keep the traffic listener on loopback when using `--local-proxy`.

On a fresh instance, you should see **`{"service":"documentation","status":"maintenance"}`**. FireBreak serves this response locally. [Add a honeypot package](#follow-a-decoy-session) to observe a sequence of interactions.

### Open the console

The console follows your browser’s language preferences on first use. Choose **EN** or **中文** at the top of the sign-in screen or the console to switch languages. The browser remembers the choice for this address. Switching keeps the current page and any unsaved edits.

1. Open [`http://127.0.0.1:29080/`](http://127.0.0.1:29080/). On first use, read `admin.token` on the host in the directory you started with, either `.data/demo/` or `.data/honeypot/`. Enter it in **Management token**.
2. Set a password of 12–72 bytes for `admin` and complete the image challenge. Use the account and password for later sign-ins.
3. For a live site, start in **Security analysis** and open **SecVec detections** to compare the matched field and the action taken. For a honeypot, start in **Honeypots**.

**Language settings** apply to the interface. Names you enter, raw evidence and existing reports stay in their original language. New assistant replies and manual patrols use the console language. The Linux installer, CLI help and scheduled patrols use the host locale. To override it for a process, start it with `FIREBREAK_LANG=en` or `FIREBREAK_LANG=zh-CN`. The default block page uses the visitor’s `Accept-Language` preference.

Each data directory retains its own accounts and site policy. The site, origin, mode and enforcement flags only apply on first setup.

## Follow a decoy session

A live site can serve its usual traffic and host a honeypot on a dedicated path. A standalone honeypot can use the entire site. Both support the same package manager.

1. In **Honeypots → Deployments**, choose a built-in package. The four scenarios simulate an agent preflight service, a diagnostic API, a VPN portal and a service exposing fictitious credentials.
2. Choose an isolated path that no application route uses. Start with **Log only**. Use the console’s verification step on your own test instance.
3. Open **Captures** and follow the session timeline. Review the reported signals before enabling automatic, time-limited IP blocks. A shared IP or link alone does not identify a person.

[![Honeypot deployment with four built-in packages and a record-only route, using demo data](./docs/images/ce-traps-en.webp)](https://firebreak.yaklang.com/docs/community/#honeypot)

See the [honeypot guide](https://firebreak.yaklang.com/docs/community/#honeypot) for deployment. Developers can also review the [bundled Yak scripts](./internal/community/builtin/) and [additional packages](./internal/honeypot/builtin/) before authoring their own.

## Connect a live site

With the demo stopped, use a separate data directory and start the console without a preset site.

```sh
./bin/firebreak-community --data .data/community
```

The defaults are **`127.0.0.1:8080` for traffic** and **[`127.0.0.1:9080`](http://127.0.0.1:9080/) for administration**. If either port is busy, use `--listen` and `--admin` as in the quick start. A new directory has its own `admin.token` and accounts.

- In **Site setup**, choose **Manual WAF setup**. Enter the host name and the HTTP or HTTPS origin. Select **Verify origin** to check the origin, review the result, then confirm.
- New WAF sites default to blocking high-confidence SecVec detections. Turn off **Block high-confidence attacks** to observe first. Custom FireTpl rules require explicit activation. The WAF records a “would block” decision without enforcing it.
- Keep TLS at your existing reverse proxy and forward the original `Host` header to the traffic listener. Keep the admin listener on loopback. See the [deployment guide](https://firebreak.yaklang.com/docs/community/) for Nginx setup and rollback.

> **Check IP policies separately.** Observation mode applies to WAF decisions. Existing IP blocks still apply. Honeypot blocking has its own controls. Turning off that automation leaves previously issued blocks in place until they expire or you remove them.

<details>
<summary><strong>Remote administration and trusted proxy settings</strong></summary>

For the default admin port on a remote server, run this command on your workstation and open [the forwarded console](http://127.0.0.1:19080/).

```sh
ssh -N -L 127.0.0.1:19080:127.0.0.1:9080 user@server
```

By default FireBreak uses the TCP peer address. Use `--local-proxy` only behind a trusted local proxy with a loopback traffic listener. The proxy must overwrite the client address, for example with `proxy_set_header X-Real-IP $remote_addr;` in Nginx.

</details>

<details>
<summary><strong>Linux release packages and upgrades</strong></summary>

Use the source build above until a compatible [release](https://github.com/yaklang/firebreak/releases) is available. For Linux x86-64 or ARM64, obtain `install.sh`, `VERSION`, `SHA256SUMS` and the matching `.tar.gz` from the same release. Review the installer and run it from that directory. It checks the archive checksum and binary version.

```sh
bash install.sh --offline . --no-service --bin-dir "$HOME/.local/bin"
```

For a systemd installation, run `sudo bash install.sh --offline . --service` instead. This starts `firebreak-ce.service` as a dedicated user. It uses `/var/lib/firebreak-ce` for state and `/etc/default/firebreak-ce` for overrides. The first token is in `/var/lib/firebreak-ce/admin.token`. Check status with `systemctl status firebreak-ce`.

Before an upgrade, stop the service and back up the entire data directory and configuration. A binary rollback does not restore data. See [installer options](./install.sh) for online, versioned and offline installs.

</details>

### Export findings to OpenXDR

Export is off by default. Enable connector ingest in OpenXDR and issue an `events:write` token for one asset group. Save it in a file readable only by the service account. Set these variables before starting `firebreak-community`. Use the protected origin's exact asset hostname or IP for the device.

```sh
export FIREBREAK_OPENXDR_URL=https://xdr.example.org
export FIREBREAK_OPENXDR_DEVICE=web-1
export FIREBREAK_OPENXDR_TOKEN_FILE=/etc/firebreak/openxdr.token
```

The file takes precedence over `FIREBREAK_OPENXDR_TOKEN`. Use HTTPS with a trusted certificate. HTTP is allowed only on loopback. Behind a trusted local reverse proxy, bind the traffic listener to loopback, enable `--local-proxy` and overwrite `X-Real-IP` with the client address. Otherwise every finding may identify the proxy.

FireBreak groups WAF hits and honeypot captures by minute, source IP, rule and action. OCSF 2004 findings include the origin, site, source IP, rule, action, count, first and last times, method and redacted path. Ordinary honeypot visits are evidence only. Raw packets, queries, bodies, cookies, authorization headers and submitted passwords stay out of the export.

The in-memory queue holds 1,024 hits. Delivery survives restart once the batch reaches `openxdr.sqlite3`. The outbox keeps up to 50,000 findings for seven days, dropping the oldest first. Check `openxdr` in authenticated `GET /local/status` for pending findings, drops, last success and last error. After HTTP 401, 403, 404 or any other response that a retry cannot fix, correct the configuration and restart to resume delivery. A damaged outbox is set aside as `openxdr.sqlite3.corrupt-<time>` and replaced with an empty one.

### Receive approved IP blocks and IP intelligence

Both features are off by default and use the same `FIREBREAK_OPENXDR_URL` as export. Enable either feature independently. Token files take precedence over `FIREBREAK_OPENXDR_ACTIONS_TOKEN` and `FIREBREAK_OPENXDR_INTEL_TOKEN`. Restart FireBreak after changing the environment.

**Approved blocks.** Register the executor for this site in OpenXDR. Issue a separate `actions:execute` token for exactly one asset group, without write permissions. Copy the integration UUID and the base64 Ed25519 public key from the OpenXDR console. Keep both hosts' clocks synchronized.

```sh
export FIREBREAK_OPENXDR_ACTIONS=1
export FIREBREAK_OPENXDR_ACTIONS_TOKEN_FILE=/etc/firebreak/actions.token
export FIREBREAK_OPENXDR_EXECUTOR_ID='<integration UUID>'
export FIREBREAK_OPENXDR_ACTION_KEY='<base64 public key>'
```

Set `FIREBREAK_OPENXDR_DIRECT_CLIENTS=1` **only when visitors connect directly to this host**. A CDN or reverse proxy can cause an entire site's traffic to share the same source address. Without confirmation, or with `--local-proxy`, FireBreak refuses new blocks and still accepts signed releases.

FireBreak polls for administrator-approved actions, verifies the signature before decoding the task and accepts single public IPs only. A block lasts four hours by default and at most 24 hours. The signed deadline applies even offline, after restart and in observation mode. Allow rules take priority. Existing blocks keep their expiry. Each site rule change and its receipt share a SQLite transaction. FireBreak returns the saved result for a repeated task from the same executor. It keeps pending receipts across restarts and clears delivered or permanently rejected results once the task is over 30 days old.

In **IP access lists**, review the OpenXDR source, remove a block or renew it as a local rule. A signed release from the same executor removes only the original rule, even after a site switch or during clock drift. Set `FIREBREAK_OPENXDR_ACTIONS=0` and restart to stop polling and receipt delivery. Existing rules still expire locally. Reconfigure the executor when moving to a different site.

**IP intelligence.** Set `FIREBREAK_OPENXDR_INTEL_TOKEN_FILE=/etc/firebreak/intel.token` with an `intel:read` token. FireBreak checks for updates every minute. It saves the last valid feed in `openxdr-intel.cache` (mode `0600`) in the data directory for reuse with the same endpoint and token. Single IPs and CIDR ranges stop matching at expiry. A feed containing a `/0` range is rejected in full. Matches never trigger blocks. With event export enabled, manual and confirmed matches are reported through the existing outbox. Matches from `openxdr:blocked` stay local.

Check **IP access lists** or the `openxdr.actions` and `openxdr.intel` fields of authenticated `GET /local/status` for poll and delivery errors, signature failures and recent matching visitors.

## Other ways to run

### Headless CLI

Run `make edge` without Node.js. Stop any other FireBreak instance using the same ports and start the [demo origin](#protect-a-site). Run from the repository root.

```sh
make edge
./bin/firebreak --data .data/cli \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080 \
  --site demo.test --origin http://127.0.0.1:13000 --enforce=false
```

From a second terminal in the repository, send the test request and read local counters and events. The CLI reads the management token from its data directory.

```sh
curl -fsS -H 'Host: demo.test' http://127.0.0.1:28080/
./bin/firebreak --data .data/cli --admin 127.0.0.1:29080 --read status
./bin/firebreak --data .data/cli --admin 127.0.0.1:29080 --read events
```

<details>
<summary><strong>Local management API</strong></summary>

The headless API requires a local Bearer token. Treat responses and configuration snapshots as private.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/status` | Read the current policy revision, counters and queue health |
| `GET /api/events` | Read recent local event summaries |
| `PUT /api/policy` | Replace the policy using the current revision. A stale revision returns HTTP 409 |
| `POST /api/reviews` | Save a local review and preview the redacted summary |

Use `--discover <directory>` to inspect a local configuration snapshot offline. The resulting report may include host names and paths.

</details>

For a standalone listener without the console, stop the WAF and run the CLI with a separate directory. This mode serves a maintenance response. Use the [console build](#run-a-standalone-honeypot) to manage honeypot packages.

```sh
./bin/firebreak --data .data/decoy --mode honeypot \
  --listen 127.0.0.1:28080 --admin 127.0.0.1:29080
```

### Go integration

[The embedded example](./examples/embedded/main.go) creates an HTTP handler with `gateway.New`. Use [`gateway`](./gateway/) for proxying, [`engine`](./engine/) and [`policy`](./policy/) for inspection, and [`contracts`](./contracts/) for configuration and events.

## Data and privacy

- Keep `admin.token`, the data directory and backups private. They can contain accounts, policies, credentials and captured requests. Never paste a token into a URL, terminal transcript or issue.
- Reviews are saved locally. Check every field before sharing a redacted summary. The built-in honeypot examples contain simulated credentials.
- AI features are optional. A configured model provider can receive operational summaries and the text you submit. Remove secrets and personal data before using the assistant.
- Observation is bounded. Check dropped or truncated events before drawing conclusions from an empty alert list.

## Development

The [console](./firebreak-frontend/) uses React, TypeScript and Vite. `make frontend` rebuilds its assets. Run `make build` to embed them in the executable, then restart it.

The [English catalog](./firebreak-frontend/src/i18n/en.ts) uses the Chinese UI text as keys. Keep placeholders intact and translate labels where they are displayed. The build includes the [localization tests](./firebreak-frontend/tests/i18n.test.mjs).

```sh
make test
GOWORK=off CGO_ENABLED=1 go test -race -mod=readonly -tags minirehs_regions ./...
```

The repository ships synthetic discovery fixtures. Additional compatibility tests run only when `FIREBREAK_UPSTREAM_FIXTURES` points to a dataset you are authorized to use.

When [reporting an issue](https://github.com/yaklang/firebreak/issues), include the output of `--version`, your platform, the run mode, and a minimal synthetic example with expected and actual results. Omit real requests, cookies, tokens, customer domains and unredacted screenshots.

## License

FireBreak Community Edition is licensed under the [GNU Affero General Public License, version 3 only](./LICENSE) (`AGPL-3.0-only`). For a release build, use the tag matching `firebreak-ce --version` in the [source repository](https://github.com/yaklang/firebreak).

Third-party components and data retain their own licenses, including the [DB-IP Lite databases](./internal/geoip/data/LICENSE) and the [bundled font](./firebreak-frontend/branding/OFL.txt).
