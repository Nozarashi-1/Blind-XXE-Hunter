# ⬡ Blind XXE Hunter

An out-of-band (OAST) callback collector for **blind XXE** testing — the
XML-injection counterpart to XSS Hunter / Burp Collaborator / interactsh.

When a target's XML parser is vulnerable but the result never appears in the
response, you make the parser *call back to you* over DNS or HTTP. This tool
catches those callbacks, decodes any exfiltrated data, and shows everything in
a live dashboard. It also forges the matching payloads and DTD files for you.

> ⚠️ **For authorised security testing only** — your own systems, lab targets,
> or programs where you have explicit written permission (e.g. a bug-bounty
> scope). Unauthorised use against systems you don't own is illegal.

---

## How blind XXE callbacks actually reach you

The callback comes **from the target server**, not from your browser. So your
listener must be reachable *by the target*:

| Target location | What you need |
|---|---|
| Local (Docker / VM / same host) | `localhost` or your LAN IP — works out of the box |
| On the internet | A **public VPS** + a domain with a wildcard DNS record |

The tool runs three services:

```
                 ┌─────────────────────────────────────┐
   target  ──────►  catcher   :8888   HTTP callbacks + .dtd   (PUBLIC)
   parser  ──────►  dns        :53    DNS callbacks           (PUBLIC)
                 │                                       │
   you     ──────►  dashboard  :8000  console + API      (LOCALHOST ONLY)
                 └─────────────────────────────────────┘
```

The dashboard binds to `127.0.0.1` so your findings stay private even when the
catcher is exposed to the internet.

---

## Install

```bash
cd blind-xxe-hunter
pip install -r requirements.txt        # flask + dnslib
```

(Python 3.9+. `dnslib` is only needed for the DNS catcher; HTTP-only mode runs
without it.)

## Run

### Local target

```bash
python3 xxe_hunter.py --open
```

Dashboard → `http://127.0.0.1:8000`
Catcher   → `http://localhost:8888`

### Internet target (VPS)

1. Point DNS at your VPS:
   - `xxe.example.com.      A     <VPS_IP>`
   - `*.xxe.example.com.    A     <VPS_IP>`   (wildcard, for DNS callbacks)
2. Run:

```bash
sudo python3 xxe_hunter.py \
     --domain xxe.example.com \
     --public-ip <VPS_IP> \
     --catcher-port 80
```

`sudo` / root is needed to bind UDP/53 and TCP/80. To avoid running as root,
use high ports and redirect with iptables:

```bash
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8888
iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-port 5353
python3 xxe_hunter.py --domain xxe.example.com --public-ip <VPS_IP> \
        --catcher-port 8888 --dns-port 5353
```

Keep the dashboard private — reach it over an SSH tunnel:

```bash
ssh -L 8000:127.0.0.1:8000 user@vps
```

---

## Workflow

1. Open the dashboard → **PAYLOAD_FORGE** tab.
2. Pick a vector, set a **probe ID** (e.g. `probe-001`), forge the payload.
3. Inject the XML into the target (request body, file upload, etc).
4. The catcher serves the `.dtd` automatically at `/<probe-id>.dtd` — no manual
   hosting needed.
5. Watch the **CALLBACK_FEED** light up. HTTP exfil rows show decoded file
   contents; click **VIEW** for the full raw request.

## Payload vectors

| Vector | Use when |
|---|---|
| `basic-dtd` | Standard XML body, DOCTYPE allowed |
| `file-read` | Read & exfiltrate a server file over HTTP |
| `ssrf` | Reach cloud metadata / internal hosts |
| `parameter` | Direct external general entities are filtered |
| `xinclude` | DOCTYPE is stripped by a WAF |
| `svg` | Image / import upload endpoint parses XML |
| `utf16` | A naive `<!DOCTYPE` string filter to bypass |
| `docx` | Endpoint parses uploaded **Word** files server-side |
| `xlsx` | Endpoint imports/parses uploaded **Excel** files |

## File wrappers (exfiltrating multi-line / binary files)

A raw `file://` exfil breaks when the file has newlines (they corrupt the
callback URL). Pick a wrapper in the forge:

| Wrapper | What it does |
|---|---|
| `none` | Raw `file://` — fine for single-line files |
| `php-base64` | `php://filter/convert.base64-encode` — base64-encodes the file so multi-line/binary content survives. **PHP targets only.** Decode the `c=` value you receive. |
| `php-deflate` | adds `zlib.deflate` before base64 — smaller payloads for big files. gzip-inflate, then base64-decode. |

Example decode of a captured `c=` value:

```bash
echo '<captured-base64>' | base64 -d                 # php-base64
echo '<captured-base64>' | base64 -d | zlib-flate -uncompress   # php-deflate
```

## Office documents (DOCX / XLSX)

OOXML files are ZIP archives of XML parts; some server-side processors parse
those parts with a vulnerable reader. The `docx` / `xlsx` vectors build a
**valid** document with an external-entity DOCTYPE injected into a chosen part
(default `word/document.xml` / `xl/workbook.xml`; `[Content_Types].xml` and the
worksheet are also selectable). Forging one downloads the file and auto-registers
its DTD, so the catcher serves the right thing when the target opens it.

Upload the generated file to the avatar/import/document endpoint and watch the
feed. The exfil arrives base64-encoded (office vectors default to `php-base64`).

---

## CLI options

```
--config PATH        config file (default config.yaml)
--domain D           callback domain
--public-ip IP       IP advertised in DNS answers
--catcher-port N     public HTTP catcher port
--admin-port N       dashboard port
--dns-port N         DNS catcher port
--no-dns             disable DNS catcher (HTTP-only)
--token T            require ?token=T on the dashboard
--open               open the dashboard in a browser
```

All of these can also be set in `config.yaml`, plus `webhook_url` to get a
Slack/Discord ping on every hit.

---

## Layout

```
blind-xxe-hunter/
├── xxe_hunter.py          entry point — starts all three services
├── config.yaml            configuration
├── requirements.txt
├── server/
│   ├── http_listener.py   catcher + .dtd server + dashboard API
│   ├── dns_listener.py    DNS responder/catcher
│   ├── payloads.py        payload + DTD generator (+ file wrappers)
│   ├── office.py          DOCX / XLSX OOXML XXE builder
│   ├── registry.py        per-probe DTD registry
│   └── storage.py         SQLite store
└── static/
    ├── index.html         cyberpunk dashboard
    ├── style.css
    └── app.js
```

## Notes & limitations

- Multi-line files (e.g. full `/etc/passwd`) can break a plain URL exfil — wrap
  with the PHP `php://filter/convert.base64-encode/...` resource and decode the
  base64 you receive.
- Some parsers (Go `encoding/xml`) ignore external entities entirely; `expat`
  resolves DNS but not external entity HTTP fetches. See the **INTEL** tab's
  parser matrix.
- Stored callbacks live in `hits.db` (SQLite). Delete it to reset, or use
  **PURGE** in the UI.
