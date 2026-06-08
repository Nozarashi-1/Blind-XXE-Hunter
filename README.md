<div align="center">

# ⬡ Blind XXE Hunter

**Out-of-band (OAST) callback collector for blind XXE testing**

The XML-injection counterpart to XSS Hunter / Burp Collaborator / interactsh — catch DNS & HTTP callbacks, decode exfiltrated data, and forge payloads from a live cyberpunk dashboard.

![Python](https://img.shields.io/badge/python-3.9%2B-blue?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/flask-3.x-000000?logo=flask&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-active-success)

</div>

---

> [!WARNING]
> **For authorised security testing only.** Use this against your own systems, lab targets, or programs where you have explicit written permission (e.g. a bug-bounty scope). Unauthorised use against systems you don't own is illegal.

---

## What is blind XXE?

When a target's XML parser is vulnerable but the result never appears in the HTTP response, you make the parser **call back to you** over DNS or HTTP. Blind XXE Hunter catches those callbacks, decodes any exfiltrated file contents, and shows everything in a real-time dashboard. It also forges the matching XML payloads and DTD files for you — and even builds poisoned Office documents.

> The callback comes **from the target server**, not from your browser. So your listener has to be reachable *by the target*.

## ✨ Features

- 🛰️ **Dual catcher** — HTTP + DNS out-of-band callback collection
- 🧬 **9 payload vectors** — basic DTD, file-read, SSRF, parameter-entity, XInclude, SVG, UTF-16, plus DOCX & XLSX
- 📄 **Office document XXE** — builds valid `.docx` / `.xlsx` files with XXE injected into a chosen OOXML part
- 🔐 **File wrappers** — `php://filter` base64 / deflate to exfiltrate multi-line & binary files
- 🤖 **Auto-served DTDs** — per-probe registry serves the exact DTD at `/<probe>.dtd`, no manual hosting
- 📊 **Live dashboard** — cyberpunk UI with real-time feed, decoded exfil, raw request inspector
- 🔒 **Private by design** — dashboard binds to localhost; only the catcher is exposed
- 🪝 **Webhooks** — optional Slack/Discord ping on every hit
- 💾 **SQLite storage** — callbacks persisted, filterable, exportable

## 🏗️ How it works

```
                 ┌─────────────────────────────────────┐
   target  ──────►  catcher   :8888   HTTP callbacks + .dtd   (PUBLIC)
   parser  ──────►  dns        :53    DNS callbacks           (PUBLIC)
                 │                                       │
   you     ──────►  dashboard  :8000  console + API      (LOCALHOST ONLY)
                 └─────────────────────────────────────┘
```

The dashboard binds to `127.0.0.1` so your findings stay private even when the catcher is exposed to the internet.

## 🚀 Installation

```bash
git clone https://github.com/<your-username>/blind-xxe-hunter.git
cd blind-xxe-hunter
pip install -r requirements.txt        # flask + dnslib
```

> Python 3.9+. `dnslib` is only needed for the DNS catcher; HTTP-only mode runs without it.

## 📖 Usage

### Local target (Docker / VM / same host)

```bash
python3 xxe_hunter.py --open
```

| Service | URL |
|---|---|
| Dashboard | `http://127.0.0.1:8000` |
| Catcher | `http://localhost:8888` |

### Internet target (VPS)

**1. Point DNS at your VPS:**

```
xxe.example.com.      A     <VPS_IP>
*.xxe.example.com.    A     <VPS_IP>     # wildcard, for DNS callbacks
```

**2. Run on the VPS:**

```bash
sudo python3 xxe_hunter.py \
     --domain xxe.example.com \
     --public-ip <VPS_IP> \
     --catcher-port 80
```

`sudo` / root is needed to bind UDP/53 and TCP/80. To avoid root, use high ports + iptables:

```bash
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8888
iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-port 5353
python3 xxe_hunter.py --domain xxe.example.com --public-ip <VPS_IP> \
        --catcher-port 8888 --dns-port 5353
```

**3. Reach the private dashboard over an SSH tunnel:**

```bash
ssh -L 8000:127.0.0.1:8000 user@<VPS_IP>
# then open http://127.0.0.1:8000 locally
```

> Open inbound TCP/80 and UDP/53 in your firewall. **Never** expose port 8000.

## 🧪 Workflow

1. Open the dashboard → **PAYLOAD_FORGE** tab.
2. Pick a vector, set a **probe ID** (e.g. `login-form-01`), forge the payload.
3. Inject the XML into the target (request body, file upload, etc.). Office vectors download a ready file.
4. The catcher serves the `.dtd` automatically at `/<probe-id>.dtd` — no manual hosting.
5. Watch the **CALLBACK_FEED** light up. HTTP rows show decoded file contents; click **VIEW** for the full raw request.

## 🧬 Payload vectors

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

## 🔐 File wrappers

A raw `file://` exfil breaks when the file has newlines (they corrupt the callback URL). Pick a wrapper in the forge:

| Wrapper | What it does |
|---|---|
| `none` | Raw `file://` — fine for single-line files |
| `php-base64` | `php://filter/convert.base64-encode` — survives multi-line/binary content. **PHP targets only.** |
| `php-deflate` | adds `zlib.deflate` before base64 — smaller payloads for big files |

Decoding a captured `c=` value:

```bash
echo '<captured-base64>' | base64 -d                              # php-base64
echo '<captured-base64>' | base64 -d | zlib-flate -uncompress     # php-deflate
```

## 📄 Office documents (DOCX / XLSX)

OOXML files are ZIP archives of XML parts; some server-side processors parse them with a vulnerable reader. The `docx` / `xlsx` vectors build a **valid** document with an external-entity DOCTYPE injected into a chosen part (default `word/document.xml` / `xl/workbook.xml`; `[Content_Types].xml` and the worksheet are also selectable). Forging one downloads the file and auto-registers its DTD, so the catcher serves the right thing when the target opens it.

## 🖥️ Dashboard

| Tab | What it does |
|---|---|
| **CALLBACK_FEED** | Live counters + table of incoming DNS/HTTP/DTD callbacks, filter, raw-request inspector |
| **PAYLOAD_FORGE** | Pick a vector, set probe ID / target file / wrapper, forge the payload or download an office doc |
| **INTEL** | Cheatsheet: which vector when, high-value targets, parser support matrix |

## ⚙️ CLI options

```
--config PATH        config file (default config.yaml)
--domain D           callback domain
--public-ip IP       IP advertised in DNS answers
--catcher-port N     public HTTP catcher port (default 8888)
--admin-port N       dashboard port (default 8000)
--dns-port N         DNS catcher port (default 53)
--no-dns             disable DNS catcher (HTTP-only)
--token T            require ?token=T on the dashboard
--open               open the dashboard in a browser
```

All options can also be set in `config.yaml`, plus `webhook_url` for a Slack/Discord ping on every hit.

## 📁 Project structure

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

## 📝 Notes & limitations

- Multi-line files break a plain URL exfil — use the `php-base64` wrapper and decode the result.
- Some parsers (`Go encoding/xml`) ignore external entities entirely; `expat` resolves DNS but not external-entity HTTP fetches. See the **INTEL** tab's parser matrix.
- Stored callbacks live in `hits.db` (SQLite). Delete it to reset, or use **PURGE** in the UI.
- DNS-only callbacks require delegating the NS record for your zone to the VPS; HTTP callbacks only need the A / wildcard records.

## 🤝 Contributing

Issues and PRs welcome. New payload vectors, parser quirks, and wrapper techniques are especially appreciated.

## 📜 License

Released under the [MIT License](LICENSE).

---

<div align="center">
<sub>Built for learning and authorised security testing. Hack responsibly.</sub>
</div>
