#!/usr/bin/env python3
"""
Blind XXE Hunter — out-of-band XXE callback collector.

Starts three services:
  • public HTTP catcher  (catches callbacks + serves .dtd files)
  • DNS responder        (catches DNS-only callbacks)
  • private dashboard     (localhost console + API)

For authorised security testing only.

Usage:
    python3 xxe_hunter.py
    python3 xxe_hunter.py --domain xxe.example.com --public-ip 1.2.3.4
    python3 xxe_hunter.py --no-dns --catcher-port 80
"""
import argparse
import sys
import time
import webbrowser

from server.storage import Storage
from server.registry import ProbeRegistry
from server.dns_listener import DNSListener
from server.http_listener import build_catcher, build_admin, ServerThread

BANNER = r"""
   ___  _ _         _    __  ____  _____   _   _             _
  | _ )| (_)_ _  __| |   \ \/ /\ \/ / __| | | | |_  _ _ _  | |_ ___ _ _
  | _ \| | | ' \/ _` |    >  <  >  <| _|  | |_| | || | ' \ |  _/ -_) '_|
  |___/|_|_|_||_\__,_|   /_/\_\/_/\_\___|  \___/ \_,_|_||_| \__\___|_|
                    out-of-band XXE callback hunter  v1.0
"""

DEFAULTS = {
    "callback_domain": "localhost",
    "public_ip": "127.0.0.1",
    "catcher_host": "0.0.0.0",
    "catcher_port": 8888,
    "dns_enabled": True,
    "dns_host": "0.0.0.0",
    "dns_port": 53,
    "admin_host": "127.0.0.1",
    "admin_port": 8000,
    "admin_token": "",
    "webhook_url": "",
    "db_path": "hits.db",
    "max_hits": 1000,
}


def load_config(path):
    cfg = dict(DEFAULTS)
    if not path:
        return cfg
    try:
        import yaml  # optional
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        cfg.update({k: v for k, v in data.items() if v is not None})
    except ImportError:
        # minimal YAML-ish fallback so the tool runs without PyYAML
        try:
            with open(path) as f:
                for line in f:
                    line = line.split("#")[0].strip()
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    k, v = k.strip(), v.strip().strip('"').strip("'")
                    if v in ("true", "True"):
                        v = True
                    elif v in ("false", "False"):
                        v = False
                    elif v.isdigit():
                        v = int(v)
                    if k in cfg:
                        cfg[k] = v
        except FileNotFoundError:
            print(f"[!] config {path} not found, using defaults")
    except FileNotFoundError:
        print(f"[!] config {path} not found, using defaults")
    return cfg


def parse_args():
    p = argparse.ArgumentParser(description="Blind XXE Hunter")
    p.add_argument("-c", "--config", default="config.yaml")
    p.add_argument("--domain", help="callback domain")
    p.add_argument("--public-ip", help="public IP advertised in DNS answers")
    p.add_argument("--catcher-port", type=int)
    p.add_argument("--admin-port", type=int)
    p.add_argument("--dns-port", type=int)
    p.add_argument("--no-dns", action="store_true")
    p.add_argument("--token", help="dashboard access token")
    p.add_argument("--open", action="store_true",
                   help="open dashboard in browser")
    return p.parse_args()


def main():
    args = parse_args()
    cfg = load_config(args.config)

    if args.domain:        cfg["callback_domain"] = args.domain
    if args.public_ip:     cfg["public_ip"] = args.public_ip
    if args.catcher_port:  cfg["catcher_port"] = args.catcher_port
    if args.admin_port:    cfg["admin_port"] = args.admin_port
    if args.dns_port:      cfg["dns_port"] = args.dns_port
    if args.no_dns:        cfg["dns_enabled"] = False
    if args.token:         cfg["admin_token"] = args.token

    print(BANNER)

    storage = Storage(cfg["db_path"], max_hits=int(cfg["max_hits"]))
    registry = ProbeRegistry()

    # public HTTP catcher
    catcher = build_catcher(storage, cfg, registry)
    catcher_thread = ServerThread(
        catcher, cfg["catcher_host"], int(cfg["catcher_port"]))
    catcher_thread.start()
    print(f"[http] catcher  : http://{cfg['catcher_host']}:"
          f"{cfg['catcher_port']}  (callbacks + .dtd)")

    # DNS catcher
    dns = None
    if cfg["dns_enabled"]:
        dns = DNSListener(
            storage, cfg["dns_host"], int(cfg["dns_port"]),
            cfg["public_ip"], cfg["callback_domain"])
        dns.start()

    # private admin dashboard
    admin = build_admin(storage, cfg, registry)
    admin_thread = ServerThread(
        admin, cfg["admin_host"], int(cfg["admin_port"]))
    admin_thread.start()
    url = f"http://{cfg['admin_host']}:{cfg['admin_port']}/"
    if cfg["admin_token"]:
        url += f"?token={cfg['admin_token']}"
    print(f"[ui]   dashboard: {url}")
    print(f"\n  callback domain : {cfg['callback_domain']}")
    print(f"  public IP       : {cfg['public_ip']}")
    print("\n  Press Ctrl+C to stop.\n")

    if args.open:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] shutting down…")
        catcher_thread.shutdown()
        admin_thread.shutdown()
        if dns:
            dns.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
