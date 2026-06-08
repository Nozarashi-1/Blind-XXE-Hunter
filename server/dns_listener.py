"""DNS responder/catcher.

Answers every A query with the configured public IP and logs the queried
name + source. DNS-only callbacks are the fallback when the target parser
refuses outbound HTTP but still resolves hostnames (e.g. expat).

Probe ID is extracted from the leftmost label of the queried subdomain,
e.g.  probe-001.xxe.example.com  ->  probe-001
"""
import threading
import socketserver

try:
    from dnslib import DNSRecord, RR, A, QTYPE, RCODE
    _HAVE_DNSLIB = True
except ImportError:  # graceful: tool still runs HTTP-only
    _HAVE_DNSLIB = False


def _probe_from_qname(qname, callback_domain):
    name = qname.rstrip(".")
    # strip the callback domain suffix if present
    suffix = "." + callback_domain.rstrip(".")
    if name.lower().endswith(suffix.lower()):
        name = name[: -len(suffix)]
    return name.split(".")[0] if name else None


class DNSListener:
    def __init__(self, storage, host, port, public_ip,
                 callback_domain, on_hit=None):
        self.storage = storage
        self.host = host
        self.port = port
        self.public_ip = public_ip
        self.callback_domain = callback_domain
        self.on_hit = on_hit
        self._server = None
        self._thread = None

    def available(self):
        return _HAVE_DNSLIB

    def start(self):
        if not _HAVE_DNSLIB:
            print("[dns] dnslib not installed — DNS catcher disabled. "
                  "pip install dnslib to enable.")
            return False

        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                client_ip = self.client_address[0]
                try:
                    req = DNSRecord.parse(data)
                except Exception:
                    return
                qname = str(req.q.qname)
                qtype = QTYPE[req.q.qtype]
                probe = _probe_from_qname(qname, outer.callback_domain)

                reply = req.reply()
                if qtype in ("A", "ANY"):
                    reply.add_answer(
                        RR(qname, QTYPE.A, rdata=A(outer.public_ip), ttl=60))
                else:
                    reply.header.rcode = RCODE.NOERROR
                sock.sendto(reply.pack(), self.client_address)

                raw = (f"DNS {qtype} query\n"
                       f"qname:  {qname}\n"
                       f"source: {client_ip}\n"
                       f"answer: {outer.public_ip} (ttl 60)")
                outer.storage.add(
                    proto="DNS", source_ip=client_ip, probe_id=probe,
                    query_name=qname, method=qtype, raw=raw,
                    meta={"qtype": qtype})
                if outer.on_hit:
                    outer.on_hit("DNS", client_ip, probe)

        try:
            self._server = socketserver.ThreadingUDPServer(
                (self.host, self.port), Handler)
        except PermissionError:
            print(f"[dns] cannot bind UDP/{self.port} — needs root "
                  f"(or use a high port + iptables redirect). DNS disabled.")
            return False
        except OSError as e:
            print(f"[dns] bind failed on {self.host}:{self.port} — {e}")
            return False

        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)
        self._thread.start()
        print(f"[dns] catcher listening on udp {self.host}:{self.port} "
              f"-> answering {self.public_ip}")
        return True

    def stop(self):
        if self._server:
            self._server.shutdown()
