"""In-memory registry mapping probe_id -> the exact DTD to serve.

When a payload is forged the admin app registers the matching DTD here;
the public catcher looks it up when the target fetches /<probe>.dtd. This
lets office/file-read probes use a clean query-string-free DTD URL (so no
'&' has to be XML-escaped inside an OOXML part).

Shared across the admin and catcher threads in one process; a lock guards
all access.
"""
import threading


class ProbeRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._map = {}

    def register(self, probe_id, dtd, meta=None):
        if not probe_id or not dtd:
            return
        with self._lock:
            self._map[probe_id] = {"dtd": dtd, "meta": meta or {}}

    def get(self, probe_id):
        with self._lock:
            entry = self._map.get(probe_id)
        return entry["dtd"] if entry else None

    def all(self):
        with self._lock:
            return {k: v["meta"] for k, v in self._map.items()}
