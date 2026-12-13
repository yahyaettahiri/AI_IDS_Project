"""Envoi des caractéristiques vers l'agent de détection (JSON, un message par flux)."""
import json
import logging
import socket
import sys
import time
import urllib.error
import urllib.request

log = logging.getLogger("collector.transport")


class Sender:
    def send(self, message):
        raise NotImplementedError

    def close(self):
        pass


class StdoutSender(Sender):
    def send(self, message):
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()


class FileSender(Sender):
    """Écrit un fichier JSON Lines (utile pour les tests et la démo)."""

    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")

    def send(self, message):
        self.f.write(json.dumps(message) + "\n")
        self.f.flush()

    def close(self):
        self.f.close()


class HttpSender(Sender):
    """POST JSON vers l'API de l'agent de détection (ex. http://localhost:8000/ingest)."""

    def __init__(self, url, retries=3, timeout=5.0, token=None):
        self.url, self.retries, self.timeout, self.token = url, retries, timeout, token

    def send(self, message):
        data = json.dumps(message).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(1, self.retries + 1):
            try:
                req = urllib.request.Request(self.url, data=data, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=self.timeout):
                    return
            except (urllib.error.URLError, OSError) as exc:
                log.warning("Envoi HTTP échoué (%d/%d): %s", attempt, self.retries, exc)
                time.sleep(0.5 * attempt)
        log.error("Message abandonné après %d tentatives", self.retries)


class TcpSender(Sender):
    """Socket TCP, un JSON par ligne, avec reconnexion automatique (host:port)."""

    def __init__(self, target):
        host, port = target.rsplit(":", 1)
        self.addr = (host, int(port))
        self.sock = None

    def _connect(self):
        self.sock = socket.create_connection(self.addr, timeout=5)

    def send(self, message):
        line = (json.dumps(message) + "\n").encode("utf-8")
        for _ in range(2):
            try:
                if self.sock is None:
                    self._connect()
                self.sock.sendall(line)
                return
            except OSError as exc:
                log.warning("Envoi TCP échoué: %s", exc)
                self.close()
        log.error("Message abandonné (connexion TCP impossible)")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            finally:
                self.sock = None


class RedisSender(Sender):
    """Pousse les messages dans une liste Redis (file d'attente). Nécessite `pip install redis`."""

    def __init__(self, url, key="flows"):
        import redis  # import tardif : dépendance optionnelle
        self.r = redis.Redis.from_url(url)
        self.key = key

    def send(self, message):
        self.r.rpush(self.key, json.dumps(message))


def make_sender(kind, target=None, token=None, redis_key="flows"):
    if kind == "stdout":
        return StdoutSender()
    if kind == "file":
        return FileSender(target or "flows.jsonl")
    if kind == "http":
        return HttpSender(target, token=token)
    if kind == "tcp":
        return TcpSender(target)
    if kind == "redis":
        return RedisSender(target or "redis://localhost:6379/0", redis_key)
    raise ValueError(f"Sortie inconnue: {kind}")
