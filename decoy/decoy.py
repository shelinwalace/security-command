#!/usr/bin/env python3
"""STRAWHATS decoy: looks like an old backup server. Nothing real lives here, so any connection is suspicious.
Logs one line per touch to /var/log/decoy.log:  ISO-TIME-Z KIND IP PORT extra
Port 22 drips junk before the SSH banner (tarpit); web ports show a fake login page and log the attempt."""
import socket, threading, time, os, re
LOG, PORTS = "/var/log/decoy.log", [22, 80, 443, 445, 3389, 5432, 8007]
SLOTS = threading.BoundedSemaphore(32)
PAGE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx/1.18.0\r\nConnection: close\r\n\r\n"
        b"<html><head><title>Backup Server - Login</title></head><body><h3>Backup Server 2.4</h3>"
        b"<form method=post><input name=user placeholder=user><input name=pass type=password><button>Login</button></form></body></html>")


def log(kind, ip, port, extra=""):
    extra = re.sub(r"[^\x20-\x7e]", "?", extra)[:120]
    try:
        if os.path.exists(LOG) and os.path.getsize(LOG) > 5_000_000: os.replace(LOG, LOG + ".1")
        with open(LOG, "a") as f: f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {kind} {ip} {port} {extra}\n")
    except Exception: pass


def handle(c, ip, port):
    try:
        c.settimeout(15)
        if port == 22:
            end = time.time() + 600
            while time.time() < end:
                c.sendall(b"%x\r\n" % int.from_bytes(os.urandom(4), "big")); time.sleep(10)
        elif port in (80, 443, 8007):
            req = c.recv(2048).decode("latin-1", "replace")
            first = req.split("\r\n", 1)[0]
            if first.startswith("POST"):
                body = req.split("\r\n\r\n", 1)[-1]
                u = re.search(r"user=([^&\s]{0,40})", body)
                log("LOGIN", ip, port, "user=" + (u.group(1) if u else "?"))
            elif first: log("HTTP", ip, port, first[:100])
            c.sendall(PAGE)
        else:
            c.recv(256)
    except Exception: pass
    finally:
        try: c.close()
        except Exception: pass
        SLOTS.release()


def serve(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(32)
    while True:
        try:
            c, a = s.accept()
            log("CONNECT", a[0], port)
            if SLOTS.acquire(blocking=False): threading.Thread(target=handle, args=(c, a[0], port), daemon=True).start()
            else: c.close()
        except Exception: time.sleep(1)


for p in PORTS: threading.Thread(target=serve, args=(p,), daemon=True).start()
while True: time.sleep(3600)
