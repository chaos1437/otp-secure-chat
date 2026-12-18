#!/usr/bin/env python3
"""Live push of the plugin into a running exteraGram/AyuGram4A over the SDK
development server — no reinstall, no repo refresh, no app restart.

Setup on the phone: enable developer mode + the development server.
On the PC:
    adb forward tcp:42690 localabstract:exteragram_devserver
    python3 scripts/dev_reload.py

The server only accepts ADB and the app itself, so this is loopback-only.
"""
import argparse
import json
import socket
import sys

DEFAULT_HOST, DEFAULT_PORT = "127.0.0.1", 42690
PLUGIN_ID = "otp_secure_chat"


def _rpc(sock, msg):
    sock.sendall(json.dumps(msg).encode("utf-8"))
    buf = b""
    sock.settimeout(20)
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        try:
            return json.loads(buf.decode("utf-8"))
        except json.JSONDecodeError:
            continue
    try:
        return json.loads(buf.decode("utf-8"))
    except Exception:
        return {"raw": buf.decode("utf-8", "replace")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--plugin", default="plugins/otp_secure_chat/otp_secure_chat.plugin")
    ap.add_argument("--once", action="store_true", help="push once and exit")
    args = ap.parse_args()

    import os
    import time
    src = open(args.plugin, encoding="utf-8").read()

    with socket.create_connection((args.host, args.port), timeout=10) as s:
        print("ping:", _rpc(s, {"@": "ping", "#": "1"}))
        last = None
        while True:
            try:
                cur = (os.path.getmtime(args.plugin), os.path.getsize(args.plugin))
            except OSError:
                cur = last
            if cur != last:
                last = cur
                r1 = _rpc(s, {"@": "write_plugin", "#": "w",
                              "plugin_id": PLUGIN_ID, "content": src})
                r2 = _rpc(s, {"@": "reload_plugin", "#": "r",
                              "plugin_id": PLUGIN_ID})
                print(f"write -> {r1}\nreload -> {r2}")
                src = open(args.plugin, encoding="utf-8").read()
            if args.once:
                break
            time.sleep(1.5)


if __name__ == "__main__":
    sys.exit(main())
