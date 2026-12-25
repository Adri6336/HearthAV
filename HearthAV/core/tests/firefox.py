#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Loopback-only Firefox integration test with a fresh profile and a signed, inert fixture."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from zipfile import ZipFile

SOURCE = Path(__file__).resolve().parents[2]
ASSETS = SOURCE/"system/firefox"
sys.path.insert(0, str(SOURCE / "tests"))
import _paths  # noqa: F401
import generation
import web_reputation as web


class Pages(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.server.posts.append(self.path)
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        self.server.paths.append(self.path)
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", "/login?redirect")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if self.path == "/forms":
            self.wfile.write(b"""<title>Forms</title>
<iframe name="first"></iframe><iframe name="second"></iframe>
<iframe src="/login?frame"></iframe><iframe src="/ordinary-frame"></iframe>
<form method="post" target="first" action="/login?form"><input name="fixture" value="test"></form>
<form method="post" target="second" action="/ordinary-form"><input name="fixture" value="test"></form>
<script>for (const form of document.forms) form.submit();</script>""")
            return
        self.wfile.write(b"<title>Local fixture</title>")


def site_list(home, origin):
    key = home/"test.key"
    generation.openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    pub = generation.openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
    web.ROOT, web.OWNER = home, os.getuid()
    authority = home/web.AUTHORITY
    authority.parent.mkdir(parents=True)
    (home/web.CURRENT).parent.mkdir(parents=True)
    authority.write_text("guest license-accepted "+pub.hex()+"\n")
    authority.chmod(0o644)
    now = int(time.time())
    body = home/"list"
    digest = hashlib.sha256(("url "+origin+"/login").encode()).hexdigest()
    body.write_text(f"hearth-web-v1 guest 1 {now} {now+300}\n{digest}\n")
    signature = generation.openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", body)
    web.install(signature+body.read_bytes(), enroll=True)
    key.unlink()
    # Redirect only this disposable host's filesystem and owner. The installed
    # host has no path or environment option to choose another trust root.
    program = home/"native"
    program.write_text(f"""#!/usr/bin/python3 -IBS
import os, sys
from pathlib import Path
sys.path.insert(0, {str(SOURCE)!r})
import web_reputation as web
web.ROOT, web.OWNER = Path(__file__).parent, os.getuid()
sys.exit(web.main(["native"]))
""")
    program.chmod(0o700)
    manifest = json.loads((ASSETS/"hearthav.web.json").read_text())
    manifest["path"] = str(program)
    folder = home/".mozilla/native-messaging-hosts"
    folder.mkdir(parents=True)
    (folder/"hearthav.web.json").write_text(json.dumps(manifest))


def receive(stream):
    length = bytearray()
    while len(length) < 9:
        char = stream.read(1)
        if char == b":" and length:
            return json.loads(stream.read(int(length)))
        if not char.isdigit():
            break
        length += char
    raise ValueError("Invalid Firefox test response")


@contextmanager
def browser(home):
    # The listener only exists inside a dedicated, disconnected network namespace.
    with socket.socket() as peer:
        peer.bind(("127.0.0.1", 0))
        address = peer.getsockname()
    profile = home/"profile"
    profile.mkdir()
    prefs = {"marionette.port": address[1], "browser.shell.checkDefaultBrowser": False,
             "browser.startup.page": 0, "browser.startup.homepage": "about:blank",
             "browser.startup.firstrunSkipsHomepage": True, "browser.aboutwelcome.enabled": False,
             "datareporting.policy.dataSubmissionEnabled": False}
    (profile/"user.js").write_text("".join(
        f"user_pref({json.dumps(k)}, {json.dumps(v)});\n" for k, v in prefs.items()))
    env = dict(PATH="/usr/bin:/bin", HOME=str(home), TMPDIR=str(home), XDG_RUNTIME_DIR=str(home),
               MOZ_HEADLESS="1", MOZ_CRASHREPORTER_DISABLE="1", LANG="C.UTF-8")
    process = subprocess.Popen(["/usr/bin/firefox", "--no-remote", "--profile", profile, "--marionette",
                                "about:blank"], cwd=home, env=env, stdin=subprocess.DEVNULL)
    try:
        for _ in range(200):
            if process.poll() is not None:
                raise RuntimeError("Browser closed during startup")
            try:
                channel = socket.create_connection(address, timeout=15)
                break
            except ConnectionRefusedError:
                time.sleep(.1)
        else:
            raise TimeoutError("No Firefox test listener")
        with channel, channel.makefile("rb") as stream:
            assert receive(stream)["applicationType"] == "gecko"
            count = 0

            def call(method, **params):
                nonlocal count
                count += 1
                data = json.dumps([0, count, method, params]).encode()
                channel.sendall(str(len(data)).encode()+b":"+data)
                kind, index, error, reply = receive(stream)
                assert (kind, index, error) == (1, count, None), (method, error)
                return reply

            session = call("WebDriver:NewSession", capabilities={"alwaysMatch": {}})
            assert Path(session["capabilities"]["moz:profile"]).samefile(profile)
            print("Temporary Firefox profile", session["capabilities"]["browserVersion"])
            yield call
            call("Marionette:Quit", flags=["eForceQuit"])
            process.wait(timeout=10)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    if (not __debug__ or not os.getuid() or os.getuid() != os.geteuid()
            or [name for _, name in socket.if_nameindex()] != ["lo"]):
        raise SystemExit("Use an ordinary account in a loopback-only network namespace.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Pages) as server:
        home = Path(tmp)
        origin = "http://127.0.0.1:"+str(server.server_port)
        site_list(home, origin)
        package = home/"fixture.xpi"
        with ZipFile(package, "w") as archive:
            for name in ("manifest.json", "background.js", "blocked.html"):
                archive.write(ASSETS/name, name)
        server.paths, server.posts = [], []
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with browser(home) as call:
                call("Addon:Install", path=str(package), temporary=True)
                for path, blocked in (("/ok", False), ("/login?direct", True), ("/start", True)):
                    call("WebDriver:Navigate", url=origin+path)
                    # An extension page is a privileged browsing context.
                    # Check its URL and the server's receipt without reading it.
                    url = call("WebDriver:GetCurrentURL")["value"]
                    if blocked:
                        assert url.startswith("moz-extension://") and url.endswith("/blocked.html"), (url, server.paths)
                    else:
                        assert url == origin+path and call("WebDriver:GetTitle")["value"] == "Local fixture"
                assert "/ok" in server.paths and "/start" in server.paths
                call("WebDriver:Navigate", url=origin+"/forms")
                for _ in range(50):
                    if "/ordinary-frame" in server.paths and "/ordinary-form" in server.posts:
                        break
                    time.sleep(.1)
                # Navigate away before inspecting both sets of requests.
                call("WebDriver:Navigate", url=origin+"/end")
                assert "/ordinary-frame" in server.paths and server.posts == ["/ordinary-form"], server.posts
                assert not any(p.startswith("/login") for p in server.paths)
        finally:
            server.shutdown()
            worker.join()
    print("PASS signed snapshot, ordinary navigation, listed navigation, redirects, frames and form submissions")


if __name__ == "__main__":
    main()
