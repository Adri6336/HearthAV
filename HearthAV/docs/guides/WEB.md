# Local site checks in Firefox

This optional integration adds a local Firefox warning list. **Keep Firefox’s built-in protections on.**
The Debian package stages inert assets. It does not register a native application, enable an
extension, ship a default list or enroll a publisher. Verifying a list alone cannot prove
that any browser is checking addresses.

## What gets checked

The [Firefox listener](../../system/firefox/background.js) handles HTTP and HTTPS page and frame
requests exposed to [onBeforeRequest](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest/onBeforeRequest).
It checks each observable [redirect target](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/webRequest)
again. A match on a top-level GET opens a local warning page. A match in a frame or on
another method cancels the request without forwarding a form body. Earlier requests may
already have completed. Other extensions may interfere. This covers neither all web traffic
nor all ways a page can change. Unlisted pages, scripts, downloads, cached content,
internal browser pages, other profiles and other applications require separate controls.

The extension retrieves a verified snapshot at startup and every 30 seconds through
[Firefox native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging).
The only query is the constant JSON string `"snapshot"`. URLs and lookup hashes stay inside
the extension. It reads no browser history, sends no network requests and installs no TLS
certificate. The [native host](../../src/monitoring/web_reputation.py) accepts no lookup or update commands.
It runs as the browsing account. Browser settings, native host selection and the extension
itself remain under the control of that account. This is unsuitable as proof of managed
enforcement.

The toolbar shows **!** for a block and **?** for an incomplete check, empty list, missing host,
timeout or unusable list. A nonmatch has unknown safety. Unavailable checks leave Firefox’s
own decision in effect. No request receives an affirmative safety verdict. Keep the extension
pinned during evaluation. The badge is transient and the extension saves no navigation log.

The [local warning page](../../system/firefox/blocked.html) hides the original address. It explains
how to go back and what to do if you already signed in. This example was captured locally in Firefox.

![HearthAV warning page with the Go back shortcut and guidance for a sign-in or a suspected mistake](../images/HearthAV-Firefox.png)

## Sign a test list offline

Use a new private directory on a disposable signing system with OpenSSL 3. Keep the secret
key there. This example targets reserved test names and expires after one hour.

```sh
umask 077
openssl genpkey -algorithm Ed25519 -out guest.key
openssl pkey -in guest.key -pubout -outform DER -out guest.der
python3 -I - <<'PY'
import hashlib, time
from pathlib import Path
key = Path("guest.der").read_bytes()[-32:].hex()
print("Confirm this public key independently", key)
now = int(time.time())
entries = [b"host bad.invalid", b"url https://shared.invalid/login"]
digests = sorted(hashlib.sha256(entry).hexdigest() for entry in entries)
header = f"hearth-web-v1 guest 1 {now} {now+3600}\n"
Path("body").write_text(header + "".join(d + "\n" for d in digests), encoding="ascii")
PY
openssl pkeyutl -sign -rawin -inkey guest.key -in body -out signature
cat signature body > guest.list
```

The signature is 64 raw bytes followed by the signed ASCII body. The first line contains
the format, authorized source, positive generation, UTC issue time and exclusive expiry
in Unix seconds. The lifetime must be at most 24 hours. Each subsequent line contains one
lowercase SHA-256 digest followed by LF, sorted, without duplicates. At most 12,000 entries
fit the supported snapshot. The digest input excludes the newline.

* `host ` plus the exact serialized hostname matches every port on that host. List subdomains
  separately. Use lowercase ASCII, convert internationalized names to A-labels and remove
  the trailing DNS dot.
* `url ` plus scheme, `//` after the scheme colon, host, any non-default port and pathname
  covers one address across query strings. Use the browser URL serializer. Omit credentials,
  queries and fragments. Decode percent-encoded unreserved ASCII characters and uppercase
  the hex in other escapes. Paths longer than 8,192 serialized characters get only the
  host check and an incomplete warning on a nonmatch.

## Enable local Firefox checks

Use the installed desktop package, OpenSSL 3, a correct clock and the target
Firefox profile. Transfer only `guest.list` (your signed list) to the host. As administrator, confirm the
publisher and license, obtain the public key through a separate trusted channel and set
`PUBLIC_KEY` to that 64-character lowercase hex value. For the example the source is `guest`.

```sh
install -d -m 0755 /etc/hearthav-web /var/lib/hearthav-web
printf 'guest license-accepted %s\n' "$PUBLIC_KEY" > /etc/hearthav-web/authority
chmod 0644 /etc/hearthav-web/authority
/usr/bin/python3 -IBS /usr/lib/hearthav/web_reputation.py enroll < guest.list
/usr/bin/python3 -IBS /usr/lib/hearthav/web_reputation.py status
assets=/usr/share/hearthav/firefox
install -D -m 0755 "$assets/hearth-web" /usr/local/lib/hearthav/hearth-web
install -D -m 0644 "$assets/hearthav.web.json" /usr/lib/mozilla/native-messaging-hosts/hearthav.web.json
```

**Distribution & Sandboxed Browser Notes**

- **64-bit RPM distributions (Fedora, RHEL, Rocky, AlmaLinux, openSUSE):** Native Firefox builds read system-wide native messaging manifests from `/usr/lib64/mozilla/native-messaging-hosts/hearthav.web.json` rather than `/usr/lib/mozilla/native-messaging-hosts/hearthav.web.json`. Install `hearthav.web.json` to `/usr/lib64/mozilla/native-messaging-hosts/` on those systems.
- **Snap and Flatpak Firefox builds (Ubuntu Snap, Flathub):** Sandboxed Firefox packages cannot directly launch host native-messaging executables at `/usr/local/lib/hearthav/hearth-web`. Native messaging in Snap/Flatpak Firefox requires the `org.freedesktop.portal.WebExtensions` XDG portal (and host-side portal approval) or a native `.deb`/`.rpm` Firefox package.

In a new test profile, load `/usr/share/hearthav/firefox/manifest.json` through
`about:debugging#/runtime/this-firefox` as a temporary add-on. Verify the
[native manifest](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests)
and broad request permissions manually. The extension observer may flag these capabilities.
Keep the guest disconnected and navigate to `https://bad.invalid/` to check for the local
warning. Test an unlisted address separately. The temporary add-on will disappear at restart.

## Corrections and recovery

For a mistaken warning, record the time, list generation and affected site name locally.
Avoid sharing private URLs, codes or credentials. Have the publisher verify the mistake and
sign a corrected list at a higher generation with a nondecreasing issue time. A signed empty
list can retract every entry. There is no click-through override.

Use `/usr/bin/python3 -IBS /usr/lib/hearthav/web_reputation.py update < corrected.list`
as the guest administrator, then check `status` and repeat the affected test after refresh.
The root-owned signed file under `/var/lib/hearthav-web` also serves as the generation floor.
Updates serialize, validate the staged bytes and replace that file atomically. An expired
floor still prevents replay. Keep it in protected backups. If it is missing or corrupt,
restore a known current checkpoint before updating. Re-enrolling after deletion or rolling
back the host disk or clock can defeat freshness. This evaluation assumes trusted system
time, administrators and separately provisioned keys.

Run `/usr/bin/python3 -IBS test_web_reputation.py -v` in the source directory for ephemeral
signature and storage tests. With Node.js installed it also replays inert redirects,
normalization, expiry, correction, private data handling and failures through the real
listener using simulated browser APIs. This does not establish coverage on a live browser.

## Firefox integration test

[The browser fixture](../../core/tests/firefox.py) uses a disposable profile, temporary add-on,
throwaway signing key and local HTTP server. It refuses to run with any interface other
than loopback. Run as an ordinary user on a Linux test system with Firefox, Python 3,
OpenSSL 3, iproute2, unprivileged user namespaces and util-linux.

```sh
unshare --user --map-current-user --keep-caps --net /bin/sh -ec '
    ip link set lo up
    exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all --no-new-privs \
        /usr/bin/python3 -IBS core/tests/firefox.py
'
```

The temporary network namespace drops its capabilities after enabling its own loopback.
The test supplies a private authority directory owned by the test user through a fixture
wrapper. The actual list parser, signature verifier, native message exchange and browser
listener handle the request. Firefox 162.0 passed the local test. Allowed pages, frames
and form submissions reached the server. Listed addresses, including a redirect target,
did not reach it. Both top-level checks navigated to the extension's local warning page.
This covers one Linux browser build and local HTTP. Test permanent installation, other
versions, HTTPS, accessibility and list quality separately.
