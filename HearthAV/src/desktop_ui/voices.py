# SPDX-License-Identifier: GPL-2.0-only
"""Desktop and setup audio. No audio dependencies in the scanner."""
import hashlib
import io
import math
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import threading
import time
import wave
import zipfile

_HERE = Path(__file__).resolve().parent
HERE = _HERE.parents[1] if _HERE.parent.name == "src" and (_HERE.parents[1] / "hearthav").is_file() else _HERE
BUNDLE = HERE / ("voices.zip" if HERE == Path("/usr/lib/hearthav") else "system/voices.zip")
# The installer alone carries the long First Light score. Keep it out of
# the notification banks, manual scanner tests and the desktop preview list.
ORBIT = HERE / "system/orbit.wav"
ORBIT_BYTES = 514252
ORBIT_SHA256 = "5c1f6ddd73c7e558901bf59f3754d41afd1f370274ef922efc3e4899be02d8d7"
CHOICE = Path.home()/".config/hearthav/sound"
LEVEL_CHOICE = Path.home()/".config/hearthav/sound-level"
BANKS = {
    "light": "First Light  ·  Vocal synth", "alloy": "Polished Alloy  ·  Chrome",
    "dew": "Dew Drop  ·  Glass", "flash": "Pixel Flash  ·  Electric",
    "dial": "Dial Tone  ·  8-bit", "jelly": "Jelly Keys  ·  Bubble",
    "disc": "Silver Disc  ·  Hi-fi", "off": "Silent",
}
LEVELS = {"all": "All alerts & status", "critical": "Critical alerts only", "silent": "Silent"}
CRITICAL_CUES = frozenset({"match", "intrusion", "protection-lost", "install-ready"})
CUES = {
    "activate": "Protection activated", "deactivate": "Protection deactivated",
    "resumed": "Protection restored", "first-run": "First launch", "setup-ready": "Setup complete",
    "test-failed": "Scanner test failed", "offline-ready": "Offline recovery ready",
    "disconnected": "Connection lost", "updated": "Threat list updated",
    "scan-start": "Scan started", "scan-finished": "Scan finished", "scan-stopped": "Scan stopped",
    "quarantined": "File quarantined", "restored-file": "File restored", "report-saved": "Report saved",
    "advisory": "New activity", "review": "Needs review", "incomplete": "Scan incomplete",
    "protection-lost": "Protection interrupted", "match": "Possible threat", "intrusion": "Major intrusion",
}
ALERTS = ("review", "incomplete", "test-failed", "protection-lost", "match", "intrusion")
_lock = threading.Lock()
_playing = None


def family(cue):
    """Teach the urgency of each cue without changing playback priority."""
    if cue in ("match", "intrusion", "protection-lost"):
        return "Critical threat", "danger"
    if cue in ALERTS or cue in ("advisory", "disconnected"):
        return "Attention & review", "caution"
    return "Status & completion", None


def selected():
    try:
        fd = os.open(CHOICE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src:
            st = os.fstat(fd)
            if st.st_uid == os.getuid() and stat.S_ISREG(st.st_mode) and st.st_size <= 16:
                name = src.read(17).decode("ascii").strip()
                if name in BANKS:
                    return name
    except FileNotFoundError:
        return "light"
    except (OSError, ValueError):
        pass
    return "off"


def choose(name):
    if name not in BANKS:
        raise ValueError("Unknown sound bank")
    directory = CHOICE.parent
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    st = directory.lstat()
    if st.st_uid != os.getuid() or not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022:
        raise ValueError("Check permissions on the HearthAV sound folder.")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        f = Path(tmp)/"choice"
        f.write_text(name, encoding="ascii")
        f.chmod(0o600)
        f.replace(CHOICE)
    if name == "off":
        with _lock:
            if _playing:
                _playing[1].terminate()


def selected_level():
    """Return the calm sound-level preference: 'all', 'critical', or 'silent'."""
    try:
        fd = os.open(LEVEL_CHOICE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src:
            st = os.fstat(fd)
            if st.st_uid == os.getuid() and stat.S_ISREG(st.st_mode) and st.st_size <= 16:
                level = src.read(17).decode("ascii").strip()
                if level in LEVELS:
                    return level
    except FileNotFoundError:
        return "all"
    except (OSError, ValueError):
        pass
    return "silent"


def choose_level(level):
    if level not in LEVELS:
        raise ValueError("Unknown sound level")
    directory = LEVEL_CHOICE.parent
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    st = directory.lstat()
    if st.st_uid != os.getuid() or not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022:
        raise ValueError("Check permissions on the HearthAV sound folder.")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        f = Path(tmp)/"level"
        f.write_text(level, encoding="ascii")
        f.chmod(0o600)
        f.replace(LEVEL_CHOICE)
    if level == "silent":
        with _lock:
            if _playing:
                _playing[1].terminate()


def cue_allowed(cue, *, preview=False):
    if preview:
        return True
    level = selected_level()
    if level == "silent":
        return False
    if level == "critical":
        return cue in CRITICAL_CUES
    return True


def audio(bank, cue):
    if bank not in BANKS or bank == "off" or cue not in CUES:
        raise ValueError("Unknown sound")
    with zipfile.ZipFile(BUNDLE) as archive:
        item = archive.getinfo(f"{bank}/{cue}.wav")
        if item.file_size > 300000:
            raise ValueError("Unexpected sound size")
        return archive.read(item)


def waveform(bank, cue):
    """Return the kit's 240 mono peak windows, duration and stereo peak for a desktop cue."""
    try:
        with wave.open(io.BytesIO(audio(bank, cue))) as stream:
            if stream.getparams()[:3] != (2, 2, 22050):
                return None
            count = stream.getnframes()
            if not 240 <= count <= 75000:
                return None
            raw = stream.readframes(count)
            if len(raw) != count * 4:
                return None
    except (OSError, EOFError, ValueError, KeyError, wave.Error, zipfile.BadZipFile):
        return None
    peak = max(abs(sample) for sample, in struct.iter_unpack("<h", raw))
    mono = [abs(left + right) for left, right in struct.iter_unpack("<hh", raw)]
    scale = 255 / (max(mono) or 1)
    # As in the player build, distribute extra samples to the first windows.
    width, extra = divmod(count, 240)
    start = 0
    bars = []
    for i in range(240):
        end = start + width + (i < extra)
        amplitude = int(max(mono[start:end]) * scale + .5)
        bars.append(max(1, round(52 * (amplitude / 255) ** .8)))
        start = end
    return bars, count / 22050, 20 * math.log10(peak / 32768) if peak else -math.inf


class Preview:
    """A preview may be cancelled before the player starts, or after another cue takes over."""
    started = None
    cancelled = False

    def stop(self):
        with _lock:
            self.cancelled = True
            if _playing and _playing[2] is self:
                _playing[1].terminate()


def _emit(cue, preview, callback):
    global _playing
    ok = False
    try:
        bank = selected()
        if bank == "off" or not cue_allowed(cue, preview=bool(preview)):
            return
        install = cue == "install-ready"
        if install:
            with ORBIT.open("rb") as stream:
                data = stream.read(ORBIT_BYTES + 1)
            if len(data) != ORBIT_BYTES or hashlib.sha256(data).hexdigest() != ORBIT_SHA256:
                return
        else:
            data = audio(bank, cue)
        level = 1 + ALERTS.index(cue) if cue in ALERTS else 0
        env = {k: os.environ[k] for k in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
               if k in os.environ}
        env.update(PATH="/usr/bin:/bin", LANG="C")
        for cmd in (["/usr/bin/paplay", "--stream-name=HearthAV", "--property=media.role=event"],
                    ["/usr/bin/pw-play", "-"], ["/usr/bin/aplay", "-q"]):
            if not os.access(cmd[0], os.X_OK):
                continue
            with _lock:
                if preview and preview.cancelled:
                    return
                if _playing and _playing[1].poll() is None:
                    # A preview never interrupts a live alert or suppresses the next one.
                    if not _playing[2] and (preview or level <= _playing[0]):
                        return
                    _playing[1].terminate()
                proc = subprocess.Popen(cmd, cwd="/", env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                _playing = (level, proc, preview)
                if preview:
                    preview.started = time.monotonic()
            try:
                # Allow time to open and drain the audio device around Orbit's 5.83 s.
                started = time.monotonic()
                proc.communicate(data, timeout=10 if install else 6)
                if proc.returncode == 0:
                    ok = True
                    return
                # Retry immediate device-open failures only. A late failure
                # may have already sounded the first notes of the installation.
                if proc.returncode < 0 or (install and time.monotonic() - started >= .5):
                    return
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                with _lock:
                    if _playing and _playing[1] is proc:
                        _playing = None
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile):
        pass  # Never hide a visual notification or block a scan on audio.
    finally:
        if callback:
            callback(ok)


def play(cue, *, preview=False, callback=None):
    install = cue == "install-ready" and not preview
    if (cue in CUES or install) and os.geteuid() != 0:
        handle = Preview() if preview else None
        try:
            # Setup may close or launch the desktop as soon as the success page
            # appears. Keep its temporary files alive until the player drains.
            threading.Thread(target=_emit, args=(cue, handle, callback), daemon=not install).start()
        except (OSError, RuntimeError):
            # Audio is optional. The preview caller handles an absent player.
            return None
        return handle
