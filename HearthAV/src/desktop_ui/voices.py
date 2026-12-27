# SPDX-License-Identifier: GPL-2.0-only
"""Desktop and setup audio. No audio dependencies in the scanner."""
import hashlib
import io
import math
import os
from pathlib import Path
import struct
import subprocess
import threading
import time
import wave
import zipfile
import zlib

import desktop_choices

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
    "disc": "Silver Disc  ·  Hi-fi", "daybreak": "Daybreak  ·  Chimes", "off": "Silent",
}
LEVELS = {"all": "All alerts & status", "critical": "Critical alerts only", "silent": "Silent"}
EVENT_BANKS = {"default": "Use main bank", **BANKS}
VOLUMES = {str(n): f"{n}%" for n in (25, 50, 75, 100)}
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
    return desktop_choices.read(CHOICE, BANKS, missing="light", invalid="off")


def _silence():
    with _lock:
        if _playing:
            _playing[1].terminate()


def choose(name):
    desktop_choices.write(CHOICE, name, BANKS)
    if name == "off":
        _silence()


def selected_level():
    return desktop_choices.read(LEVEL_CHOICE, LEVELS, missing="all", invalid="silent")


def choose_level(level):
    desktop_choices.write(LEVEL_CHOICE, level, LEVELS)
    if level == "silent":
        _silence()


def selected_volume():
    return desktop_choices.read(CHOICE.with_name("sound-volume"), VOLUMES, missing="100", invalid="25")


def choose_volume(percent):
    desktop_choices.write(CHOICE.with_name("sound-volume"), percent, VOLUMES)


def _cue_path(cue):
    if not isinstance(cue, str) or cue not in CUES:
        raise ValueError("Unknown sound event")
    return CHOICE.with_name("sound-cue-" + cue)


def selected_event(cue):
    """A per-event instrument or mute can override the main bank, never the alert level."""
    return desktop_choices.read(_cue_path(cue), EVENT_BANKS, missing="default", invalid="off")


def choose_event(cue, name):
    desktop_choices.write(_cue_path(cue), name, EVENT_BANKS)


def event_bank(cue):
    bank = selected()
    if bank == "off" or cue == "install-ready":
        return bank
    override = selected_event(cue)
    return bank if override == "default" else override


def cue_allowed(cue, *, preview=False):
    if preview:
        return True
    level = selected_level()
    if level == "silent":
        return False
    if level == "critical":
        return cue in CRITICAL_CUES
    return True


def archive_for(bank):
    """Keep the legacy Rescue payload intact and each desktop bank below the guard limit."""
    if not isinstance(bank, str) or bank not in BANKS or bank == "off":
        raise ValueError("Unknown sound bank")
    if bank in ("light", "alloy"):
        return BUNDLE
    return BUNDLE.with_name(f"voices-{bank}.zip")


def audio(bank, cue):
    """Only pass the bounded, canonical PCM format emitted by the bank builder to a player."""
    if not isinstance(cue, str) or cue not in CUES:
        raise ValueError("Unknown sound")
    try:
        with zipfile.ZipFile(archive_for(bank)) as archive:
            item = archive.getinfo(f"{bank}/{cue}.wav")
            if not 44 + 240 * 4 <= item.file_size <= 300000 or item.compress_type != zipfile.ZIP_DEFLATED:
                raise ValueError("Unexpected sound entry")
            data = archive.read(item)
        with wave.open(io.BytesIO(data)) as stream:
            frames = stream.getnframes()
            if (stream.getparams()[:3] != (2, 2, 22050) or len(data) != 44 + frames * 4
                    or len(stream.readframes(frames)) != frames * 4):
                raise ValueError("Unexpected sound format")
    except (zlib.error, RuntimeError, struct.error) as exc:
        raise ValueError("Unreadable sound entry") from exc
    return data


def _attenuate(data, percent):
    """Scale the bounded, bundled stereo PCM on the audio thread. Never boost the peak."""
    if percent == "100":
        return data
    if percent not in VOLUMES:
        raise ValueError("Unknown volume")
    gain = int(percent)
    with wave.open(io.BytesIO(data)) as src:
        if src.getparams()[:3] != (2, 2, 22050) or not 240 <= src.getnframes() <= 75000:
            raise ValueError("Unexpected sound format")
        raw = src.readframes(src.getnframes())
        if len(raw) != src.getnframes() * 4:
            raise ValueError("Truncated sound")
    samples = [round(sample * gain / 100) for sample, in struct.iter_unpack("<h", raw)]
    result = io.BytesIO()
    with wave.open(result, "wb") as out:
        out.setparams((2, 2, 22050, len(samples) // 2, "NONE", ""))
        out.writeframes(struct.pack(f"<{len(samples)}h", *samples))
    return result.getvalue()


def waveform(bank, cue, *, volume="100"):
    """Return the kit's 240 mono peak windows, duration and stereo peak for a desktop cue."""
    try:
        with wave.open(io.BytesIO(_attenuate(audio(bank, cue), volume))) as stream:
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
        bank = event_bank(cue)
        if bank == "off" or not cue_allowed(cue, preview=bool(preview)):
            return
        install = cue == "install-ready"
        if install:
            with ORBIT.open("rb") as stream:
                data = stream.read(ORBIT_BYTES + 1)
            if len(data) != ORBIT_BYTES or hashlib.sha256(data).hexdigest() != ORBIT_SHA256:
                return
        else:
            data = _attenuate(audio(bank, cue), selected_volume())
        level = 1 + ALERTS.index(cue) if cue in ALERTS else 0
        env = {k: os.environ[k] for k in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
               if k in os.environ}
        env.update(PATH="/usr/bin:/bin", LANG="C")
        for cmd in (["/usr/bin/paplay", "--stream-name=HearthAV", "--property=media.role=event"],
                    ["/usr/bin/pw-play", "-"], ["/usr/bin/aplay", "-q"]):
            if not os.access(cmd[0], os.X_OK):
                continue
            with _lock:
                # The user may have muted or changed banks during decode or device retry.
                if (preview and preview.cancelled) or bank != event_bank(cue) or not cue_allowed(
                        cue, preview=bool(preview)):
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
    except (OSError, EOFError, ValueError, KeyError, wave.Error, subprocess.SubprocessError, zipfile.BadZipFile):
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
