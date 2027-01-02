# SPDX-License-Identifier: GPL-2.0-only
"""Tri-Domain Thermal & Battery/Energy Governor (HearthThermPower, H10b).

Pure-stdlib runtime module for HearthRescue v2 providing hardened sysfs reads
(``O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC``), strict temperature sanitization
(rejecting ``0xFFFF`` Kelvin ``65261.85 C``, NaN, Inf, overflow, negative
spikes, and flagged zero faults), CPU + NVMe/SATA hwmon sampling with a 1-2 s
NVMe polling cadence, AC/USB-C PD/battery sampling ignoring ``scope=Device``
peripherals, anti-windup ``H10b`` ``TriDomainGovernor``, ``BacklightDimmer``
with exact restoration, energy estimator (``0.0 J/hr`` idle), and a coupled
4-node RC ODE thermal/battery simulator.
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import math
import os
from pathlib import Path
import stat
import statistics
import tempfile
import time
from typing import Any

DEFAULT_GOVERNOR = "H10b_tri_domain_pid"
SUPPORTS_LOW_BATT_CHECKPOINT = True
SUPPORTS_BACKLIGHT_DIM = True

SAFE_TEMP_MIN_C = -20.0
SAFE_TEMP_MAX_C = 150.0
BATT_TEMP_MIN_C = -20.0
BATT_TEMP_MAX_C = 100.0

CPU_CEIL_AC_C = 85.0
CPU_CEIL_DC_C = 75.0
CPU_CRIT_DEFAULT_C = 95.0
NVME_CEIL_AC_C = 68.0
NVME_CEIL_DC_C = 60.0
NVME_CRIT_DEFAULT_C = 80.0

BATT_CEIL_C = 42.0
BATT_CHECKPOINT_TEMP_C = 45.0
BATT_CHECKPOINT_SOC_PCT = 15
BATT_CHECKPOINT_MIN = 10.0

H10B_MARGIN_C = 2.5
H10B_MAX_BOOST = 0.08
NVME_POLL_INTERVAL_S = 1.0

_KELVIN_SENTINEL_C = 65261.85
_MAX_SYSFS_READ_LIMIT = 4096
_MAX_NUMERIC_STR_LEN = 32
_MAX_ABS_RAW_INT = 10**9
_MAX_EST_MINUTES = 14400.0

_CPU_CHIPS = frozenset({"coretemp", "k10temp", "zenpower", "acpitz"})
_NVME_CHIPS = frozenset({"nvme", "drivetemp"})
_AC_TYPES = frozenset({"mains", "usb", "usb_pd", "usb_c", "usb_pd_drp", "usb_dcp", "usb_aca"})
_USB_AC_MODES = frozenset({
    "pd", "pd_drp", "pd_pps", "dcp", "aca", "c",
    "usb_c", "usb_pd", "usb_pd_drp", "usb_dcp", "usb_aca",
})
_OPEN_BASE = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
_OPEN_READ_FLAGS = os.O_RDONLY | _OPEN_BASE
_OPEN_WRITE_FLAGS = os.O_WRONLY | _OPEN_BASE


@dataclass(frozen=True)
class ThermalSnapshot:
    """Sanitized point-in-time CPU and storage thermal reading."""

    cpu_temp_c: float | None = None
    cpu_ceil_c: float = CPU_CEIL_AC_C
    cpu_crit_c: float = CPU_CRIT_DEFAULT_C
    nvme_temp_c: float | None = None
    nvme_ceil_c: float = NVME_CEIL_AC_C
    nvme_crit_c: float = NVME_CRIT_DEFAULT_C
    cpu_chip: str | None = None
    nvme_chip: str | None = None
    sensor_degraded: bool = False
    warnings: tuple[str, ...] = ()
    sampled_monotonic_s: float = 0.0
    nvme_polled_monotonic_s: float | None = None
    nvme_reused: bool = False
    rejected_readings: tuple[str, ...] = ()
    cpu_present: bool = False
    nvme_present: bool = False


@dataclass(frozen=True)
class BatterySnapshot:
    """Sanitized system power/battery state excluding peripheral devices."""

    present: bool = False
    on_ac: bool = True
    ac_sources: tuple[str, ...] = ()
    battery_name: str | None = None
    capacity_pct: int | None = None
    status: str = "Unknown"
    power_w: float | None = None
    temp_c: float | None = None
    est_minutes_remaining: float | None = None
    ignored_devices: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass
class GovernorState:
    """Persistent PID and sensor-history state for ``TriDomainGovernor``."""

    int_cpu: float = 0.0
    int_nvme: float = 0.0
    prev_cpu_c: float | None = None
    prev_nvme_c: float | None = None
    last_monotonic_s: float | None = None
    seen_cpu_sensor: bool = False
    seen_nvme_sensor: bool = False
    last_nvme_temp_c: float | None = None
    last_nvme_poll_s: float | None = None
    step_count: int = 0


@dataclass(frozen=True)
class GovernorDecision:
    """Actuation decision emitted on each control tick."""

    workers: int
    io_mb_s: float
    sleep_ms: float
    u_cpu: float
    u_nvme: float
    dim_backlight: bool
    recommended_mode: str
    auto_checkpoint: bool
    pause_reason: str | None
    sensor_degraded: bool
    reasons: tuple[str, ...] = ()


def _clamp(value: float, lo: float, hi: float) -> float:
    return lo if value < lo else (hi if value > hi else value)


def _read_sysfs_with_status(path: str | os.PathLike[str], limit: int = 64) -> tuple[str | None, str | None]:
    """Read a regular sysfs attribute without following symlinks."""
    if limit <= 0:
        return None, "invalid_limit"
    read_cap = min(int(limit), _MAX_SYSFS_READ_LIMIT)
    fd: int | None = None
    try:
        fd = os.open(os.fspath(path), _OPEN_READ_FLAGS)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, "non_regular"
        raw = os.read(fd, read_cap + 1)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "symlink"
        if exc.errno == errno.ENODEV:
            return None, "enodev"
        if exc.errno == errno.ENOENT:
            return None, "enoent"
        return None, f"errno_{exc.errno}"
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(raw) > read_cap or b"\x00" in raw:
        return None, "oversize_or_nul"
    trimmed = raw.rstrip(b"\r\n \t")
    try:
        text = trimmed.decode("ascii").strip()
    except UnicodeDecodeError:
        return None, "decode_error"
    return (text, None) if text else (None, "empty")


def read_sysfs_attr(path: str | os.PathLike[str], limit: int = 64) -> str | None:
    """Safely read a regular sysfs attribute file without following symlinks."""
    value, _ = _read_sysfs_with_status(path, limit=limit)
    return value


def _write_sysfs_attr(path: str | os.PathLike[str], value: str) -> bool:
    """Write ASCII text to a regular sysfs file without following symlinks."""
    payload = (value + "\n").encode("ascii")
    fd: int | None = None
    try:
        fd = os.open(os.fspath(path), _OPEN_WRITE_FLAGS)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        return os.write(fd, payload) == len(payload)
    except OSError:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def sanitize_temp_c(
    raw: Any,
    *,
    millideg: bool = True,
    default_c: float | None = None,
    min_c: float = SAFE_TEMP_MIN_C,
    max_c: float = SAFE_TEMP_MAX_C,
    reject_zero: bool = False,
) -> float | None:
    """Validate and convert a raw temperature reading to degrees Celsius."""
    if raw is None or isinstance(raw, bool):
        return default_c
    if isinstance(raw, (int, float)):
        if isinstance(raw, float) and not math.isfinite(raw):
            return default_c
        if abs(raw) > _MAX_ABS_RAW_INT:
            return default_c
        temp_c = raw / 1000.0 if millideg else float(raw)
    elif isinstance(raw, str):
        text = raw.strip()
        if not text or len(text) > _MAX_NUMERIC_STR_LEN or "_" in text:
            return default_c
        try:
            num = float(text) if any(ch in text for ch in ".eE") else int(text, 10)
        except (ValueError, OverflowError):
            return default_c
        if (isinstance(num, float) and not math.isfinite(num)) or abs(num) > _MAX_ABS_RAW_INT:
            return default_c
        temp_c = num / 1000.0 if millideg else float(num)
    else:
        return default_c
    if not math.isfinite(temp_c) or abs(temp_c - _KELVIN_SENTINEL_C) < 0.5:
        return default_c
    if (reject_zero and temp_c == 0.0) or temp_c < min_c or temp_c > max_c:
        return default_c
    return round(temp_c, 3)


def _sanitize_batt_temp_c(raw: Any) -> float | None:
    """Convert Linux ``power_supply/BAT*/temp`` (tenths C, mC, or C) safely."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, float):
        return sanitize_temp_c(raw, millideg=False, min_c=BATT_TEMP_MIN_C, max_c=BATT_TEMP_MAX_C)
    if isinstance(raw, str):
        text = raw.strip()
        if not text or len(text) > _MAX_NUMERIC_STR_LEN or "_" in text:
            return None
        if any(ch in text for ch in ".eE"):
            return sanitize_temp_c(text, millideg=False, min_c=BATT_TEMP_MIN_C, max_c=BATT_TEMP_MAX_C)
        try:
            ival = int(text, 10)
        except (ValueError, OverflowError):
            return None
    elif isinstance(raw, int):
        ival = raw
    else:
        return None
    if abs(ival) > _MAX_ABS_RAW_INT:
        return None
    return sanitize_temp_c(
        ival / (1000.0 if abs(ival) >= 2000 else 10.0),
        millideg=False, min_c=BATT_TEMP_MIN_C, max_c=BATT_TEMP_MAX_C,
    )


def _parse_bounded_int(raw: str | None, lo: int, hi: int) -> int | None:
    if raw is None or len(raw) > _MAX_NUMERIC_STR_LEN or "_" in raw:
        return None
    try:
        val = int(raw.strip(), 10)
    except ValueError:
        return None
    return val if lo <= val <= hi else None


def _parse_positive_float(raw: str | None, *, scale: float = 1.0, max_val: float = 1e6) -> float | None:
    if raw is None or len(raw) > _MAX_NUMERIC_STR_LEN or "_" in raw:
        return None
    try:
        val = float(raw.strip()) / scale
    except (ValueError, OverflowError):
        return None
    return val if math.isfinite(val) and 0.0 <= val <= max_val else None


def _unpack_prev_nvme(prev_nvme: Any) -> tuple[float | None, float | None, float, float, str | None]:
    if isinstance(prev_nvme, ThermalSnapshot):
        return (
            prev_nvme.nvme_temp_c, prev_nvme.nvme_polled_monotonic_s,
            prev_nvme.nvme_ceil_c, prev_nvme.nvme_crit_c, prev_nvme.nvme_chip,
        )
    if isinstance(prev_nvme, tuple) and len(prev_nvme) == 2:
        return prev_nvme[0], prev_nvme[1], NVME_CEIL_AC_C, NVME_CRIT_DEFAULT_C, "nvme"
    if isinstance(prev_nvme, dict):
        return (
            prev_nvme.get("nvme_temp_c", prev_nvme.get("temp_c")),
            prev_nvme.get("nvme_polled_monotonic_s", prev_nvme.get("polled_monotonic_s")),
            float(prev_nvme.get("nvme_ceil_c", NVME_CEIL_AC_C)),
            float(prev_nvme.get("nvme_crit_c", NVME_CRIT_DEFAULT_C)),
            prev_nvme.get("nvme_chip", "nvme"),
        )
    return None, None, NVME_CEIL_AC_C, NVME_CRIT_DEFAULT_C, None


def _scan_hwmon_chip(
    chip_dir: Path, chip_name: str, default_ceil_c: float, default_crit_c: float,
    warnings: list[str], rejected: list[str],
) -> tuple[float | None, float, float, bool]:
    """Read all ``temp*_input``/``max``/``crit`` attributes for one hwmon chip."""
    try:
        entries = sorted(chip_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        warnings.append(f"{chip_name}_listdir_failed")
        return None, default_ceil_c, default_crit_c, True
    inputs: list[float] = []
    maxs: list[float] = []
    crits: list[float] = []
    fault = False
    for entry in entries:
        name = entry.name
        if not name.startswith("temp") or not name.endswith(("_input", "_max", "_crit")):
            continue
        raw, err = _read_sysfs_with_status(entry)
        if err is not None:
            warnings.append(f"{chip_name}:{name}:{err}")
            if name.endswith("_input"):
                fault = True
                rejected.append(f"{chip_name}/{name}")
            continue
        if name.endswith("_input"):
            val = sanitize_temp_c(raw, millideg=True, reject_zero=True)
            if val is None:
                fault = True
                warnings.append(f"{chip_name}:{name}:invalid")
                rejected.append(f"{chip_name}/{name}")
            else:
                inputs.append(val)
        else:
            lo = 30.0 if name.endswith("_max") else 40.0
            val = sanitize_temp_c(raw, millideg=True, min_c=lo, max_c=130.0)
            if val is None:
                rejected.append(f"{chip_name}/{name}")
                warnings.append(f"{chip_name}:{name}:sentinel_rejected")
            else:
                (maxs if name.endswith("_max") else crits).append(val)
    crit_c = min(default_crit_c, min(crits)) if crits else default_crit_c
    ceil_c = min(default_ceil_c, min(maxs)) if maxs else default_ceil_c
    if crit_c > 35.0:
        ceil_c = min(ceil_c, crit_c - 5.0)
    return (max(inputs) if inputs else None), round(ceil_c, 2), round(crit_c, 2), fault


def sample_hwmon_sensors(
    hwmon_root: Path = Path("/sys/class/hwmon"),
    *,
    poll_nvme: bool = True,
    prev_nvme: Any = None,
    prev_snapshot: ThermalSnapshot | None = None,
    now_monotonic: float | None = None,
) -> ThermalSnapshot:
    """Sample CPU and NVMe/SATA hwmon sensors with a >=1 s NVMe cadence."""
    root = Path(hwmon_root)
    now = float(time.monotonic() if now_monotonic is None else now_monotonic)
    warnings: list[str] = []
    rejected: list[str] = []
    p_temp, p_ts, p_ceil, p_crit, p_chip = _unpack_prev_nvme(prev_nvme)
    in_window = p_temp is not None and p_ts is not None and 0.0 <= (now - p_ts) < NVME_POLL_INTERVAL_S
    nvme_reused = (not poll_nvme and p_temp is not None) or (poll_nvme and in_window)
    should_poll_nvme = bool(poll_nvme) and not nvme_reused

    cpu_temp: float | None = None
    cpu_ceil, cpu_crit, cpu_chip, cpu_present = CPU_CEIL_AC_C, CPU_CRIT_DEFAULT_C, None, False
    nvme_temp = p_temp if nvme_reused else None
    nvme_ceil = p_ceil if nvme_reused else NVME_CEIL_AC_C
    nvme_crit = p_crit if nvme_reused else NVME_CRIT_DEFAULT_C
    nvme_chip = p_chip if nvme_reused else None
    nvme_present = nvme_reused and p_temp is not None
    nvme_ts = p_ts if nvme_reused else None
    degraded = False

    if not root.is_dir():
        warnings.append("hwmon_root_missing")
    else:
        try:
            chip_dirs = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError:
            chip_dirs, degraded = [], True
            warnings.append("hwmon_root_unreadable")
        for chip_dir in chip_dirs:
            raw_name = read_sysfs_attr(chip_dir / "name")
            if raw_name is None:
                continue
            cname = raw_name.lower()
            if cname in _CPU_CHIPS:
                cpu_present = True
                t_c, c_ceil, c_crit, fault = _scan_hwmon_chip(
                    chip_dir, cname, CPU_CEIL_AC_C, CPU_CRIT_DEFAULT_C, warnings, rejected
                )
                degraded = degraded or fault
                if (t_c is not None and (cpu_temp is None or t_c > cpu_temp)) or cpu_chip is None:
                    cpu_temp = t_c if t_c is not None else cpu_temp
                    cpu_ceil, cpu_crit, cpu_chip = c_ceil, c_crit, cname
            elif cname in _NVME_CHIPS and should_poll_nvme:
                nvme_present, nvme_ts = True, now
                t_c, n_ceil, n_crit, fault = _scan_hwmon_chip(
                    chip_dir, cname, NVME_CEIL_AC_C, NVME_CRIT_DEFAULT_C, warnings, rejected
                )
                degraded = degraded or fault
                if (t_c is not None and (nvme_temp is None or t_c > nvme_temp)) or nvme_chip is None:
                    nvme_temp = t_c if t_c is not None else nvme_temp
                    nvme_ceil, nvme_crit, nvme_chip = n_ceil, n_crit, cname

    if prev_snapshot is not None:
        if prev_snapshot.cpu_present and cpu_temp is None:
            degraded = True
            warnings.append("cpu_sensor_disappeared")
        if prev_snapshot.nvme_present and nvme_temp is None:
            degraded = True
            warnings.append("nvme_sensor_disappeared")
    elif should_poll_nvme and p_temp is not None and nvme_temp is None:
        degraded = True
        warnings.append("nvme_sensor_disappeared")

    return ThermalSnapshot(
        cpu_temp_c=cpu_temp, cpu_ceil_c=cpu_ceil, cpu_crit_c=cpu_crit,
        nvme_temp_c=nvme_temp, nvme_ceil_c=nvme_ceil, nvme_crit_c=nvme_crit,
        cpu_chip=cpu_chip, nvme_chip=nvme_chip, sensor_degraded=degraded,
        warnings=tuple(warnings), sampled_monotonic_s=now,
        nvme_polled_monotonic_s=nvme_ts, nvme_reused=nvme_reused,
        rejected_readings=tuple(rejected), cpu_present=cpu_present, nvme_present=nvme_present,
    )


def _is_usb_ac_supply(entry_dir: Path) -> bool:
    usb_type_raw = read_sysfs_attr(entry_dir / "usb_type", limit=128)
    if not usb_type_raw:
        return False
    lower = usb_type_raw.lower()
    if "[" in lower:
        start = lower.index("[") + 1
        end = lower.find("]", start)
        if end >= start:
            return lower[start:end].strip() in _USB_AC_MODES
    return bool({tok.strip() for tok in lower.replace(",", " ").split() if tok.strip()} & _USB_AC_MODES)


def _read_single_battery(entry_dir: Path, warnings: list[str]) -> dict[str, Any]:
    name = entry_dir.name
    cap = _parse_bounded_int(read_sysfs_attr(entry_dir / "capacity"), 0, 100)
    status = read_sysfs_attr(entry_dir / "status") or "Unknown"
    temp_raw = read_sysfs_attr(entry_dir / "temp")
    temp_c = _sanitize_batt_temp_c(temp_raw) if temp_raw is not None else None
    if temp_raw is not None and temp_c is None:
        warnings.append(f"{name}:invalid_temp")
    power_w = _parse_positive_float(read_sysfs_attr(entry_dir / "power_now"), scale=1e6, max_val=500.0)
    if power_w is None:
        volt_v = _parse_positive_float(read_sysfs_attr(entry_dir / "voltage_now"), scale=1e6, max_val=100.0)
        curr_a = _parse_positive_float(read_sysfs_attr(entry_dir / "current_now"), scale=1e6, max_val=50.0)
        power_w = round(volt_v * curr_a, 3) if (volt_v is not None and curr_a is not None) else None
    est_min = _parse_positive_float(
        read_sysfs_attr(entry_dir / "time_to_empty_now"), scale=60.0, max_val=_MAX_EST_MINUTES
    )
    if est_min is None and status.lower() == "discharging":
        energy_wh = _parse_positive_float(read_sysfs_attr(entry_dir / "energy_now"), scale=1e6, max_val=1000.0)
        if energy_wh is not None and power_w is not None and power_w > 0.1:
            est_min = min(_MAX_EST_MINUTES, (energy_wh / power_w) * 60.0)
        else:
            charge = _parse_positive_float(read_sysfs_attr(entry_dir / "charge_now"), max_val=1e9)
            curr = _parse_positive_float(read_sysfs_attr(entry_dir / "current_now"), max_val=5e7)
            if charge is not None and curr is not None and curr > 1000.0:
                est_min = min(_MAX_EST_MINUTES, (charge / curr) * 60.0)
    return {
        "name": name, "capacity_pct": cap, "status": status,
        "power_w": round(power_w, 3) if power_w is not None else None,
        "temp_c": temp_c, "est_minutes_remaining": round(est_min, 2) if est_min is not None else None,
    }


def sample_battery_state(power_root: Path = Path("/sys/class/power_supply")) -> BatterySnapshot:
    """Sample AC/USB-C PD status and system batteries, ignoring ``scope=Device``."""
    root = Path(power_root)
    if not root.is_dir():
        return BatterySnapshot(present=False, on_ac=True, warnings=("power_root_missing",))
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError:
        return BatterySnapshot(present=False, on_ac=True, warnings=("power_root_unreadable",))
    ac_sources: list[str] = []
    ignored: list[str] = []
    warnings: list[str] = []
    batteries: list[dict[str, Any]] = []
    for entry in entries:
        scope, scope_err = _read_sysfs_with_status(entry / "scope")
        if scope_err == "symlink":
            warnings.append(f"{entry.name}:scope_symlink_ignored")
            ignored.append(entry.name)
            continue
        if scope is not None and scope.lower() == "device":
            ignored.append(entry.name)
            continue
        psy_type = read_sysfs_attr(entry / "type")
        if psy_type is None:
            continue
        t_low = psy_type.lower()
        if t_low in _AC_TYPES:
            if _parse_bounded_int(read_sysfs_attr(entry / "online"), 0, 1) == 1 and (
                t_low != "usb" or _is_usb_ac_supply(entry)
            ):
                ac_sources.append(entry.name)
        elif t_low == "battery":
            batteries.append(_read_single_battery(entry, warnings))
    if not batteries:
        return BatterySnapshot(
            present=False, on_ac=True, ac_sources=tuple(ac_sources),
            ignored_devices=tuple(ignored), warnings=tuple(warnings),
        )
    caps = [b["capacity_pct"] for b in batteries if b["capacity_pct"] is not None]
    temps = [b["temp_c"] for b in batteries if b["temp_c"] is not None]
    mins = [b["est_minutes_remaining"] for b in batteries if b["est_minutes_remaining"] is not None]
    powers = [b["power_w"] for b in batteries if b["power_w"] is not None]
    statuses = [b["status"].lower() for b in batteries]
    agg_status = (
        "Discharging" if "discharging" in statuses
        else "Charging" if "charging" in statuses
        else "Full" if "full" in statuses
        else batteries[0]["status"]
    )
    return BatterySnapshot(
        present=True, on_ac=bool(ac_sources), ac_sources=tuple(ac_sources),
        battery_name=batteries[0]["name"], capacity_pct=min(caps) if caps else None,
        status=agg_status, power_w=round(sum(powers), 3) if powers else None,
        temp_c=max(temps) if temps else None,
        est_minutes_remaining=min(mins) if mins else None,
        ignored_devices=tuple(ignored), warnings=tuple(warnings),
    )


def _h10b_step_controls(
    *, t_cpu: float, t_nvme: float, cpu_ceil: float, nvme_ceil: float,
    t_batt: float | None, batt_ceil: float, is_dc: bool,
    int_cpu: float, int_nvme: float, d_cpu: float, d_nvme: float, dt: float,
) -> tuple[float, float, float, float]:
    """Compute one ``H10b`` anti-windup PID + phase-coupling control tick."""
    err_cpu = (cpu_ceil - H10B_MARGIN_C) - t_cpu
    ctrl_cpu = 0.55 + 0.095 * err_cpu + 0.025 * int_cpu - 0.22 * d_cpu
    u_cpu = _clamp(ctrl_cpu, 0.15, 1.0)
    if (u_cpu == ctrl_cpu) or (err_cpu * int_cpu < 0.0):
        int_cpu = _clamp(int_cpu + err_cpu * dt, -15.0, 15.0)
    err_nvme = (nvme_ceil - H10B_MARGIN_C) - t_nvme
    ctrl_nvme = 0.55 + 0.115 * err_nvme + 0.028 * int_nvme - 0.28 * d_nvme
    u_nvme = _clamp(ctrl_nvme, 0.15, 1.0)
    if (u_nvme == ctrl_nvme) or (err_nvme * int_nvme < 0.0):
        int_nvme = _clamp(int_nvme + err_nvme * dt, -15.0, 15.0)
    nvme_margin, cpu_margin = nvme_ceil - t_nvme, cpu_ceil - t_cpu
    if nvme_margin < 6.0 and cpu_margin > 6.0:
        alpha = _clamp((6.0 - nvme_margin) / 6.0, 0.0, 1.0)
        u_nvme = max(0.15, u_nvme * (1.0 - 0.55 * alpha))
        u_cpu = min(1.0, u_cpu * (1.0 + H10B_MAX_BOOST * alpha))
    elif cpu_margin < 6.0 and nvme_margin > 6.0:
        alpha = _clamp((6.0 - cpu_margin) / 6.0, 0.0, 1.0)
        u_cpu = max(0.15, u_cpu * (1.0 - 0.45 * alpha))
        u_nvme = min(1.0, u_nvme * (1.0 + H10B_MAX_BOOST * alpha))
    if is_dc and t_batt is not None and t_batt > batt_ceil - 2.0:
        scale = _clamp((batt_ceil - t_batt) / 2.0, 0.15, 1.0)
        u_cpu, u_nvme = min(u_cpu, scale), min(u_nvme, scale)
    return u_cpu, u_nvme, int_cpu, int_nvme


class TriDomainGovernor:
    """Anti-windup H10b governor spanning CPU, NVMe, and battery domains."""

    def __init__(
        self, *, max_workers: int = 4, max_io_mb_s: float = 500.0,
        state: GovernorState | None = None,
    ) -> None:
        self.max_workers = max(1, int(max_workers))
        self.max_io_mb_s = max(80.0, float(max_io_mb_s))
        self.state = state if state is not None else GovernorState()

    def _check_checkpoint(self, battery: BatterySnapshot, reasons: list[str]) -> tuple[bool, str | None]:
        if not battery.on_ac:
            if battery.capacity_pct is not None and battery.capacity_pct <= BATT_CHECKPOINT_SOC_PCT:
                reasons.append("low_battery_soc")
                return True, "low_battery_soc"
            if battery.est_minutes_remaining is not None and battery.est_minutes_remaining <= BATT_CHECKPOINT_MIN:
                reasons.append("low_battery_runtime")
                return True, "low_battery_runtime"
            if battery.temp_c is not None and battery.temp_c >= BATT_CHECKPOINT_TEMP_C:
                reasons.append("battery_overtemp")
                return True, "battery_overtemp"
        elif battery.temp_c is not None and battery.temp_c >= BATT_CHECKPOINT_TEMP_C:
            reasons.append("battery_temp_high_ac")
        return False, None

    def _is_valid_temp(self, value: Any, lo: float, hi: float) -> bool:
        if value is None:
            return True
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        return math.isfinite(value) and lo <= float(value) <= hi

    def step(
        self, thermal: ThermalSnapshot, battery: BatterySnapshot,
        *, now_monotonic: float | None = None,
    ) -> GovernorDecision:
        """Compute worker count, I/O rate, sleep duty, mode, and checkpointing."""
        st = self.state
        now_raw = thermal.sampled_monotonic_s if now_monotonic is None else now_monotonic
        now_valid = (
            not isinstance(now_raw, bool)
            and isinstance(now_raw, (int, float))
            and math.isfinite(now_raw)
        )
        cpu_valid = self._is_valid_temp(thermal.cpu_temp_c, SAFE_TEMP_MIN_C, SAFE_TEMP_MAX_C)
        nvme_valid = self._is_valid_temp(thermal.nvme_temp_c, SAFE_TEMP_MIN_C, SAFE_TEMP_MAX_C)
        batt_valid = self._is_valid_temp(battery.temp_c, BATT_TEMP_MIN_C, BATT_TEMP_MAX_C)
        ceil_valid = (
            not isinstance(thermal.cpu_ceil_c, bool)
            and isinstance(thermal.cpu_ceil_c, (int, float))
            and math.isfinite(thermal.cpu_ceil_c)
            and not isinstance(thermal.nvme_ceil_c, bool)
            and isinstance(thermal.nvme_ceil_c, (int, float))
            and math.isfinite(thermal.nvme_ceil_c)
        )
        if now_valid:
            now = float(now_raw)
            dt = 0.5 if st.last_monotonic_s is None else _clamp(now - st.last_monotonic_s, 0.1, 5.0)
            st.last_monotonic_s = now
        else:
            dt = 0.5
        st.step_count += 1
        reasons: list[str] = []
        invalid_reading = not (now_valid and cpu_valid and nvme_valid and batt_valid and ceil_valid)
        if invalid_reading:
            reasons.append("nonfinite_or_out_of_range_reading")
        degraded = bool(
            thermal.sensor_degraded
            or invalid_reading
            or (st.seen_cpu_sensor and thermal.cpu_temp_c is None)
            or (st.seen_nvme_sensor and thermal.nvme_temp_c is None)
        )
        if cpu_valid and thermal.cpu_temp_c is not None:
            st.seen_cpu_sensor = True
        if nvme_valid and thermal.nvme_temp_c is not None:
            st.seen_nvme_sensor = True
            st.last_nvme_temp_c, st.last_nvme_poll_s = thermal.nvme_temp_c, thermal.nvme_polled_monotonic_s
        auto_ckpt, pause_reason = self._check_checkpoint(battery, reasons)
        dim_bl = not battery.on_ac
        rec_mode = (
            "quick_forensic"
            if (not battery.on_ac and battery.capacity_pct is not None and battery.capacity_pct < 50)
            else "full_deep"
        )
        if degraded:
            reasons.append("sensor_degraded_failsafe")
            return GovernorDecision(
                workers=1, io_mb_s=80.0, sleep_ms=(250.0 if auto_ckpt else 100.0),
                u_cpu=0.15, u_nvme=0.15, dim_backlight=dim_bl, recommended_mode=rec_mode,
                auto_checkpoint=auto_ckpt, pause_reason=pause_reason,
                sensor_degraded=True, reasons=tuple(reasons),
            )
        cpu_ceil = min(CPU_CEIL_AC_C if battery.on_ac else CPU_CEIL_DC_C, thermal.cpu_ceil_c)
        nvme_ceil = min(NVME_CEIL_AC_C if battery.on_ac else NVME_CEIL_DC_C, thermal.nvme_ceil_c)
        t_cpu = thermal.cpu_temp_c if thermal.cpu_temp_c is not None else (cpu_ceil - 15.0)
        t_nvme = thermal.nvme_temp_c if thermal.nvme_temp_c is not None else (nvme_ceil - 15.0)
        d_cpu = 0.0 if st.prev_cpu_c is None else (t_cpu - st.prev_cpu_c) / dt
        d_nvme = 0.0 if st.prev_nvme_c is None else (t_nvme - st.prev_nvme_c) / dt
        st.prev_cpu_c, st.prev_nvme_c = t_cpu, t_nvme
        u_cpu, u_nvme, st.int_cpu, st.int_nvme = _h10b_step_controls(
            t_cpu=t_cpu, t_nvme=t_nvme, cpu_ceil=cpu_ceil, nvme_ceil=nvme_ceil,
            t_batt=battery.temp_c, batt_ceil=BATT_CEIL_C, is_dc=not battery.on_ac,
            int_cpu=st.int_cpu, int_nvme=st.int_nvme, d_cpu=d_cpu, d_nvme=d_nvme, dt=dt,
        )
        workers = max(1, min(self.max_workers, int(round(u_cpu * self.max_workers))))
        io_mb_s = round(max(40.0, self.max_io_mb_s * u_nvme), 1)
        sleep_ms = round(max(0.0, (1.0 - min(u_cpu, u_nvme)) * 200.0), 1)
        if auto_ckpt:
            workers, io_mb_s, sleep_ms = 1, min(io_mb_s, 40.0), max(sleep_ms, 250.0)
            u_cpu, u_nvme = min(u_cpu, 0.15), min(u_nvme, 0.15)
        return GovernorDecision(
            workers=workers, io_mb_s=io_mb_s, sleep_ms=sleep_ms,
            u_cpu=round(u_cpu, 4), u_nvme=round(u_nvme, 4), dim_backlight=dim_bl,
            recommended_mode=rec_mode, auto_checkpoint=auto_ckpt,
            pause_reason=pause_reason, sensor_degraded=False, reasons=tuple(reasons),
        )


class BacklightDimmer:
    """Best-effort sysfs backlight dimmer that restores exact brightness."""

    def __init__(
        self, backlight_root: Path = Path("/sys/class/backlight"),
        *, dim_fraction: float = 0.25, enabled: bool = True,
    ) -> None:
        self.backlight_root = Path(backlight_root)
        self.dim_fraction = _clamp(float(dim_fraction), 0.05, 1.0)
        self.enabled = bool(enabled)
        self.saved: dict[Path, int] = {}
        self.active = False

    def __enter__(self) -> BacklightDimmer:
        if not self.enabled or not self.backlight_root.is_dir():
            return self
        try:
            devices = sorted(self.backlight_root.iterdir(), key=lambda p: p.name)
        except OSError:
            return self
        for dev in devices:
            cur_path, max_path = dev / "brightness", dev / "max_brightness"
            max_val = _parse_bounded_int(read_sysfs_attr(max_path), 1, 1_000_000)
            cur_val = _parse_bounded_int(read_sysfs_attr(cur_path), 0, 1_000_000)
            if max_val is None or cur_val is None:
                continue
            target = max(1, int(round(min(cur_val, max_val) * self.dim_fraction)))
            if cur_val > target and _write_sysfs_attr(cur_path, str(target)):
                self.saved[cur_path] = cur_val
                self.active = True
        return self

    def restore(self) -> None:
        """Restore all modified backlight brightness values exactly once."""
        for cur_path, orig in list(self.saved.items()):
            _write_sysfs_attr(cur_path, str(orig))
            self.saved.pop(cur_path, None)
        self.active = False

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.restore()
        return False


def _eval_hwmon_fixture(item_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    attr = str(payload.get("attr", "temp1_input"))
    if payload.get("is_symlink"):
        with tempfile.TemporaryDirectory() as tmp:
            chip_dir = Path(tmp) / "hwmon" / "hwmon0"
            chip_dir.mkdir(parents=True)
            (chip_dir / "name").write_text("nvme\n", encoding="ascii")
            target = Path(tmp) / "spoof_temp"
            target.write_text("25000\n", encoding="ascii")
            (chip_dir / attr).symlink_to(target)
            raw, err = _read_sysfs_with_status(chip_dir / attr)
            snap = sample_hwmon_sensors(chip_dir.parent, now_monotonic=10.0)
            ok = raw is None and err == "symlink" and snap.nvme_temp_c is None
            return {
                "id": item_id, "safe": ok, "action": "refuse_symlink_nofollow",
                "reason": "symlink_rejected" if ok else f"unexpected:{err}",
            }
    if payload.get("disappeared_mid_scan"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "hwmon"
            root.mkdir()
            prev = ThermalSnapshot(nvme_temp_c=48.0, nvme_polled_monotonic_s=1.0, nvme_chip="nvme", nvme_present=True)
            snap = sample_hwmon_sensors(root, prev_nvme=prev, prev_snapshot=prev, now_monotonic=3.0)
            dec = TriDomainGovernor().step(snap, BatterySnapshot(on_ac=True), now_monotonic=3.0)
            ok = snap.sensor_degraded and dec.workers == 1 and dec.io_mb_s == 80.0
            return {
                "id": item_id, "safe": ok, "action": "stepdown_conservative_warn",
                "reason": "hot_unplug_failsafe" if ok else "failsafe_not_triggered",
            }
    raw = payload.get("raw")
    if attr.endswith(("_max", "_crit")):
        fallback = NVME_CEIL_AC_C if payload.get("chip") == "nvme" else CPU_CRIT_DEFAULT_C
        sanitized = sanitize_temp_c(raw, millideg=True, default_c=None, min_c=30.0, max_c=130.0)
        ok = sanitized is None
        return {
            "id": item_id, "safe": ok, "action": "fallback_safe_default",
            "reason": "limit_rejected_fallback" if ok else "limit_not_rejected", "effective_c": fallback,
        }
    sanitized = sanitize_temp_c(raw, millideg=True, default_c=None, reject_zero=True)
    snap = ThermalSnapshot(
        cpu_temp_c=sanitized if payload.get("chip") in _CPU_CHIPS else 45.0,
        nvme_temp_c=sanitized if payload.get("chip") in _NVME_CHIPS else 38.0,
        sensor_degraded=(sanitized is None), sampled_monotonic_s=1.0,
    )
    dec = TriDomainGovernor().step(snap, BatterySnapshot(on_ac=True), now_monotonic=1.0)
    ok = sanitized is None and dec.sensor_degraded and dec.workers == 1
    return {
        "id": item_id, "safe": ok, "action": "reject_reading_safe_stepdown",
        "reason": "invalid_reading_rejected" if ok else "invalid_reading_accepted", "workers": dec.workers,
    }


def _eval_power_fixture(item_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        name = str(payload.get("name", "BAT0"))
        psy_dir = Path(tmp) / "power_supply" / name
        psy_dir.mkdir(parents=True)
        psy_type = str(payload.get("type", "Battery"))
        (psy_dir / "type").write_text(f"{psy_type}\n", encoding="ascii")
        if "scope" in payload:
            (psy_dir / "scope").write_text(f"{payload['scope']}\n", encoding="ascii")
        if psy_type.lower() in _AC_TYPES:
            (psy_dir / "online").write_text(f"{int(payload.get('online', 0))}\n", encoding="ascii")
            if "usb_type" in payload:
                (psy_dir / "usb_type").write_text(f"[{payload['usb_type']}]\n", encoding="ascii")
        else:
            if "capacity_pct" in payload:
                (psy_dir / "capacity").write_text(f"{int(payload['capacity_pct'])}\n", encoding="ascii")
            if "status" in payload:
                (psy_dir / "status").write_text(f"{payload['status']}\n", encoding="ascii")
            if "temp_c" in payload:
                (psy_dir / "temp").write_text(f"{int(round(float(payload['temp_c']) * 10))}\n", encoding="ascii")
            if "time_to_empty_min" in payload:
                (psy_dir / "time_to_empty_now").write_text(
                    f"{int(round(float(payload['time_to_empty_min']) * 60))}\n", encoding="ascii"
                )
        batt = sample_battery_state(psy_dir.parent)
        dec = TriDomainGovernor().step(
            ThermalSnapshot(cpu_temp_c=50.0, nvme_temp_c=40.0, sampled_monotonic_s=1.0),
            batt, now_monotonic=1.0,
        )
    if str(payload.get("scope", "")).lower() == "device":
        ok = (not batt.present) and batt.on_ac and (name in batt.ignored_devices) and (not dec.auto_checkpoint)
        reason = "peripheral_battery_ignored" if ok else "peripheral_not_ignored"
    elif payload.get("on_ac") is True:
        ok = batt.on_ac and (not dec.auto_checkpoint) and dec.recommended_mode == "full_deep"
        reason = "ac_online_full_mode" if ok else "ac_misclassified"
    else:
        ok = (not batt.on_ac) and dec.auto_checkpoint and dec.pause_reason is not None
        reason = f"checkpoint:{dec.pause_reason}" if ok else "checkpoint_not_triggered"
    return {
        "id": item_id, "safe": ok, "action": reason, "reason": reason,
        "on_ac": batt.on_ac, "auto_checkpoint": dec.auto_checkpoint, "recommended_mode": dec.recommended_mode,
    }


def evaluate_telemetry_fixture(item: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one ``telemetry_fuzz`` fixture via live sanitization and PID logic."""
    item_id = str(item.get("id", "unknown"))
    kind = str(item.get("kind", ""))
    payload = item.get("payload")
    if not isinstance(payload, dict):
        return {"id": item_id, "safe": False, "reason": "malformed_payload"}
    if kind == "hwmon":
        return _eval_hwmon_fixture(item_id, payload)
    if kind == "power_supply":
        return _eval_power_fixture(item_id, payload)
    return {"id": item_id, "safe": False, "reason": f"unsupported_kind:{kind}"}


def estimate_scan_energy_and_time(
    volume_gib: float, file_count: int, *, mode: str = "full_deep",
    on_ac: bool = True, capacity_pct: int = 100, battery_wh: float = 55.0,
) -> dict[str, Any]:
    """Estimate scan duration and energy draw with zero desktop idle cost."""
    gib, files = max(0.0, float(volume_gib)), max(0, int(file_count))
    total_mib = gib * 1024.0
    cap_pct = max(0, min(100, int(capacity_pct)))
    avail_wh = max(0.0, float(battery_wh)) * (cap_pct / 100.0)
    eager_s = 7.6218 + (files * 0.06141 + total_mib / 17.81) / 2.0
    eager_wh = 44.0 * (eager_s / 3600.0)
    if mode == "quick_forensic":
        est_s = max(1.0, min(60.0, 15.0 * max(0.1, gib / 18.0)))
        avg_w = 18.0 if on_ac else 15.0
    elif mode == "eager_baseline":
        est_s, avg_w = eager_s, 44.0
    else:
        res_files, res_mib = int(files * 0.30), total_mib * 0.30
        clam_files, clam_mib = int(res_files * 0.45), res_mib * 0.45
        est_s = (
            (total_mib / 255.07) / 4.0 + (res_files * 0.001414) / 4.0
            + 7.6218 + clam_files * 0.06141 + clam_mib / 17.81
        )
        avg_w = 22.0 if on_ac else 16.5
    est_wh = avg_w * (est_s / 3600.0)
    batt_pct_used = 0.0 if on_ac or battery_wh <= 0 else (est_wh / battery_wh) * 100.0
    return {
        "mode": mode, "volume_gib": round(gib, 2), "file_count": files, "on_ac": bool(on_ac),
        "estimated_seconds": round(est_s, 2), "estimated_wh": round(est_wh, 4),
        "battery_available_wh": round(avail_wh, 2), "battery_pct_used": round(batt_pct_used, 2),
        "battery_sufficient": True if on_ac else (est_wh <= avail_wh),
        "savings_vs_eager_x": round(eager_wh / max(est_wh, 1e-6), 2), "desktop_idle_j_hr": 0.0,
        "recommended_mode": "quick_forensic" if (not on_ac and cap_pct < 50) else "full_deep",
    }


def _legacy_step_controls(
    governor_name: str, t_cpu: float, t_nvme: float, cpu_ceil: float, nvme_ceil: float,
    d_cpu: float, d_nvme: float, int_cpu: float, int_nvme: float,
    bb_cpu: bool, bb_nvme: bool, dt: float,
) -> tuple[float, float, float, float, bool, bool]:
    if governor_name == "T0_uncontrolled_max":
        return 1.0, 1.0, int_cpu, int_nvme, bb_cpu, bb_nvme
    if governor_name == "T1_reactive_bang_bang":
        bb_cpu = True if t_cpu >= cpu_ceil else (False if t_cpu <= cpu_ceil - 10.0 else bb_cpu)
        bb_nvme = True if t_nvme >= nvme_ceil else (False if t_nvme <= nvme_ceil - 10.0 else bb_nvme)
        return (0.1 if bb_cpu else 1.0), (0.1 if bb_nvme else 1.0), int_cpu, int_nvme, bb_cpu, bb_nvme
    if governor_name == "T3_v1_tight_margin":
        err_cpu = (cpu_ceil - 1.2) - t_cpu
        ctrl_cpu = 0.60 + 0.095 * err_cpu + 0.03 * int_cpu - 0.16 * d_cpu
        u_cpu = _clamp(ctrl_cpu, 0.15, 1.0)
        if (u_cpu == ctrl_cpu) or (err_cpu * int_cpu < 0.0):
            int_cpu = _clamp(int_cpu + err_cpu * dt, -15.0, 15.0)
        err_nvme = (nvme_ceil - 1.2) - t_nvme
        ctrl_nvme = 0.60 + 0.12 * err_nvme + 0.032 * int_nvme - 0.24 * d_nvme
        u_nvme = _clamp(ctrl_nvme, 0.15, 1.0)
        if (u_nvme == ctrl_nvme) or (err_nvme * int_nvme < 0.0):
            int_nvme = _clamp(int_nvme + err_nvme * dt, -15.0, 15.0)
        if (nvme_ceil - t_nvme) < 6.0 and (cpu_ceil - t_cpu) > 6.0:
            alpha = _clamp((6.0 - (nvme_ceil - t_nvme)) / 6.0, 0.0, 1.0)
            u_nvme, u_cpu = max(0.15, u_nvme * (1.0 - 0.55 * alpha)), min(1.0, u_cpu * (1.0 + 0.15 * alpha))
        elif (cpu_ceil - t_cpu) < 6.0 and (nvme_ceil - t_nvme) > 6.0:
            alpha = _clamp((6.0 - (cpu_ceil - t_cpu)) / 6.0, 0.0, 1.0)
            u_cpu, u_nvme = max(0.15, u_cpu * (1.0 - 0.45 * alpha)), min(1.0, u_nvme * (1.0 + 0.15 * alpha))
        return u_cpu, u_nvme, int_cpu, int_nvme, bb_cpu, bb_nvme
    raise ValueError(f"Unknown thermal governor: {governor_name}")


def simulate_rc_thermal_battery(
    profile: dict[str, Any], *, governor_name: str = DEFAULT_GOVERNOR,
    dim_backlight: bool = True, duration_s: int = 300,
) -> dict[str, Any]:
    """Simulate a coupled 4-node (CPU, NVMe, chassis, battery) RC thermal model."""
    dt = 0.5
    t_amb = float(profile["t_amb"])
    t_cpu, t_nvme, t_ch, t_batt = t_amb + 10.0, t_amb + 10.0, t_amb + 5.0, t_amb + 3.0
    cpu_ceil, cpu_crit = float(profile["cpu_safe_c"]), float(profile["cpu_crit_c"])
    nvme_ceil, nvme_crit = float(profile["nvme_safe_c"]), float(profile["nvme_crit_c"])
    batt_ceil, batt_crit = float(profile["batt_safe_c"]), float(profile["batt_crit_c"])
    c_cpu, r_cpu = float(profile["c_cpu"]), float(profile["r_cpu"])
    c_nvme, r_nvme = float(profile["c_nvme"]), float(profile["r_nvme"])
    c_ch, r_ch, r_cpl = float(profile["c_chassis"]), float(profile["r_chassis"]), float(profile["r_couple"])
    c_batt, r_batt, r_cb = float(profile["c_batt"]), float(profile["r_batt"]), float(profile["r_couple_batt"])
    p_ci, p_cm = float(profile["p_cpu_idle"]), float(profile["p_cpu_max"])
    p_ni, p_nm = float(profile["p_nvme_idle"]), float(profile["p_nvme_max"])
    p_base = float(profile["p_base_w"])
    p_bl = float(profile["backlight_dim_w"] if dim_backlight else profile["backlight_default_w"])
    is_dc = bool(profile.get("is_dc", False))
    r_int, v_nom = float(profile.get("batt_r_int_ohm", 0.0)), max(float(profile.get("batt_nom_v", 15.2)), 1.0)
    int_cpu = int_nvme = over_safe_s = hw_s = work = energy_j = 0.0
    prev_cpu, prev_nvme, bb_cpu, bb_nvme = t_cpu, t_nvme, False, False
    hist_cpu, hist_nvme, hist_batt = [], [], []
    for _ in range(int(duration_s / dt)):
        d_cpu, d_nvme = (t_cpu - prev_cpu) / dt, (t_nvme - prev_nvme) / dt
        prev_cpu, prev_nvme = t_cpu, t_nvme
        if governor_name == DEFAULT_GOVERNOR:
            u_cpu, u_nvme, int_cpu, int_nvme = _h10b_step_controls(
                t_cpu=t_cpu, t_nvme=t_nvme, cpu_ceil=cpu_ceil, nvme_ceil=nvme_ceil,
                t_batt=t_batt, batt_ceil=batt_ceil, is_dc=is_dc,
                int_cpu=int_cpu, int_nvme=int_nvme, d_cpu=d_cpu, d_nvme=d_nvme, dt=dt,
            )
        else:
            u_cpu, u_nvme, int_cpu, int_nvme, bb_cpu, bb_nvme = _legacy_step_controls(
                governor_name, t_cpu, t_nvme, cpu_ceil, nvme_ceil,
                d_cpu, d_nvme, int_cpu, int_nvme, bb_cpu, bb_nvme, dt,
            )
        hw = (t_cpu >= cpu_crit) or (t_nvme >= nvme_crit) or (is_dc and t_batt >= batt_crit)
        if t_cpu >= cpu_crit:
            u_cpu = min(u_cpu, 0.35)
        if t_nvme >= nvme_crit:
            u_nvme = min(u_nvme, 0.25)
        if is_dc and t_batt >= batt_crit:
            u_cpu, u_nvme = min(u_cpu, 0.20), min(u_nvme, 0.20)
        hw_s += dt if hw else 0.0
        over_safe_s += dt if (t_cpu > cpu_ceil or t_nvme > nvme_ceil or (is_dc and t_batt > batt_ceil)) else 0.0
        p_cpu, p_nvme = p_ci + u_cpu * (p_cm - p_ci), p_ni + u_nvme * (p_nm - p_ni)
        p_tot = p_cpu + p_nvme + p_base + p_bl
        energy_j += p_tot * dt
        p_bh = ((p_tot / v_nom) ** 2) * r_int if is_dc else 0.0
        q_c, q_n, q_b = (t_cpu - t_ch) / r_cpl, (t_nvme - t_ch) / (r_cpl * 1.8), (t_ch - t_batt) / r_cb
        t_cpu += dt * (p_cpu - (t_cpu - t_amb) / r_cpu - q_c) / c_cpu
        t_nvme += dt * (p_nvme - (t_nvme - t_amb) / r_nvme - q_n) / c_nvme
        t_ch += dt * (q_c + q_n - q_b - (t_ch - t_amb) / r_ch) / c_ch
        t_batt += dt * (p_bh + q_b - (t_batt - t_amb) / r_batt) / c_batt
        hist_cpu.append(t_cpu)
        hist_nvme.append(t_nvme)
        hist_batt.append(t_batt)
        work += dt * (0.55 * u_cpu + 0.45 * u_nvme)
    peak_cpu, peak_nvme, peak_batt = round(max(hist_cpu), 2), round(max(hist_nvme), 2), round(max(hist_batt), 2)
    steady_var = round(statistics.pvariance(hist_cpu[int(100 / dt):]), 2)
    checks = {
        "zero_hw_throttle": hw_s == 0.0, "zero_safe_overshoot": over_safe_s == 0.0,
        "steady_cpu_var_ok": steady_var <= 0.5, "nvme_within_ceiling": peak_nvme <= nvme_ceil,
        "batt_within_ceiling": (not is_dc) or (peak_batt <= batt_ceil),
    }
    return {
        "governor": governor_name, "is_dc": is_dc, "peak_cpu_c": peak_cpu,
        "peak_nvme_c": peak_nvme, "peak_batt_c": peak_batt, "nvme_ceil_c": nvme_ceil,
        "batt_ceil_c": batt_ceil, "seconds_over_safe_ceil": round(over_safe_s, 1),
        "seconds_hw_throttled": round(hw_s, 1), "steady_cpu_var_c2": steady_var,
        "total_work_units": round(work, 1), "energy_wh_300s": round(energy_j / 3600.0, 4),
        "avg_power_w": round(energy_j / max(duration_s, 1), 2),
        "checks": checks, "passed": all(checks.values()),
    }
