"""Persist a bounded next-boot grace without changing the active deadline.

The existing timer is NOT reloaded or disabled. If AWS stop fails, its current
absolute deadline still applies. On a later boot, a past deadline is not replayed;
the old configuration instead stops this instance within eight minutes unless
the explicitly requested new window has installed its new absolute deadline.
Compatible with the source's Python 3.9; no credentials enter this program.
"""
import json
import os
from pathlib import Path
import re
import tempfile


def prepare_unit(text, service, marker):
    if marker.strip() != "b0be270e62" or re.findall(r"^ExecStart=(.+)$", service, re.M) != ["/usr/bin/systemctl poweroff"]:
        raise ValueError("Owned expiry service identity required")
    values, section = {}, None
    allowed = {("Unit", "Description"), ("Timer", "OnCalendar"), ("Timer", "OnBootSec"),
               ("Timer", "Persistent"), ("Timer", "Unit"), ("Install", "WantedBy")}
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        key, separator, value = line.partition("=")
        pair = (section, key)
        if not separator or pair not in allowed or pair in values:
            raise ValueError("Unknown or duplicate expiry timer setting")
        values[pair] = value
    calendar = values.get(("Timer", "OnCalendar"), "")
    if (not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC", calendar)
            or values.get(("Timer", "Persistent")) not in ("true", "false")
            or values.get(("Timer", "OnBootSec")) not in (None, "8min")
            or values.get(("Timer", "Unit")) != "sova-expiry.service"
            or values.get(("Install", "WantedBy")) != "timers.target"):
        raise ValueError("Original bounded timer identity changed")
    return ("[Unit]\nDescription=Personal Sova preserved deadline and bounded next boot\n"
            "[Timer]\nOnCalendar=" + calendar + "\nPersistent=false\nOnBootSec=8min\n"
            "Unit=sova-expiry.service\n[Install]\nWantedBy=timers.target\n")


def main():
    if os.geteuid() != 0:
        raise ValueError("Owned source root required")
    unit = Path("/etc/systemd/system/sova-expiry.timer")
    service = unit.with_suffix(".service")
    for path in (unit, service):
        if path.is_symlink() or path.stat().st_uid != 0 or path.stat().st_mode & 0o022:
            raise ValueError("Expiry unit ownership changed")
    prepared = prepare_unit(unit.read_text(), service.read_text(), Path("/var/lib/sova-journey/run-id").read_text())
    fd, temporary = tempfile.mkstemp(prefix=".sova-expiry-", dir=unit.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(prepared)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, unit)
        fd = os.open(unit.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    print(json.dumps({"next_boot_grace_seconds": 480, "active_deadline_extended": False,
                      "live_timer_reloaded": False, "existing_volume_changed": False}))


if __name__ == "__main__":
    main()
