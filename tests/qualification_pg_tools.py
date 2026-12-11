"""Run PostgreSQL backup utilities against the native qualification database only."""

import os
from pathlib import Path
import re
import subprocess
import sys

from psycopg.conninfo import conninfo_to_dict


def main():
    tool, *arguments = sys.argv[1:]
    settings = conninfo_to_dict(os.environ["SOVA_TEST_POSTGRES_DSN"])
    if (tool not in ("pg_dump", "pg_restore") or settings.get("hostaddr") != "127.0.0.1"
            or settings.get("host") != "localhost" or settings.get("sslmode") != "verify-full"
            or settings.get("dbname") != "sova_test" or settings.get("user") != "postgres"
            or not re.fullmatch(r"[0-9]{1,5}", settings.get("port", ""))
            or any(not Path(settings.get(key, "")).is_file() for key in ("sslrootcert", "sslcert", "sslkey"))):
        raise ValueError("Exact local qualification PostgreSQL transport required")
    if tool == "pg_dump":
        valid = (len(arguments) == 4 and arguments[:3] == ["-U", "postgres", "-Fc"]
                 and re.fullmatch(r"[a-z0-9_]{1,63}", arguments[3]))
    else:
        valid = (len(arguments) == 5 and arguments[:4] == ["-U", "postgres", "--no-owner", "-d"]
                 and re.fullmatch(r"restored_[a-f0-9]{8}", arguments[4]))
    if not valid:
        raise ValueError("Expected one bounded qualification database backup or restore")
    env = {"PATH": os.environ["PATH"], "PGGSSENCMODE": "disable"} | {
        "PG" + name.upper(): settings[name]
        for name in ("host", "hostaddr", "port", "sslmode", "sslrootcert", "sslcert", "sslkey", "connect_timeout")
    }
    return subprocess.run([tool, *arguments], env=env, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
