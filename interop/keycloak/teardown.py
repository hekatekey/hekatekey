#!/usr/bin/env python3
"""Stop the hekatekey server setup_hekatekey.py started and drop its scratch
database. Usage: teardown.py <out>.state"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> int:
    path = Path(sys.argv[1])
    if not path.exists():
        return 0
    state = json.loads(path.read_text())
    try:
        os.kill(state["pid"], signal.SIGTERM)
        time.sleep(1)
    except ProcessLookupError:
        pass
    subprocess.run(
        ["psql", state["database_url"], "-qc", f"DROP DATABASE IF EXISTS {state['database']} WITH (FORCE)"],
        check=False,
    )
    path.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
