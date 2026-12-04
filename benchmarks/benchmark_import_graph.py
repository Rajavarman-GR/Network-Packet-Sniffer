"""Inspect cumulative import costs for normal GUI module loading."""

import json
import re
import subprocess
import sys


def main():
    result = subprocess.run([sys.executable, "-X", "importtime", "-c", "import gui.main_window"],
                            capture_output=True, text=True, timeout=30, check=True)
    rows = []
    for line in result.stderr.splitlines():
        match = re.match(r"import time:\s*(\d+)\s*\|\s*(\d+)\s*\|\s*(\S+)", line)
        if match:
            rows.append({"module": match.group(3), "self_us": int(match.group(1)),
                         "cumulative_us": int(match.group(2))})
    relevant = [row for row in rows if row["module"].startswith(("gui.", "core.", "ai.", "scapy"))]
    print(json.dumps({"top_cumulative": sorted(relevant, key=lambda row: row["cumulative_us"],
                                              reverse=True)[:20]}, indent=2))


if __name__ == "__main__":
    main()
