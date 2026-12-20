#!/usr/bin/env python3
"""SailPoint Log Viewer.

Usage:
    python app.py                          # start and open the browser
    python app.py "Z:\\logs"               # start and index a folder (mapped drive or UNC path)
    python app.py --port 9000 --no-browser
    python app.py --data D:\\slv-index      # where the local index is kept

Only Python 3.8+ is needed (no extra packages).
"""

import argparse
import os
import sys

if sys.version_info < (3, 8):
    sys.exit("Python 3.8 or newer is required (found %s)" % sys.version.split()[0])

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from slv.server import serve  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="Local Splunk-like viewer for SailPoint logs")
    ap.add_argument("paths", nargs="*", help="log files or folders to index at start")
    ap.add_argument("--port", type=int, default=8765, help="local port (default 8765)")
    ap.add_argument("--data", default=os.path.join(os.path.expanduser("~"), ".sailpoint_log_viewer"),
                    help="folder for the local search index")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser")
    args = ap.parse_args()
    serve(os.path.abspath(args.data), args.port, not args.no_browser, args.paths)


if __name__ == "__main__":
    main()
