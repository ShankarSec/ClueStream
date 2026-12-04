"""Application facade and CLI entry point for the ClueStream dashboard."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from .server import WebConfig, build_server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="cluestream-dashboard",
        description="Serve the ClueStream investigation dashboard from real reports.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--mode", default="offline", choices=["offline", "live", "hybrid"])
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--reports-dir", type=Path, default=None)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    config = WebConfig(host=args.host, port=args.port, root=args.root,
                       reports_dir=args.reports_dir, mode=args.mode)
    server, store, cfg = build_server(config)
    logging.info("Dashboard on %s with %d report(s)", cfg.origin, len(store.reports))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
