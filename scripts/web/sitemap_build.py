#!/usr/bin/env python3
"""sitemap_build — robots.txt + sitemap.xml + crawl + JS endpoints (+gau).

    python scripts/web/sitemap_build.py http://10.10.10.3/ --depth 2
    python scripts/web/sitemap_build.py https://app.example.com/ --passive --mode bugbounty --scope example.com

Thin wrapper: forwards to `ctf-recon sitemap-build` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("sitemap-build")


if __name__ == "__main__":
    sys.exit(main())
