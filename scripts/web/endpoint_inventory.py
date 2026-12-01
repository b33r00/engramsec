#!/usr/bin/env python3
"""endpoint_inventory — query / correlate the engagement endpoint inventory.

    python scripts/web/endpoint_inventory.py query --param id
    python scripts/web/endpoint_inventory.py show --endpoint-id ep-xxxxxxxxxxxx
    python scripts/web/endpoint_inventory.py params

Thin wrapper: forwards to `ctf-recon endpoint-inventory` (same core function as the MCP tool).
Run with -h for all options.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts._base import delegate_to_cli


def main() -> int:
    return delegate_to_cli("endpoint-inventory")


if __name__ == "__main__":
    sys.exit(main())
