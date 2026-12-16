"""Check or refresh the FastAPI contract without starting the application."""

import argparse
import json
import os
from pathlib import Path
from unittest.mock import patch

CONTRACT = Path(__file__).resolve().parents[1] / "contracts" / "openapi.json"


def render_contract() -> str:
    # Keep credentials, .env overrides and startup services out of schema generation.
    with patch.dict(os.environ, {"PYTHON_DOTENV_DISABLED": "1"}, clear=True):
        from src.api.main import app

        return json.dumps(app.openapi(), sort_keys=True, indent=2, allow_nan=False) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh contracts/openapi.json")
    args = parser.parse_args()
    expected = render_contract()
    if args.write:
        CONTRACT.write_text(expected, encoding="utf-8")
    elif not CONTRACT.exists() or CONTRACT.read_text(encoding="utf-8") != expected:
        raise SystemExit(
            "FastAPI contract drift. Run uv run python -m dev.openapi --write "
            "and review contracts/openapi.json."
        )


if __name__ == "__main__":
    main()
