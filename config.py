"""Settings come from environment variables (or .env). Secrets are never stored in the DB."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent
_env = ROOT / ".env"
if _env.exists():
    for line in _env.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"'))


def get(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def data_dir() -> Path:
    p = Path(get("ULTRON_DATA", str(ROOT / "data")))
    p.mkdir(parents=True, exist_ok=True)
    return p


MAX_UPLOAD = 5 * 1024 * 1024
MAX_UNZIPPED = 20 * 1024 * 1024
MAX_FILES = 500
