import json
from datetime import datetime
from pathlib import Path
from typing import Dict


OUTPUT_DIR = Path("output")


def sanitize_filename(name: str) -> str:
    return name.replace("/", "_").replace(":", "_").replace(" ", "_")


def save_scan_result(target: str, data: Dict) -> str:
    """
    Save scan results to a timestamped JSON file.
    """
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"{sanitize_filename(target)}_{timestamp}.json"
    path = OUTPUT_DIR / filename

    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    return str(path)
