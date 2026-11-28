"""Replay synthetic data only. Never executes event content."""
import argparse
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
import httpx
from soc.contracts import Event

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", default="data/scenarios/office-discovery.jsonl")
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--host", default="demo-host-01")
    args = parser.parse_args()
    if args.interval < 0:
        parser.error("interval must be non-negative")
    events = [Event.model_validate_json(line) for line in Path(args.file).read_text().splitlines() if line.strip()]
    with httpx.Client(base_url=os.getenv("CORE_URL", "http://localhost:8000"), timeout=15) as client:
        for event in events:
            replayed = event.model_copy(update={"id": str(uuid4()), "host": args.host,
                "timestamp": datetime.now(timezone.utc)})
            response = client.post("/events", json=replayed.model_dump(mode="json"))
            response.raise_for_status()
            print(response.json(), flush=True)
            time.sleep(args.interval)

if __name__ == "__main__":
    main()
