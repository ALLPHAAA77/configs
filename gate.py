"""Prints 'true' if a new build is due, else 'false' (used by the workflow's cron ticks)."""
import json, os, sys
from datetime import datetime, timezone

MIN_AGE = float(os.getenv("MIN_AGE_MINUTES", "40"))
try:
    t = json.load(open("stats.json"))["updated_utc"]
    last = datetime.strptime(t, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - last).total_seconds() / 60
    print("false" if age < MIN_AGE else "true")
except Exception:
    print("true")
