
from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(PROJECT_ROOT))

from src.storage.database import load_jsonl_events


def main():

    input_file = (
        PROJECT_ROOT
        / "data"
        / "processed"
        / "auth_events.jsonl"
    )

    database_file = (
        PROJECT_ROOT
        / "data"
        / "processed"
        / "soc_events.db"
    )

    if not input_file.exists():
        print(f"Input file not found: {input_file}")
        return 1

    try:
        inserted, skipped = load_jsonl_events(
            input_file,
            database_file,
        )

    except Exception as exc:
        print(f"Database ingestion failed: {exc}")
        return 1

    print(f"New events inserted: {inserted}")
    print(f"Duplicate events skipped: {skipped}")
    print(f"Total events processed: {inserted + skipped}")
    print(
        "Database: "
        f"{database_file.relative_to(PROJECT_ROOT)}"
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

