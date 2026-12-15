
import argparse
import json
from collections import Counter
from pathlib import Path
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Allow the script to import project modules.
sys.path.insert(0, str(PROJECT_ROOT))

from src.ingestion.parser import parse_log_file


def write_jsonl(file_path, records):
    """Write structured records in JSON Lines format."""

    file_path.parent.mkdir(parents=True, exist_ok=True)

    with file_path.open("w", encoding="utf-8") as output:

        for record in records:
            output.write(
                json.dumps(record, sort_keys=True) + "\n"
            )


def main():
    argument_parser = argparse.ArgumentParser(
        description="Parse synthetic Linux authentication logs."
    )

    argument_parser.add_argument(
        "--year",
        type=int,
        default=2026,
        help="Year to use when parsing syslog timestamps."
    )

    args = argument_parser.parse_args()

    input_file = PROJECT_ROOT / "data" / "raw" / "auth.log"

    output_file = (
        PROJECT_ROOT / "data" / "processed" / "auth_events.jsonl"
    )

    error_file = (
        PROJECT_ROOT / "data" / "processed" / "parse_errors.jsonl"
    )

    events, errors = parse_log_file(
        input_file,
        year=args.year,
    )

    write_jsonl(output_file, events)
    write_jsonl(error_file, errors)

    print(f"Total parsed events: {len(events)}")
    print(f"Total parsing errors: {len(errors)}")

    print("\nEvent type distribution:")

    counts = Counter(
        event["event_type"] for event in events
    )

    for event_type, count in sorted(counts.items()):
        print(f"{event_type}: {count}")

    print(f"\nNormalized data: {output_file.relative_to(PROJECT_ROOT)}")
    print(f"Parsing errors: {error_file.relative_to(PROJECT_ROOT)}")

    if errors:
        for error in errors:
            print(
                f"Line {error['line_number']}: {error['error']}"
            )

        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

