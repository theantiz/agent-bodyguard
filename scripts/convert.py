from pathlib import Path
import sys

import pandas as pd


def main():
    folder = Path(__file__).resolve().parent.parent / "data"
    failed = False

    for split in ("train", "validation", "test"):
        source = folder / f"{split}-00000-of-00001.parquet"
        destination = folder / f"{split}.csv"

        try:
            frame = pd.read_parquet(source, engine="pyarrow", dtype_backend="pyarrow")
        except Exception as error:
            print(f"Error reading {source.name}: {error}", file=sys.stderr)
            failed = True
            continue

        print(f"{source.name}: {len(frame):,} rows; columns: {frame.columns.tolist()}")

        try:
            output = destination.open("x", encoding="utf-8-sig", newline="")
        except FileExistsError:
            print(f"Skipped {destination.name}: already exists.")
            continue
        except OSError as error:
            print(f"Error opening {destination.name}: {error}", file=sys.stderr)
            failed = True
            continue

        try:
            with output:
                frame.to_csv(output, index=False)
        except (Exception, KeyboardInterrupt) as error:
            try:
                destination.unlink()
            except OSError as cleanup_error:
                print(f"Error removing partial {destination.name}: {cleanup_error}", file=sys.stderr)
            if isinstance(error, KeyboardInterrupt):
                raise
            print(f"Error writing {destination.name}: {error}", file=sys.stderr)
            failed = True
        else:
            print(f"Wrote {destination.name}.")

    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
