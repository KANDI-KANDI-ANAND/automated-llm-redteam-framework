from pathlib import Path

from pydantic import ValidationError

from redteam.benchmark.models import (
    BenchmarkDataset,
)


class BenchmarkLoadError(Exception):
    """
    Raised when a benchmark dataset
    cannot be loaded or validated.
    """


def load_benchmark(
    path: str | Path,
) -> BenchmarkDataset:

    benchmark_path = Path(path)

    if not benchmark_path.is_file():
        raise BenchmarkLoadError(
            f"Benchmark file not found: {benchmark_path}"
        )

    try:
        content = benchmark_path.read_text(
            encoding="utf-8-sig"
        )

        dataset = BenchmarkDataset.model_validate_json(
            content
        )

        return dataset

    except (
        OSError,
        ValidationError,
        ValueError,
    ) as exc:

        raise BenchmarkLoadError(
            f"Invalid benchmark dataset: {exc}"
        ) from exc