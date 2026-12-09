import json
from pathlib import Path


class ReportInputError(ValueError):
    """
    Raised when a reporting input is invalid.
    """


def validate_json_input(
    path: str | Path,
    label: str = "Input",
) -> Path:
    """
    Validate a JSON input before passing it to
    the existing artifact or snapshot loader.

    This is a preflight check, not a replacement
    for Pydantic schema validation.
    """

    path = Path(path)

    # 1. Check extension.
    if path.suffix.lower() != ".json":
        raise ReportInputError(
            f"{label} must have a .json extension."
        )

    # 2. Check existence.
    if not path.exists():
        raise ReportInputError(
            f"{label} file does not exist: {path}"
        )

    # 3. Reject directories.
    if not path.is_file():
        raise ReportInputError(
            f"{label} must be a regular file."
        )

    # 4. Validate encoding and JSON syntax.
    try:
        with path.open(
            "r",
            encoding="utf-8",
        ) as file:
            payload = json.load(file)

    except UnicodeError as exc:
        raise ReportInputError(
            f"{label} is not valid UTF-8 text."
        ) from exc

    except json.JSONDecodeError as exc:
        raise ReportInputError(
            f"{label} contains malformed JSON."
        ) from exc

    except OSError as exc:
        raise ReportInputError(
            f"{label} could not be read."
        ) from exc

    # 5. Both supported artifact formats
    # require a JSON object at the root.
    if not isinstance(payload, dict):
        raise ReportInputError(
            f"{label} must contain a JSON object."
        )

    return path


def validate_html_output(
    path: str | Path,
) -> Path:
    """
    Validate the HTML output extension.

    File collision and atomic-write protection
    will be implemented in Phase 10D.3.
    """

    path = Path(path)

    if path.suffix.lower() != ".html":
        raise ReportInputError(
            "Report output must have a .html extension."
        )

    return path