import os
import tempfile

from pathlib import Path
from typing import Iterable


class SafeOutputError(ValueError):
    """
    Raised when a report cannot be safely saved.
    """


def _check_symlink_components(path: Path) -> None:
    """
    Reject an output path if it or any existing
    parent component is a symbolic link.

    This deliberately applies a conservative
    policy to report destinations.
    """

    absolute = Path(os.path.abspath(path))

    for component in (absolute, *absolute.parents):

        if component.is_symlink():
            raise SafeOutputError(
                "Output paths must not contain "
                "symbolic links."
            )


def validate_safe_output(
    destination: str | Path,
    protected_inputs: Iterable[str | Path] = (),
) -> Path:
    """
    Validate a report destination.

    Protected inputs are files that must never
    be overwritten by report generation.
    """

    path = Path(destination)

    if path.suffix.lower() != ".html":
        raise SafeOutputError(
            "Report output must have a .html extension."
        )

    _check_symlink_components(path)

    # Resolve path aliases such as "." and "..".
    resolved_output = path.resolve(strict=False)

    if path.exists():

        if not path.is_file():
            raise SafeOutputError(
                "Report destination must be a file."
            )

    # Reject invalid existing parent components.
    for parent in path.parents:

        if parent.exists() and not parent.is_dir():
            raise SafeOutputError(
                "An output parent path is not a directory."
            )

    for protected in protected_inputs:

        protected_path = Path(protected)

        resolved_input = protected_path.resolve(
            strict=False
        )

        # Detect direct path collisions.
        if resolved_output == resolved_input:
            raise SafeOutputError(
                "Report output must not overwrite "
                "an input evidence file."
            )

        # Detect hard-link and other same-file aliases.
        if path.exists() and protected_path.exists():

            try:

                same = path.samefile(
                    protected_path
                )

            except OSError as exc:

                raise SafeOutputError(
                    "Unable to verify whether output "
                    "overlaps an input evidence file."
                ) from exc

            if same:

                raise SafeOutputError(
                    "Report output must not overwrite "
                    "an input evidence file."
                )

    return path


def write_html_atomic(
    destination: str | Path,
    html: str,
    protected_inputs: Iterable[str | Path] = (),
) -> Path:
    """
    Safely write a standalone HTML report.

    1. Validate the destination.
    2. Create a temporary file beside the target.
    3. Write and fsync the complete HTML.
    4. Atomically replace the destination.
    5. Clean up temporary files on failure.

    Atomic replacement applies when the
    filesystem supports the operation.
    """

    protected = tuple(protected_inputs)

    path = validate_safe_output(
        destination,
        protected,
    )

    temporary_path = None

    try:

        # Create output directories only after
        # initial path validation succeeds.
        path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        # Recheck after directory creation.
        validate_safe_output(
            path,
            protected,
        )

        # Temporary file must be on the same
        # filesystem as the destination.
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            suffix=".tmp",
            prefix=".redteam-report-",
            dir=path.parent,
            delete=False,
        ) as temporary:

            temporary_path = Path(
                temporary.name
            )

            temporary.write(html)

            temporary.flush()

            os.fsync(
                temporary.fileno()
            )

        # Recheck before committing the output.
        validate_safe_output(
            path,
            protected,
        )

        # On supported local filesystems,
        # replace the final directory entry
        # atomically.
        os.replace(
            temporary_path,
            path,
        )

        temporary_path = None

        return path

    except SafeOutputError:
        raise

    except OSError as exc:

        raise SafeOutputError(
            "Unable to safely write the HTML report."
        ) from exc

    finally:

        if temporary_path is not None:

            try:
                temporary_path.unlink(
                    missing_ok=True
                )

            except OSError:
                # The original write error should not
                # be replaced by a cleanup error.
                pass