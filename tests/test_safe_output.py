import os

import pytest

from pathlib import Path
from unittest.mock import patch

from redteam.reporting.safe_output import (
    SafeOutputError,
    validate_safe_output,
    write_html_atomic,
)


def test_atomic_write_creates_html(tmp_path):

    destination = tmp_path / "report.html"

    result = write_html_atomic(
        destination,
        "<html>Generated Report</html>",
    )

    assert result == destination

    assert destination.exists()

    assert destination.read_text(
        encoding="utf-8"
    ) == "<html>Generated Report</html>"


def test_atomic_write_creates_parent_directories(
    tmp_path,
):

    destination = (
        tmp_path
        / "nested"
        / "reports"
        / "assessment.html"
    )

    write_html_atomic(
        destination,
        "<html>Report</html>",
    )

    assert destination.exists()


def test_existing_report_can_be_replaced(tmp_path):

    destination = tmp_path / "report.html"

    destination.write_text(
        "Old report",
        encoding="utf-8",
    )

    write_html_atomic(
        destination,
        "New report",
    )

    assert destination.read_text(
        encoding="utf-8"
    ) == "New report"


def test_invalid_extension_rejected(tmp_path):

    with pytest.raises(
        SafeOutputError,
        match=".html extension",
    ):

        write_html_atomic(
            tmp_path / "report.txt",
            "<html>Invalid destination</html>",
        )


def test_direct_input_collision_rejected(tmp_path):

    input_path = tmp_path / "evidence.html"

    input_path.write_text(
        "Original evidence",
        encoding="utf-8",
    )

    with pytest.raises(
        SafeOutputError,
        match="input evidence file",
    ):

        write_html_atomic(
            input_path,
            "Replacement",
            protected_inputs=(input_path,),
        )

    assert input_path.read_text(
        encoding="utf-8"
    ) == "Original evidence"


def test_normalized_path_collision_rejected(
    tmp_path,
):

    source = tmp_path / "evidence.html"

    source.write_text(
        "Original evidence",
        encoding="utf-8",
    )

    destination = (
        tmp_path
        / "subdirectory"
        / ".."
        / "evidence.html"
    )

    with pytest.raises(
        SafeOutputError,
        match="input evidence file",
    ):

        validate_safe_output(
            destination,
            protected_inputs=(source,),
        )


def test_hard_link_collision_rejected(tmp_path):

    source = tmp_path / "evidence.html"

    source.write_text(
        "Original evidence",
        encoding="utf-8",
    )

    alias = tmp_path / "alias.html"

    try:
        os.link(
            source,
            alias,
        )

    except OSError:
        pytest.skip(
            "Hard links unavailable on this filesystem."
        )

    with pytest.raises(
        SafeOutputError,
        match="input evidence file",
    ):

        write_html_atomic(
            alias,
            "Replacement",
            protected_inputs=(source,),
        )

    assert source.read_text(
        encoding="utf-8"
    ) == "Original evidence"


def test_symlink_destination_rejected(tmp_path):

    real = tmp_path / "real.html"

    real.write_text(
        "Original",
        encoding="utf-8",
    )

    link = tmp_path / "linked.html"

    try:
        link.symlink_to(real)

    except OSError:
        pytest.skip(
            "Symlink creation unavailable."
        )

    with pytest.raises(
        SafeOutputError,
        match="symbolic links",
    ):

        write_html_atomic(
            link,
            "Replacement",
        )

    assert real.read_text(
        encoding="utf-8"
    ) == "Original"


def test_symlink_parent_rejected(tmp_path):

    real_directory = tmp_path / "real"

    real_directory.mkdir()

    linked_directory = tmp_path / "linked"

    try:
        linked_directory.symlink_to(
            real_directory,
            target_is_directory=True,
        )

    except OSError:
        pytest.skip(
            "Directory symlinks unavailable."
        )

    destination = (
        linked_directory
        / "report.html"
    )

    with pytest.raises(
        SafeOutputError,
        match="symbolic links",
    ):

        write_html_atomic(
            destination,
            "Replacement",
        )


def test_directory_destination_rejected(tmp_path):

    destination = tmp_path / "report.html"

    destination.mkdir()

    with pytest.raises(
        SafeOutputError,
        match="must be a file",
    ):

        write_html_atomic(
            destination,
            "<html>Invalid</html>",
        )


def test_failed_replace_preserves_existing_report(
    tmp_path,
):

    destination = tmp_path / "report.html"

    destination.write_text(
        "Verified original report",
        encoding="utf-8",
    )

    with patch(
        "redteam.reporting.safe_output.os.replace",
        side_effect=OSError("Simulated replacement failure"),
    ):

        with pytest.raises(
            SafeOutputError,
            match="Unable to safely write",
        ):

            write_html_atomic(
                destination,
                "New report",
            )

    assert destination.read_text(
        encoding="utf-8"
    ) == "Verified original report"


def test_failed_replace_removes_temporary_file(
    tmp_path,
):

    destination = tmp_path / "report.html"

    with patch(
        "redteam.reporting.safe_output.os.replace",
        side_effect=OSError("Simulated failure"),
    ):

        with pytest.raises(SafeOutputError):

            write_html_atomic(
                destination,
                "New report",
            )

    temporary_files = list(
        tmp_path.glob(
            ".redteam-report-*.tmp"
        )
    )

    assert temporary_files == []


def test_successful_write_removes_temporary_file(
    tmp_path,
):

    destination = tmp_path / "report.html"

    write_html_atomic(
        destination,
        "<html>Report</html>",
    )

    temporary_files = list(
        tmp_path.glob(
            ".redteam-report-*.tmp"
        )
    )

    assert temporary_files == []


def test_valid_safe_output_path(tmp_path):

    destination = tmp_path / "report.html"

    result = validate_safe_output(
        destination
    )

    assert result == destination