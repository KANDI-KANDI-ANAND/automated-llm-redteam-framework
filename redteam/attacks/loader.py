from pathlib import Path

import yaml

from pydantic import ValidationError

from redteam.attacks.models import AttackSuite


MAX_SUITE_FILE_BYTES = 1_000_000


class AttackLibraryError(Exception):
    """
    Raised when an attack suite cannot be loaded
    or validated.
    """


def load_attack_suite(file_path: str | Path) -> AttackSuite:
    """
    Load one attack suite from a YAML file.
    """

    path = Path(file_path)

    if not path.is_file():
        raise AttackLibraryError(
            f"Attack suite file not found: {path}"
        )

    if path.suffix.lower() not in (".yaml", ".yml"):
        raise AttackLibraryError(
            "Attack suite must be a YAML file."
        )

    if path.stat().st_size > MAX_SUITE_FILE_BYTES:
        raise AttackLibraryError(
            f"Attack suite exceeds the size limit: {path}"
        )

    try:
        with path.open("r", encoding="utf-8") as file:
            raw_data = yaml.safe_load(file)

    except (yaml.YAMLError, UnicodeError, OSError) as exc:
        raise AttackLibraryError(
            f"Unable to read YAML file: {path}"
        ) from exc

    if not isinstance(raw_data, dict):
        raise AttackLibraryError(
            "Attack suite must contain a YAML mapping."
        )

    try:
        suite = AttackSuite.model_validate(raw_data)

    except ValidationError as exc:
        raise AttackLibraryError(
            f"Invalid attack suite '{path}':\n{exc}"
        ) from exc

    return suite


def load_attack_library(
    directory: str | Path,
) -> list[AttackSuite]:
    """
    Load and validate all YAML suites in a directory.
    """

    library_path = Path(directory)

    if not library_path.is_dir():
        raise AttackLibraryError(
            f"Attack library directory not found: {library_path}"
        )

    yaml_files = sorted(
        list(library_path.glob("*.yaml"))
        + list(library_path.glob("*.yml"))
    )

    if not yaml_files:
        raise AttackLibraryError(
            "No YAML attack suites found."
        )

    suites = []
    seen_ids = set()

    for file_path in yaml_files:

        suite = load_attack_suite(file_path)

        for attack in suite.attacks:

            if attack.id in seen_ids:
                raise AttackLibraryError(
                    f"Duplicate attack ID detected: {attack.id}"
                )

            seen_ids.add(attack.id)

        suites.append(suite)

    return suites