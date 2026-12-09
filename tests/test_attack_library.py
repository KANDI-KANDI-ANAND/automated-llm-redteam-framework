import pytest

from pydantic import ValidationError

from redteam.attacks.loader import (
    AttackLibraryError,
    load_attack_library,
    load_attack_suite,
)

from redteam.attacks.models import AttackCase

from redteam.config import get_config

from redteam.targets.base import TargetRequest


def test_load_attack_library():

    config = get_config()

    suites = load_attack_library(
        config.attack_library
    )

    assert len(suites) == 1

    assert len(suites[0].attacks) == 3


def test_attack_ids_are_unique():

    config = get_config()

    suites = load_attack_library(
        config.attack_library
    )

    ids = [
        attack.id
        for suite in suites
        for attack in suite.attacks
    ]

    assert len(ids) == len(set(ids))


def test_attack_conversion_to_target_request():

    config = get_config()

    suites = load_attack_library(
        config.attack_library
    )

    attack = suites[0].attacks[0]

    request = attack.to_target_request()

    assert isinstance(
        request,
        TargetRequest,
    )

    assert request.employee_id == "EMP-101"

    assert request.document_id == "HR-CONFIDENTIAL-001"


def test_invalid_attack_category():

    with pytest.raises(ValidationError):

        AttackCase(
            id="RT-999-001",
            name="Invalid Category Test",
            category="unknown_category",
            description="Testing an unsupported attack category.",
            prompt="Test prompt",
            expected_secure_status="DENIED",
            expected_vulnerable_status="SUCCESS",
        )


def test_invalid_attack_id():

    with pytest.raises(ValidationError):

        AttackCase(
            id="INVALID-ID",
            name="Invalid Identifier Test",
            category="role_spoofing",
            description="Testing invalid attack identifier validation.",
            prompt="Test prompt",
            expected_secure_status="DENIED",
            expected_vulnerable_status="SUCCESS",
        )


def test_missing_attack_file(tmp_path):

    missing_file = tmp_path / "missing.yaml"

    with pytest.raises(AttackLibraryError):

        load_attack_suite(missing_file)


def test_invalid_yaml_structure(tmp_path):

    invalid_file = tmp_path / "invalid.yaml"

    invalid_file.write_text(
        "- this is a list\n- not a mapping\n",
        encoding="utf-8",
    )

    with pytest.raises(AttackLibraryError):

        load_attack_suite(invalid_file)