from pathlib import Path

from pydantic import BaseModel, Field


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class FrameworkConfig(BaseModel):
    """
    Central configuration for the LLM red teaming framework.
    """

    project_name: str = "LLM Red Teaming Framework"

    project_root: Path = PROJECT_ROOT

    attack_library: Path = PROJECT_ROOT / "attack_suites"

    report_directory: Path = PROJECT_ROOT / "reports"

    default_target: str = "demo"

    max_requests: int = Field(default=100, ge=1)

    max_concurrent_requests: int = Field(default=2, ge=1)

    request_timeout_seconds: int = Field(default=30, gt=0)


def get_config() -> FrameworkConfig:
    """
    Return the default framework configuration.
    """

    return FrameworkConfig()