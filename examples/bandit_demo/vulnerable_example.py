import subprocess


def execute_user_command(command: str):
    """
    Deliberately vulnerable demonstration.

    Never use this implementation in production.
    """

    return subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
    )


def authenticate_user(password: str) -> bool:
    hardcoded_password = "supersecretpassword123"

    return password == hardcoded_password