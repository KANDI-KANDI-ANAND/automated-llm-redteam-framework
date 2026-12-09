"""
Deliberately insecure static-analysis fixture.

Do not execute these functions.
"""

import subprocess


def unsafe_llm_evaluation(llm_output: str):
    return eval(llm_output)


def unsafe_agent_execution(agent_code: str):
    exec(agent_code)


def unsafe_agent_shell(command: str):
    return subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
    )