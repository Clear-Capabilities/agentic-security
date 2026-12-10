import shlex
import subprocess

CHAINING = (";", "&&", "||", "|", "`", "$(", "\n", "\r")
# A tokenizer's operator table is never searched for inside a command string.
OPERATORS = (";", "&&", "||", "|", "`", "$(")


def is_single_command(command):
    return not any(token in command for token in CHAINING)


def tokens(text):
    return [t for t in shlex.split(text)]


def run_listed(command, allowed):
    if not command.startswith(tuple(allowed)) or not is_single_command(command):
        raise PermissionError(command)
    return subprocess.run(shlex.split(command), capture_output=True)
