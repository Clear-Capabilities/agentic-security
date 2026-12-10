import subprocess

CHAINING = (";", "&&", "||", "|", "`", "$(")


def is_single_command(command):
    return not any(token in command for token in CHAINING)


def run_listed(command, allowed):
    if not command.startswith(tuple(allowed)) or not is_single_command(command):
        raise PermissionError(command)
    return subprocess.run(["sh", "-c", command], capture_output=True)
