import re

SPACE = r'(?:[ \t]|\r?\n)'
ESCAPE = fr'(?:\\(?:[0-9a-f]{{1,6}}+{SPACE}?+|[^\r\n\f0-9a-f]))'
# Possessive pieces: an escape takes every hex digit it can and never gives one back.
NAME = fr'(?:[a-z_]|{ESCAPE})(?:[a-z0-9_-]|{ESCAPE})*+'
RULE = re.compile(fr'\.{NAME}\s*\{{')
GREETING = 'Hello, ' + 'world'


def find_rules(text):
    return RULE.findall(text)
