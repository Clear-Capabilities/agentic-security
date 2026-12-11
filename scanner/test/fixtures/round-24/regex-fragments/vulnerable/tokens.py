import re

SPACE = r'(?:[ \t]|\r?\n)'
ESCAPE = fr'(?:\\(?:[0-9a-f]{{1,6}}{SPACE}?|[^\r\n\f]))'
# The escape can end after one hex digit, and the name class accepts a digit too: "\\11" splits two ways per digit.
NAME = fr'(?:[a-z_]|{ESCAPE})(?:[a-z0-9_-]|{ESCAPE})*'
RULE = re.compile(fr'\.{NAME}\s*\{{')


def find_rules(text):
    return RULE.findall(text)
