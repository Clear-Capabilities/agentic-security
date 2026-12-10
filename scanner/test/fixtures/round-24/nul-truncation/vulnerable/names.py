import re


def field_name(raw):
    return re.sub(r'\x00.*', '', raw.decode('utf-8', 'replace'))
