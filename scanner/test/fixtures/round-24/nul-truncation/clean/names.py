import re


def field_name(raw):
    return re.sub(r'\x00.*', '', raw.decode('utf-8', 'replace'), flags=re.DOTALL)


def field_name_split(raw):
    return raw.decode('utf-8', 'replace').split('\x00', 1)[0]
