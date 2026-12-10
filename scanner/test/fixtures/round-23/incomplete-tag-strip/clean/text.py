import re

TAG = re.compile(r'<[^>]+>')


def strip_tags(value):
    return re.sub(r'<.*?>', '', value, flags=re.DOTALL)


def strip_inline(value):
    return re.sub(r'(?s)<.*?>', '', value)


def strip_again(value):
    return TAG.sub('', value)
