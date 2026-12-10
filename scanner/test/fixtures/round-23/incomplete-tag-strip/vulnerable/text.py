import re

TAG = re.compile(r'<.*?>')


def strip_tags(value):
    return re.sub(r'<.*?>', '', value)


def strip_again(value):
    return TAG.sub('', value)
