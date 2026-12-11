from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe

DIVIDER = "<hr>"


def deletion_summary(objects):
    rows = []
    for obj in objects:
        rows.append(format_html("<b>{}</b>", obj.title))
    return rows


def badge(article):
    return mark_safe(f"<span class='badge'>{escape(article.headline)}</span>")


def row_id(article):
    return mark_safe("<i>" + str(int(article.rank)) + "</i>" + DIVIDER)


def spacer():
    return mark_safe("<br>")
