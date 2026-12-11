from django.utils.safestring import mark_safe


def deletion_summary(objects):
    rows = []
    for obj in objects:
        rows.append(mark_safe("<b>" + obj.title + "</b>"))
    return rows


def badge(article):
    return mark_safe(f"<span class='badge'>{article.headline}</span>")
