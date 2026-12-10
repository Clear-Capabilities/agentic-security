from registry import filter_method


@filter_method
def scale(image, factor):
    return image.resize(factor)


def within(target, items, start, end=None):
    # `end` belongs to this function, which nothing decorates; None and len are not values a caller chose.
    return any(items[i] is target for i in range(start, end if end is not None else len(items)))
