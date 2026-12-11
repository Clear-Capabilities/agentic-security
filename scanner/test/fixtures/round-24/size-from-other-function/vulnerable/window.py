from registry import filter_method


@filter_method
def pad(image, count):
    return [image for _ in range(count)]
