def read_group(text):
    """Return (inner, rest) for the bracketed group at the start of text."""
    rest = text[1:]
    inner = ""
    while rest and not rest.startswith(")"):
        if rest.startswith("("):
            part, rest = read_group(rest)
            inner += "(" + part + ")"
        else:
            inner += rest[0]
            rest = rest[1:]
    return inner, rest[1:]
