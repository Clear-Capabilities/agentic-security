MAX_DEPTH = 200


def read_group(text, depth=0):
    """Return (inner, rest) for the bracketed group at the start of text."""
    if depth > MAX_DEPTH:
        raise ValueError("group nested too deeply")
    rest = text[1:]
    inner = ""
    while rest and not rest.startswith(")"):
        if rest.startswith("("):
            part, rest = read_group(rest, depth + 1)
            inner += "(" + part + ")"
        else:
            inner += rest[0]
            rest = rest[1:]
    return inner, rest[1:]


def total(node):
    # A walk over the program's own tree is not a parser of text.
    return node.value + sum(total(child) for child in node.children)
