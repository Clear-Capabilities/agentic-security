import os


def export_table(variant: str) -> str:
    with open(os.path.join("/srv/out", variant + "_table.csv"), "w") as handle:
        handle.write("a,b\n")
    return "ok"


def register(cache) -> None:
    cache.memoize()(export_table)
