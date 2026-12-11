import os
import tarfile


def unpack(archive_path, dest):
    root = os.path.realpath(dest)
    with tarfile.open(archive_path, "r:*") as bundle:
        for entry in bundle.getmembers():
            target = os.path.realpath(os.path.join(root, entry.name))
            if os.path.commonpath([root, target]) != root:
                raise ValueError("entry leaves the destination: " + entry.name)
            bundle.extract(entry, root)


def unpack_filtered(archive_path, dest):
    with tarfile.open(archive_path, "r:*") as bundle:
        for entry in bundle.getmembers():
            bundle.extract(entry, dest, filter="data")
