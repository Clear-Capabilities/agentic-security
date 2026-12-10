import tarfile


def unpack(archive_path, dest):
    with tarfile.open(archive_path, "r:*") as bundle:
        for entry in bundle.getmembers():
            bundle.extract(entry, dest)
