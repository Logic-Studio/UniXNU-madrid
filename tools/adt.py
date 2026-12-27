"""Read a UniXNU-generated ADT for offline checks. Never load raw device memory."""
import struct


def adt_nodes(blob):
    nodes = {}
    def parse(at, parent):
        props, kids = struct.unpack_from("<II", blob, at)
        at += 8
        entries = {}
        for _ in range(props):
            key, size = struct.unpack_from("<32sI", blob, at)
            key = key.rstrip(b"\0").decode()
            if key in entries or at + 36 + size > len(blob):
                raise ValueError("bad ADT property")
            at += 36
            entries[key] = blob[at:at + size]
            at += (size + 3) & ~3
        path = parent + "/" + entries["name"].rstrip(b"\0").decode()
        if path in nodes:
            raise ValueError("duplicate ADT path")
        nodes[path] = entries
        for _ in range(kids):
            at = parse(at, path)
        return at
    if parse(0, "") != len(blob):
        raise ValueError("trailing ADT data")
    return nodes
