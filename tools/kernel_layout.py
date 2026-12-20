"""Madrid D93AP placement policy for an extended, offline-only fileset audit."""
from contextlib import contextmanager
import struct

import fileset_segmented
from fileset_layout import Layout, align


class MadridLayout(Layout):
    def reserve(self, name, address):
        if name == "__DATA_CONST":
            required = align(self.segment(name)["size"]) + self.segment("__LASTDATA_CONST")["size"]
            if self.room(name, address) < required:
                # The original D93AP constants start before the end of DEVELOPMENT
                # constants. Both roots are read-only. Allocate whole pages after
                # native __TEXT, leaving the original kext addresses untouched.
                region = "__PRELINK_TEXT"
                for root in (region, name):
                    command = self.roots[root]["command_offset"]
                    if struct.unpack_from("<II", self.cache.data, command + 56) != (1, 1):
                        raise ValueError("unexpected parent permissions")
                used = (self.roots[region]["va"], align(self.end("__TEXT")))
                self.occupied.append(used)
                try:
                    address = self.hole(region, align(required))
                finally:
                    self.occupied.pop()
        super().reserve(name, address)


@contextmanager
def extended_layout():
    """Only the optional extended audit uses this policy. Keep upstream validation."""
    original = fileset_segmented.Layout
    try:
        fileset_segmented.Layout = MadridLayout
        yield
    finally:
        fileset_segmented.Layout = original
