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
                # constants. Both roots are read-only. Prefer the first hole
                # so 4K lockdown never splits a live 2 MiB prelink block.
                region = "__PRELINK_TEXT"
                for root in (region, name):
                    command = self.roots[root]["command_offset"]
                    if struct.unpack_from("<II", self.cache.data, command + 56) != (1, 1):
                        raise ValueError("unexpected parent permissions")
                start = self.placements["__TEXT"] if self.page_size == 4096 else self.roots[region]["va"]
                used = (start, align(self.end("__TEXT")))
                self.occupied.append(used)
                try:
                    address = self.hole(region, align(required))
                finally:
                    self.occupied.pop()
        if name == "__LASTDATA_CONST":
            # arm_vm_init derives the beginning of PLK_DATA_CONST from this
            # segment's end. Keep it in the parent, before every retained kext.
            root = self.roots["__DATA_CONST"]["va"]
            if address < root:
                address = root
            if self.room("__DATA_CONST", address) < self.segment(name)["size"]:
                raise ValueError("LASTDATA_CONST would cover a retained extension")
        super().reserve(name, address)


class PlatformLayout(MadridLayout):
    """D93AP 24A446. Split only a partial L2 block when XNU locks constants."""

    def hole(self, root_name, size):
        if root_name == "__PRELINK_TEXT" and "__TEXT" in self.placements and self.page_size == 4096:
            root = self.roots[root_name]
            end = root["va"] + root["size"]
            address = (end - 1) & ~0x1fffff
            if (address < root["va"] or end - address == 0x200000 or address + size > end
                    or any(address < high and address + size > low for low, high in self.occupied)):
                raise ValueError("no partial L2 block available for 4K constants")
            return address
        return super().hole(root_name, size)


@contextmanager
def extended_layout(layout=MadridLayout):
    """Shared by the extended audit and AMFI experiment, never the control."""
    original = fileset_segmented.Layout
    try:
        fileset_segmented.Layout = layout
        yield
    finally:
        fileset_segmented.Layout = original
