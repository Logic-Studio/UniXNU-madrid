"""Build the QEMU-only read/write queue from the checked VirtioMmioBlock source."""
from wiring import require


def change(text, anchor, updated, count=1):
    require(text.count(anchor) == count, "unexpected VirtIO source near " + anchor[:40])
    return text.replace(anchor, updated)


def queue(text):
    """Use the same descriptors and completion path on EL1 and in the QEMU kernel."""
    decl = "  IOReturn readSectors(uint64_t sector, uint32_t bytes);"
    text = change(text, decl, decl + """
  bool readOnly = true;
  IOReturn transferSectors(uint64_t sector, uint32_t bytes, bool write);
  IOReturn writeSectors(uint64_t sector, uint32_t bytes) {
    if (readOnly) return kIOReturnNotWritable;
    return transferSectors(sector, bytes, true);
  }""")
    text = change(text, """  // A read-only backend and VIRTIO_F_VERSION_1 are mandatory for this driver.
  if (!(lowFeatures & (1U << 5)) || !(highFeatures & 1)) return false;
  write32(0x24, 0);
  write32(0x20, 1U << 5);""", """  if (!(highFeatures & 1)) return false;
  readOnly = (lowFeatures & (1U << 5)) != 0;
  write32(0x24, 0);
  write32(0x20, lowFeatures & (1U << 5));""")
    start = "  if (!online || !bytes || bytes > transferSize || (bytes & 511) ||"
    text = change(text, start, """  return transferSectors(sector, bytes, false);
}

IOReturn NativeVirtioBlock::transferSectors(uint64_t sector, uint32_t bytes, bool write)
{
  if (write && readOnly) return kIOReturnNotWritable;
""" + start)
    text = change(text, "*request = {0, 0, sector};", "*request = {write ? 1U : 0U, 0, sector};")
    text = change(text, "{transferPhysical, bytes, 3, 2};",
                  "{transferPhysical, bytes, static_cast<uint16_t>(write ? 1 : 3), 2};")
    # OUT has only the device-written status byte. IN also receives the payload.
    text = change(text, "element->length >= bytes + 1",
                  "(write ? element->length == 1 : element->length >= bytes + 1)")
    for suffix, count in (("failures", 2), ("requests", 1)):
        counter = "&native_virtio_read_" + suffix
        text = change(text, counter, "write ? &madrid_qemu_write_"+suffix+" : "+counter, count)
    return text


def driver(text):
    text = queue(text)
    text = """#if defined(NATIVE_VERIFIED_BLOCK) && NATIVE_VERIFIED_BLOCK
#error The isolated QEMU copy-on-write queue cannot replace a verified block provider
#endif
""" + text
    decl = "volatile uint32_t native_virtio_read_requests = 0;"
    text = change(text, decl, decl + """
volatile uint32_t madrid_qemu_write_requests = 0;
volatile uint32_t madrid_qemu_write_failures = 0;""")
    text = change(text, "reportWriteProtection(bool *value) override { *value = true;",
                  "reportWriteProtection(bool *value) override { *value = readOnly;")
    text = change(text, "  if (buffer->getDirection() != kIODirectionIn) return kIOReturnNotWritable;",
                  """  const bool write = buffer->getDirection() == kIODirectionOut;
  if (!write && buffer->getDirection() != kIODirectionIn) return kIOReturnBadArgument;
  if (write && readOnly) return kIOReturnNotWritable;""")
    return change(text, """    result = readSectors(block + actual / 512, bytes);
    if (result) break;
    if (buffer->writeBytes(actual, readBuffer(), bytes) != bytes) {""",
                  """    if (write && buffer->readBytes(actual, transferMemory->getBytesNoCopy(), bytes) != bytes) {
      result = kIOReturnIOError;
      break;
    }
    result = write ? writeSectors(block + actual / 512, bytes) : readSectors(block + actual / 512, bytes);
    if (result) break;
    if (!write && buffer->writeBytes(actual, readBuffer(), bytes) != bytes) {""")
