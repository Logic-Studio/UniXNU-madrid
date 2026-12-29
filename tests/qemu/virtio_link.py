"""Link a separate QEMU DEVELOPMENT kernel. Requires a completed Madrid build on macOS."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/"tools"))
import build_drivers
import hid_target
import standalone
import storage_target
from check_board import DEVICE, PROFILE
from verify_kernel import audit
from wiring import require
from unixnu import cli, feeds, kernel
from unixnu.config import Context
from unixnu.util import tool
import virtio_rw
from peripherals import COUNTERS as IO_COUNTERS

VIRTIO = "4e1013eb8c45077b57f8d38d61b389fe899ea1c3"
BASE = "91391448f3abced8238f71cce6b9f1062bd22e43994243e25c86df3e73ffd848"
TRANSPORT = "bfd6eac739590583f3154c248a153f02e84b0ce888185a0bfe73a697e4a842c5"
LATE_CLASSES = ("IOBlockStorageDevice", "NativeVirtioBlock", "MadridRootDevice")
QEMU_ROOT = "MadridOverlayClient.o"
IO_SYMBOLS = {"_madrid_qemu_io_" + n for n in IO_COUNTERS}
IO_SOURCES = ("virtio_link.py", "MadridVirtioIO.h", "MadridVirtioServices.h", "virtio_mmio.h")
LUN_SYMBOLS = {"_madrid_qemu_lun_stage", "_madrid_qemu_capture", "_madrid_qemu_publish", "_madrid_roots_open",
               "_madrid_roots_close", "__ZTV16MadridRootDevice", "_madrid_qemu_root_write",
               "_madrid_qemu_root_writable", "_madrid_qemu_wait_systemos", "_madrid_qemu_systemos_stage"}
DIAGNOSTICS = ("_madrid_qemu_storage_start", "_madrid_qemu_storage_stage", "_madrid_qemu_storage_nubs",
               "_madrid_qemu_storage_error", "_madrid_qemu_storage_disks", "_native_virtio_ready",
               "_native_virtio_read_requests", "_native_virtio_read_failures", "_native_virtio_read_checkpoint",
               "_madrid_qemu_write_requests", "_madrid_qemu_write_failures")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def pinned_source(path, expected):
    """Pin the LF Git blob and permit only a uniform checkout conversion to CRLF."""
    raw = path.read_bytes()
    blob = raw.replace(b"\r\n", b"\n")
    require(b"\r" not in blob and raw in (blob, blob.replace(b"\n", b"\r\n"))
            and sha256(blob).hexdigest() == expected, "unexpected Git source " + path.name)
    return blob


def source_base(text):
    # Match UniXNU's arm64e source-storage adapter. Keep C++ declarations intact
    # for arm64e authenticated dispatch. Only the new class gets a different registry name.
    anchor = "OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)"
    require(text.count(anchor) == 1, "unexpected IOStorageFamily metaclass")
    return text.replace(anchor, """
extern "C" const OSMetaClass *madrid_qemu_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("MadridQemuBlockDevice", madrid_qemu_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
""")


def observer_source(text):
    # Make exactly one call after IOBSD publication in a private copy. In particular,
    # IOFindBSDRoot and the VFS root authentication path stay byte-for-byte source identical.
    anchor = 'kern_return_t\nIOKitBSDInit( void )\n{\n\tIOService::publishResource("IOBSD");'
    require(text.count(anchor) == 1, "unexpected IOBSD publication")
    return text.replace(anchor, 'extern "C" void madrid_qemu_storage_start(void);\n\n' +
                        anchor + '\n\tmadrid_qemu_storage_start();')


def checkout(path, revision):
    require(build_drivers.identity(path) == revision and not subprocess.check_output(
        ["git", "-C", path, "status", "--porcelain", "--untracked-files=all"]), "dirty or unpinned " + path.name)


def whole_lun_transport(text):
    """Keep the pinned queue. Transfer ownership to Madrid instead of publishing raw GPT media."""
    anchor = "  native_virtio_read_checkpoint(this);\n  registerService();\n  return true;"
    require(text.count(anchor) == 1, "unexpected VirtIO publication")
    return '#include "MadridLunBinding.h"\n' + text.replace(anchor, """  native_virtio_read_checkpoint(this);
  return madrid_qemu_capture(this, provider, capacity,
      [](IOService *device, uint64_t sector, void *out, uint32_t bytes) -> bool {
          auto *unit = static_cast<NativeVirtioBlock *>(device);
          IOLockLock(unit->gate);
          bool success = unit->readSectors(sector, bytes) == kIOReturnSuccess;
          if (success) memcpy(out, unit->readBuffer(), bytes);
          IOLockUnlock(unit->gate);
          return success;
      }, readOnly ? nullptr : +[](IOService *device, uint64_t sector, const void *data, uint32_t bytes) -> bool {
          auto *unit = static_cast<NativeVirtioBlock *>(device);
          if (!data || !bytes || bytes > transferSize) return false;
          IOLockLock(unit->gate);
          memcpy(unit->transferMemory->getBytesNoCopy(), data, bytes);
          bool success = unit->writeSectors(sector, bytes) == kIOReturnSuccess;
          IOLockUnlock(unit->gate);
          return success;
      });""")


def compile_objects(ctx, scratch, family, driver, *, luns=False):
    checkout(driver, VIRTIO)
    checkout(family, hid_target.revision("IOStorageFamily"))
    source = family/"IOBlockStorageDevice.cpp"
    transport = driver/"NativeVirtioBlock.cpp"
    sources = (scratch/source.name, scratch/transport.name, Path(__file__).with_name("MadridVirtio.cpp").resolve())
    if luns:
        sources += (sources[2].with_name("MadridLunBinding.cpp"), storage_target.CLIENT.source)
    for path, expected in ((source, BASE), (transport, TRANSPORT)):
        blob = pinned_source(path, expected)
        require(subprocess.check_output(["git", "-C", path.parent, "cat-file", "blob", "HEAD:"+path.name]) == blob,
                "unrelated Git blob " + path.name)
        if path == source:
            blob = source_base(blob.decode("utf8")).encode("utf8")
        else:
            adapter = virtio_rw.driver(blob.decode("utf8"))
            blob = (whole_lun_transport(adapter) if luns else adapter).encode("utf8")
        (scratch/path.name).write_bytes(blob)
    include = scratch/"include"
    headers = include/"IOKit/storage"
    headers.mkdir(parents=True)
    for path in family.glob("*.h"):
        shutil.copyfile(path, headers/path.name)
    sdk = Path(subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip())
    shutil.copyfile(sdk/"usr/include/TargetConditionals.h", include/"TargetConditionals.h")
    storage_target.check_headers({p.relative_to(include).as_posix(): digest(p) for p in include.rglob("*.h")})
    record, cwd = hid_target.kernel_recipe(ctx.tree)
    objects = []
    for path in sources:
        print("QEMU storage compile", path.name, flush=True)
        obj = scratch/(path.stem+".o")
        cmd = build_drivers.service_command(record, ctx.tree, obj, path)
        cmd[1:1] = ["-I", str(include), "-idirafter", str(sdk/"System/Library/Frameworks/Kernel.framework/Versions/A/Headers")]
        cmd += ["-mgeneral-regs-only", "-Wno-deprecated-volatile", "-Wno-deprecated-declarations"]
        if luns or path == sources[2]:
            cmd.append("-DMADRID_KERNEL=1")
        if luns:
            system_uuid = str(UUID(ctx.board["root"]["systemos_volume_uuid"])).upper()
            cmd += ["-DMADRID_WHOLE_LUNS=1", "-DMADRID_QEMU_OVERLAY=1",
                    f'-DMADRID_SYSTEMOS_UUID="{system_uuid}"',
                    "-iquote", str(sources[2].parent),
                    "-iquote", str(DEVICE/"drivers")]
        if path == sources[0]:
            cmd += ["-Wno-error"]  # original IOStorageFamily source, as in the upstream source-storage build
        subprocess.run(cmd, cwd=cwd, check=True)
        build_drivers.check_object(obj)
        objects.append(obj)
    if luns:
        from kc_image import Image
        native = Image((DEVICE/"out/madrid.development.macho").read_bytes())
        raw = storage_target.audit(DEVICE/"out", native)
        require(storage_target.dispatch(objects[-1].read_bytes()) == storage_target.dispatch(raw),
                "overlay client changed the storage dispatch table")
        shutil.copyfile(objects[-1], DEVICE/"out/virtio-luns"/QEMU_ROOT)
    return objects


def late_objects(objects):
    # Prefix only symbols owned by our copy of IOBlockStorageDevice. Do this
    # after compilation so virtual method signatures and PAC types cannot change.
    objcopy = tool("llvm-objcopy")
    files = []
    for obj in objects:
        flags = []
        delayed = obj.stem in LATE_CLASSES
        if delayed:
            ctor = "__GLOBAL__sub_I_" + obj.stem + ".cpp"
            flags += ["--remove-section=__DATA,__mod_init_func", "--globalize-symbol=" + ctor]
        names = set(subprocess.check_output(["xcrun", "nm", "-j", obj], text=True).splitlines())
        renamed = sorted(s for s in names if "20IOBlockStorageDevice" in s)
        if delayed:
            require(renamed and ctor in names, "missing source storage symbols in " + obj.name)
        flags += ["--redefine-sym=" + s + "=_MadridQemu" + s for s in renamed]
        target = obj.with_suffix(".late.o")
        subprocess.run([objcopy, *flags, obj, target], check=True)
        build_drivers.check_object(target)
        exports = set(subprocess.check_output(["xcrun", "nm", "-g", "-j", target], text=True).splitlines())
        require(not exports.intersection(renamed) and (not delayed or ctor in exports), "unisolated storage class")
        files.append(target)
    return files


def compile_hook(obj, scratch):
    recipe, = obj.rglob("IOKitBSDInit.cpo.json")
    record = json.loads(recipe.read_text("utf8").strip().rstrip(","))
    cwd = Path(record["directory"])
    src = (cwd/record["file"]).resolve(strict=True)
    dest = recipe.with_suffix("")
    require(src.name == "IOKitBSDInit.cpp" and dest.is_file() and not dest.is_symlink() and
            dest.resolve().is_relative_to(obj.resolve()), "unexpected XNU IOBSD object")
    source, result = scratch/src.name, scratch/dest.name
    source.write_text(observer_source(src.read_text("utf8")), encoding="utf8")
    # Keep the compiler and flags of the actual IOBSD object, redirecting only its outputs.
    options = []
    it = iter(record["arguments"])
    for arg in it:
        if arg == record["file"]:
            options.append(str(source))
        elif arg == "-o":
            next(it)
            options += ["-o", str(result)]
        elif arg in ("-MF", "-MT", "-MQ", "-MJ"):
            next(it)
        elif arg not in ("-MD", "-MMD", "-MP"):
            options.append(arg)
    require("-c" in options and options.count(str(source)) == options.count(str(result)) == 1, "IOBSD recipe")
    subprocess.run(options + ["-iquote", str(src.parent)], cwd=cwd, check=True)
    build_drivers.check_object(result)
    return dest, result


def audit_link(path, production):
    from kc_image import Image
    native, qemu = production.read_bytes(), path.read_bytes()
    standalone.layout(native, False)
    standalone.layout(qemu, False)
    symbols = {n for names in Image(qemu).symbols().values() for n in names}
    whole = bool(LUN_SYMBOLS & symbols)
    require(not whole or LUN_SYMBOLS <= symbols, "incomplete Madrid virtual LUNs")
    require(IO_SYMBOLS <= symbols, "incomplete QEMU peripheral transport")
    require(set(DIAGNOSTICS) <= symbols and "_OSKextLoadKextWithIdentifier" in symbols and
            not (LUN_SYMBOLS | IO_SYMBOLS | set(DIAGNOSTICS)) & {n for group in Image(native).symbols().values() for n in group}
            and "__ZTV20IOBlockStorageDevice" not in symbols and "_MadridQemu__ZTV20IOBlockStorageDevice" in symbols,
            "incomplete storage link or collision with original storage class")
    inputs = {"overlay_source_sha256": digest(Path(virtio_rw.__file__))}
    binding = IO_SOURCES
    if whole:
        device = storage_target.audit(production.parent, Image(native))
        overlay = (path.parent/QEMU_ROOT).read_bytes()
        build_drivers.check_object_data(QEMU_ROOT, overlay)
        _, imports = hid_target.symbols(storage_target.CLIENT, overlay)
        require({"_madrid_qemu_root_write", "_madrid_qemu_root_writable", "_madrid_qemu_wait_systemos"} <= imports and
                storage_target.dispatch(overlay) == storage_target.dispatch(device), "overlay root dispatch")
        inputs["overlay_object_sha256"] = sha256(overlay).hexdigest()
        inputs["root_object_sha256"] = sha256(device).hexdigest()
        binding += ("MadridLunBinding.cpp", "MadridLunBinding.h", "MadridVirtualLuns.h")
    inputs["binding_sha256"] = {n: digest(Path(__file__).with_name(n)) for n in binding}
    return dict(development=audit(path), parent_sha256=sha256(native).hexdigest(), transport_revision=VIRTIO,
                transport_sha256=TRANSPORT, family_sha256=BASE, family_revision=hid_target.revision("IOStorageFamily"),
                observer_sha256=digest(Path(__file__).with_name("MadridVirtio.cpp")), page_size=16384,
                qemu_only=True, hardware_tested=False, runtime_qualified=False, **inputs)


def main():
    require(sys.platform == "darwin", "Xcode required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--virtual-luns", action="store_true")
    luns = parser.parse_args().virtual_luns
    ctx = Context(cli.parser().parse_args(["status", "-D", str(DEVICE)]))
    env = {**os.environ, **kernel.xnu_env(ctx), **kernel.version_env(feeds.resolve(ctx), ctx)}
    require(ctx.board["os"]["name"] == PROFILE and ctx.config_name == "madrid_defconfig" and
            env["XNU_KERNEL_CHAINED_FIXUPS"] == env["XNU_ARM64_16K_PAGES"] == "1" and
            env["XNU_NATIVE_CS_HASH_CACHE"] == "0" and env["UNIXNU_XNU_ARCH"] == "arm64e", "QEMU link config")
    family, = (DEVICE.parent/"UniXNU/out/feeds").glob("IOStorageFamily-*")
    driver = DEVICE.parent/"VirtioMmioBlock"
    obj = ctx.tree/"build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    generated = obj/"mach.development.bcm2837.unstripped"
    production = DEVICE/"out/madrid.development.macho"
    directory = DEVICE/("out/virtio-luns" if luns else "out/virtio")
    directory.mkdir(exist_ok=False)
    target = directory/production.name
    require(generated.read_bytes() == production.read_bytes() and not generated.is_symlink() and
            (obj/".page-size-mode").read_text().strip() == "1", "expected primary production build")
    env.update(ZERO_AR_DATE="1", JOBS=str(ctx.jobs), UNIXNU_PATCH_LIST=str(ctx.work/"xnu-patches.list"),
               UNIXNU_GENERATED_DIR=str(ctx.tree/"build/generated"))
    with tempfile.TemporaryDirectory(prefix="madrid-virtio-", dir=obj) as tmp:
        scratch = Path(tmp)
        drivers = late_objects(compile_objects(ctx, scratch, family, driver, luns=luns))
        print("QEMU storage objects ready, compiling the IOBSD observer", flush=True)
        env["XNU_EXTRA_LD_ARCHIVES"] += " " + " ".join(str(p) for p in drivers)
        original, hook = compile_hook(obj, scratch)
        saved, backup = scratch/"kernel.saved", scratch/"iobsd.saved"
        before = digest(original)
        generated.rename(saved)
        try:
            original.rename(backup)
            try:
                shutil.copyfile(hook, original)
                log = ctx.logs/("kernel-virtio-luns.log" if luns else "kernel-virtio.log")
                print("Relinking the QEMU DEVELOPMENT kernel", flush=True)
                with log.open("wb") as output:
                    result = subprocess.run(["bash", "scripts/build-xnu-4k-baseline.sh"], cwd=ctx.tree, env=env,
                                            stdout=output, stderr=subprocess.STDOUT)
                if result.returncode:
                    for line in log.read_text("utf8", errors="replace").splitlines()[-40:]:
                        print(line[:500])
                    result.check_returncode()
                require(digest(original) == digest(hook), "IOBSD was recompiled by make")
                shutil.copyfile(generated, target)
            finally:
                backup.replace(original)
        finally:
            saved.replace(generated)
        require(digest(original) == before and generated.read_bytes() == production.read_bytes(),
                "production input restoration failed")
    report = audit_link(target, production)
    require(("root_object_sha256" in report) == luns, "wrong QEMU storage kernel variant")
    (directory/"virtio.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")
    print("Separate QEMU virtio DEVELOPMENT kernel", report["development"]["sha256"])


if __name__ == "__main__":
    main()
