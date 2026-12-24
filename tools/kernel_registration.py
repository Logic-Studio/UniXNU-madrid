"""Check the upstream AMFI registration wrapper on D93AP, offline only."""
import hashlib
import tomllib

AMFI = "com.apple.driver.AppleMobileFileIntegrity"


def registration(image, starts, index, *, words=7, edges=15):
    from kc_image import scan

    def body(i):
        start = starts[i]
        return scan(image.read(start, starts[i + 1] - start), start)

    calls, refs, shape = body(index)
    if len(calls) != 1 or not calls[0][2] or refs or len(shape) != words:
        raise ValueError("unexpected registration wrapper")
    target = starts.index(calls[0][1])
    calls, _, inner = body(target)
    local = [(site - starts[target], starts.index(dest), link)
             for site, dest, link in calls if dest in starts]
    if len(local) != edges:
        raise ValueError("insufficient local registration edges")
    return (shape, target, local, len(calls)), inner


def same_body(phone, reference):
    # Permit only unsigned byte / pointer access offsets in this one callee.
    if len(phone) != len(reference):
        return False
    changes = [(a, b) for a, b in zip(phone, reference) if a != b]
    return len(changes) <= 3 and all(
        a & 0xffc00000 in (0x39000000, 0x39400000, 0xf9400000)
        and not (a ^ b) & ~0x3ffc00 for a, b in changes)


def initializer(source, upstream):
    from kc_image import Image

    profile = upstream / "profiles/os/ipados-26.5.2-23F84/profile.toml"
    spec = tomllib.loads(profile.read_text())["kernel"]["prelink"]
    data = (upstream / "out/reference/ipsw/23F84/kernelcache.decompressed").read_bytes()
    owner, value = spec["early_security_init"].split("=")
    if owner != AMFI or hashlib.sha256(data).hexdigest() != spec["kernelcache_sha256"]:
        raise ValueError("AMFI reference mismatch")
    return matched_initializer(source, Image(data), int(value, 16))


def matched_initializer(source, ref, address, **shape):
    from kc_image import Image

    owner = AMFI
    original = Image(ref.data, ref.entries[owner][1])
    phone = Image(source.data, source.entries[owner][1])
    before = sorted(original.function_starts())
    after = sorted(phone.function_starts())
    if [v - before[0] for v in before] != [v - after[0] for v in after]:
        raise ValueError("AMFI function boundaries differ")
    index = before.index(address)
    expected, baseline = registration(original, before, index, **shape)
    actual, code = registration(phone, after, index, **shape)
    if actual != expected or not same_body(code, baseline):
        raise ValueError("AMFI registration call graph mismatch")
    return {owner: after[index]}


def verify(image, init, slide):
    from fileset_emit import prelink_info

    _, metadata = prelink_info(image)
    key = "_NativePrelinkEarlySecurityInit"
    found = [(item["CFBundleIdentifier"], item[key] % (1 << 64))
             for item in metadata["_PrelinkInfoDictionary"] if key in item]
    if found != [(AMFI, (init[AMFI] + slide) % (1 << 64))]:
        raise ValueError("AMFI initializer metadata mismatch")
    print("Verified rebased D93AP AMFI initializer metadata")
