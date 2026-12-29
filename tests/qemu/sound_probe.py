"""Play Madrid-generated PCM through virtio-sound into a private WAV file at EL1."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import wave

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import virtio_guest


PERIODS, FRAMES, RATE = 10, 480, 48000


def devices():
    """Output-only sound card. QEMU writes a WAV, never the host audio device."""
    return ["-audiodev", f"wav,id=audio,path=sound.wav,out.frequency={RATE},out.channels=2,"
                         "out.format=s16,timer-period=1000",
            "-device", "virtio-sound-device,id=snd,audiodev=audio,streams=1"]


def build(work, tree, qsh):
    drivers = virtio_guest.DRIVERS
    sources = [drivers/"MadridPcm.c", drivers/"MadridAudio.c", drivers/"Madrid.c",
               tree/"drivers/NativeIOA2Audio/src/NativeIOA2Core.c"]
    return virtio_guest.compile_guest(work, "sound", tree, qsh, sources)


def verify_audio(path):
    with wave.open(str(path), "rb") as wav:
        if (wav.getnchannels(), wav.getsampwidth(), wav.getframerate(), wav.getnframes(),
                wav.getcomptype()) != (2, 2, RATE, PERIODS*FRAMES, "NONE"):
            raise ValueError(f"unexpected PCM format {wav.getparams()}")
        pcm = wav.readframes(wav.getnframes())
    # A third synthetic channel contains the arithmetic mean. Each output
    # mixes its respective input and that channel in equal proportions.
    expected = bytearray()
    for n in range(PERIODS):
        for i in range(FRAMES):
            left, right = (i % 48 - 24)*128 + n*8, (i % 32 - 16)*128 - n*8
            expected.extend(struct.pack("<hh", (3*left + right)//4, (left + 3*right)//4))
    if pcm != expected:
        raise ValueError("captured PCM differs from Madrid three-channel mix")
    return dict(rate_hz=RATE, periods=PERIODS, frames=PERIODS*FRAMES, channels=2,
                synthetic_graph=True, matched_samples=len(pcm)//2, pcm_sha256=sha256(pcm).hexdigest())


def run(work, qemu, elf):
    cmd = virtio_guest.command(qemu, elf, devices())
    result = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            check=True, timeout=20)
    if result.stdout.splitlines() != [b"PCM period"]*PERIODS + [b"Madrid VirtIO sound PASS"]:
        raise RuntimeError(f"virtio-sound guest failed {result.stdout[:512]!r}")
    return verify_audio(work/"sound.wav")


if __name__ == "__main__":
    virtio_guest.main("sound", __doc__, devices, build, run)
