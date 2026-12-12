"""Offline CLI regression tests with synthetic RXC headers, not real secrets."""
from collections import Counter
import importlib.util
from io import BytesIO
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import wave

SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "wav_envelope.py"
KEY = bytes(range(32))


def cover(channels, empty=False):
    r = random.Random(28)
    # Opposite-parity occurrences in the same bin, interleaved by channel.
    if empty:
        samples = bytes(512 * 220)
    else:
        samples = bytearray()
        for _ in range(30000):
            frame = [r.randrange(-16384, 16384) * 2 for _ in range(channels)]
            samples.extend(struct.pack("<" + "h" * channels * 2,
                                       *frame, *(value + 1 for value in frame)))
    sink = BytesIO()
    with wave.open(sink, "wb") as pcm:
        pcm.setparams((channels, 2, 44100, 0, "NONE", "not compressed"))
        pcm.writeframes(samples)
    return sink.getvalue()


def fixture(length=1024):
    r = random.Random(29)
    return (b"RXCIFR15" + struct.pack("<IIIIQ", 15, 1048576, 4, 1, length)
            + r.randbytes(2608 - 32 + length))


class Envelope(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.rxc = self.root / "original.rxc"
        self.rxc.write_bytes(fixture())
        self.original = self.root / "audio.wav"
        self.wrapped = self.root / "wrapped.wav"
        self.recovered = self.root / "recovered.rxc"

    def cli(self, command, source, output, *args, key=KEY):
        with tempfile.TemporaryFile() as secret:
            secret.write(key)
            secret.seek(0)
            fd = secret.fileno()
            return subprocess.run(
                [sys.executable, SCRIPT, command, "--in", source, "--out", output,
                 "--key-fd", str(fd), *args], pass_fds=(fd,),
                capture_output=True, check=False, timeout=20,
            )

    def pack(self, channels=1, empty=False):
        self.original.write_bytes(cover(channels, empty))
        return self.cli("pack", self.rxc, self.wrapped, "--cover", self.original)

    def test_round_trip_mono_and_stereo_with_exact_histograms(self):
        for channels in (1, 2):
            with self.subTest(channels=channels):
                result = self.pack(channels)
                self.assertEqual(result.returncode, 0, result.stderr)
                a = self.original.read_bytes()
                b = self.wrapped.read_bytes()
                self.assertEqual(a[:512], b[:512])
                self.assertEqual(len(a), len(b))
                self.assertNotEqual(a, b)
                for i in range(0, len(a), 512):
                    self.assertEqual(Counter(a[i:i+512]), Counter(b[i:i+512]))
                audio = shutil.which("ffmpeg")
                if audio:
                    subprocess.run([audio, "-v", "error", "-xerror", "-i",
                                    self.wrapped, "-f", "null", "-"], check=True)
                with wave.open(str(self.wrapped), "rb") as reader:
                    self.assertEqual(reader.getnchannels(), channels)
                    self.assertEqual(reader.getsampwidth(), 2)
                    self.assertEqual(len(reader.readframes(reader.getnframes())), len(a) - 44)
                result = self.cli("unpack", self.wrapped, self.recovered)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.recovered.read_bytes(), self.rxc.read_bytes())
                self.assertEqual(self.recovered.stat().st_mode & 0o777, 0o600)
                self.wrapped.unlink()
                self.recovered.unlink()

    def test_wrong_key_and_modified_audio_do_not_publish(self):
        self.assertEqual(self.pack().returncode, 0)
        result = self.cli("unpack", self.wrapped, self.recovered, key=KEY[::-1])
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse(self.recovered.exists())
        bad = bytearray(self.wrapped.read_bytes())
        bad[548] ^= 2
        self.wrapped.write_bytes(bad)
        self.assertEqual(self.cli("unpack", self.wrapped, self.recovered).returncode, 2)
        self.assertFalse(self.recovered.exists())

    def test_modified_embedded_body_with_unchanged_histogram(self):
        self.assertEqual(self.pack().returncode, 0)
        spec = importlib.util.spec_from_file_location("wav_wrapper", SCRIPT)
        codec = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(codec)
        before = self.wrapped.read_bytes()
        after = bytearray(before)
        channels, fp = codec.wav_profile(before)
        order, _, _ = codec.derive(KEY, fp)
        carriers = codec.pairs(before, channels, order)
        for _ in range(codec.HEADER_BYTES * 8):
            next(carriers)
        i, j = next(carriers)
        after[i], after[j] = after[j], after[i]
        self.assertEqual(Counter(after[i//512*512:i//512*512+512]),
                         Counter(before[i//512*512:i//512*512+512]))
        self.wrapped.write_bytes(after)
        self.assertEqual(self.cli("unpack", self.wrapped, self.recovered).returncode, 2)
        self.assertFalse(self.recovered.exists())

    def test_no_overwrite_fresh_randomness_and_format_rejection(self):
        self.assertEqual(self.pack().returncode, 0)
        first = self.wrapped.read_bytes()
        self.assertEqual(self.pack().returncode, 1)
        self.assertEqual(self.wrapped.read_bytes(), first)
        self.wrapped.unlink()
        self.assertEqual(self.pack().returncode, 0)
        self.assertNotEqual(self.wrapped.read_bytes(), first)
        self.wrapped.unlink()
        self.rxc.write_bytes(b"not a RandomX-Cifra envelope")
        self.assertEqual(self.pack().returncode, 1)
        self.assertFalse(self.wrapped.exists())

    def test_insufficient_capacity_rejects(self):
        result = self.pack(empty=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("capacidade", result.stderr.decode())
        self.assertFalse(self.wrapped.exists())

    def test_malformed_wav_and_short_secret(self):
        self.original.write_bytes(b"RIFF" + bytes(44))
        result = self.cli("pack", self.rxc, self.wrapped, "--cover", self.original)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.wrapped.exists())
        self.original.write_bytes(cover(1))
        result = self.cli("pack", self.rxc, self.wrapped, "--cover", self.original,
                          key=KEY[:10])
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.wrapped.exists())


if __name__ == "__main__":
    unittest.main()
