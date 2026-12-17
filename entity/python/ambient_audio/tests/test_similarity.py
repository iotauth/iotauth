"""Unit tests for the ambient-audio similarity scoring.

Synthetic signals only -- no microphone or hardware. These pin the scoring
behaviour: identical/shifted ambient-like signals score high, uncorrelated
signals score low, silence is rejected, and malformed WAVs are refused. They
also pin the `score` line and exit status the C entity reads.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import wave

import numpy as np

from ambient_audio.similarity import CompareConfig, compare, load_wav

SR = 16000
DUR = 3.0
CFG = CompareConfig(sample_rate=SR)
# entity/python, from which `python -m ambient_audio` resolves the package.
ENTITY_PYTHON_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _write_wav(
    path: str, samples: np.ndarray, sr: int = SR, sampwidth: int = 2, channels: int = 1
) -> None:
    ints = np.clip(samples * 32768.0, -32768, 32767).astype("<i2")
    with wave.open(path, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(sr)
        wf.writeframes(ints.tobytes())


def _ambient(seed: int, n: int) -> np.ndarray:
    """Band-limited colored noise standing in for ambient sound."""
    rng = np.random.default_rng(seed)
    x = rng.standard_normal(n)
    # light low-pass so energy spreads across the 50 Hz-4 kHz bands
    kernel = np.ones(8) / 8.0
    x = np.convolve(x, kernel, mode="same")
    return x / (np.max(np.abs(x)) + 1e-9) * 0.5


class SimilarityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.n = int(DUR * SR)

    def _path(self, name):
        return os.path.join(self.tmp, name)

    def test_identical_signals_score_high(self):
        x = _ambient(1, self.n)
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, x)
        _write_wav(b, x)
        r = compare(a, b, CFG)
        self.assertGreater(r["final_score"], 0.9)
        self.assertTrue(r["accepted"])

    def test_shift_within_lag_window_still_high(self):
        x = _ambient(2, self.n)
        shift = int(0.05 * SR)  # 50 ms, within the 150 ms window
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, x)
        _write_wav(b, np.roll(x, shift))
        r = compare(a, b, CFG)
        self.assertGreater(r["final_score"], 0.7)
        # the recovered lag should be close to the injected shift
        lags = [band["best_lag_samples"] for band in r["bands"] if not band["skipped"]]
        self.assertTrue(any(abs(abs(lag) - shift) < 0.02 * SR for lag in lags))

    def test_uncorrelated_signals_score_low(self):
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, _ambient(3, self.n))
        _write_wav(b, _ambient(999, self.n))
        r = compare(a, b, CFG)
        self.assertLess(r["final_score"], 0.3)
        self.assertFalse(r["accepted"])

    def test_peer_cannot_choose_the_scored_bands(self):
        # A peer elsewhere sends only a tone matching the local mains hum. The
        # bands where the local recording has content and the peer has none must
        # score 0, not be dropped, or the tone's few bands decide the score.
        t = np.arange(self.n) / SR
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, 0.1 * _ambient(6, self.n) + 0.05 * np.sin(2 * np.pi * 60 * t))
        _write_wav(b, 0.3 * np.sin(2 * np.pi * 60 * t + 1.0))
        r = compare(a, b, CompareConfig(sample_rate=SR, similarity_threshold=0.3))
        self.assertLess(r["final_score"], 0.3)
        self.assertFalse(r["accepted"])

    def test_silence_is_rejected(self):
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, np.zeros(self.n))
        _write_wav(b, np.zeros(self.n))
        r = compare(a, b, CFG)
        self.assertFalse(r["validity"]["loud_enough"])
        self.assertFalse(r["inputs_valid"])
        self.assertFalse(r["accepted"])

    def test_too_short_is_rejected(self):
        short = int(1.0 * SR)  # 1 s < min_duration_s 2.5 s
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, _ambient(4, short))
        _write_wav(b, _ambient(4, short))
        r = compare(a, b, CFG)
        self.assertFalse(r["validity"]["long_enough"])
        self.assertFalse(r["inputs_valid"])

    def test_rejects_stereo(self):
        a = self._path("stereo.wav")
        x = _ambient(5, self.n)
        _write_wav(a, np.repeat(x, 2), channels=2)
        with self.assertRaises(ValueError):
            load_wav(a)

    def test_rejects_other_sample_rate(self):
        # The filters and lag window are built for the configured rate, and a
        # header claiming a lower rate would stretch a short clip's duration.
        a, b = self._path("a.wav"), self._path("b.wav")
        _write_wav(a, _ambient(7, self.n))
        _write_wav(b, _ambient(7, self.n), sr=SR // 2)
        with self.assertRaises(ValueError):
            compare(a, b, CFG)


class ScoreLineTest(unittest.TestCase):
    """The `score` line the C entity reads with fscanf("%d %d %d %d %d")."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)

    def _recordings(self, seconds):
        a, b = os.path.join(self.tmp, "a.wav"), os.path.join(self.tmp, "b.wav")
        x = _ambient(8, int(seconds * SR))
        _write_wav(a, x)
        _write_wav(b, x)
        return a, b

    def _score(self, *args):
        # Run as the C entity does: a separate `python -m ambient_audio` process.
        return subprocess.run(
            [sys.executable, "-m", "ambient_audio", "score", *args, "--sample-rate", str(SR)],
            cwd=ENTITY_PYTHON_DIR,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_prints_one_line_of_five_integers(self):
        a, b = self._recordings(DUR)
        run = self._score(a, b, "--threshold", "0.300", "--max-lag-ms", "150")
        self.assertEqual(run.returncode, 0)
        self.assertRegex(run.stdout, r"^\d+ [01] [01] -?\d+ -?\d+\n$")
        score, valid, accepted, a_power, b_power = (int(f) for f in run.stdout.split())
        self.assertGreater(score, 900)
        self.assertEqual((valid, accepted), (1, 1))
        self.assertEqual(a_power, b_power)

    def test_min_duration_flag_applies(self):
        a, b = self._recordings(2.0)  # shorter than the 2.5 s default
        self.assertEqual(self._score(a, b, "--threshold", "0.3").stdout.split()[1:3], ["0", "0"])
        run = self._score(a, b, "--threshold", "0.3", "--min-duration-s", "1.9")
        self.assertEqual(run.stdout.split()[1:3], ["1", "1"])

    def test_errors_print_no_line(self):
        a, _ = self._recordings(DUR)
        missing = self._score(a, os.path.join(self.tmp, "missing.wav"), "--threshold", "0.3")
        self.assertEqual((missing.returncode, missing.stdout), (1, ""))
        no_threshold = self._score(a, a)
        self.assertEqual((no_threshold.returncode, no_threshold.stdout), (2, ""))


if __name__ == "__main__":
    unittest.main()
