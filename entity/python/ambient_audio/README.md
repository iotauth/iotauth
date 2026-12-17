# Ambient-audio similarity (Sound-Proof-inspired)

Similarity tool for physical-context verification based on
**passive ambient sound**: two endpoints each record their surroundings and
the recordings are compared for time/frequency similarity. It backs the
`AMBIENT_AUDIO` method of the `SHARED_ACOUSTIC_ENVIRONMENT` check: the C entity
(`entity/c/physical/ambient_audio_com`) records on both endpoints, exchanges
the recordings over the session, and runs this tool's `score` subcommand.

This is a **Sound-Proof-inspired** implementation, not an exact reproduction of
the paper (Karapanos et al., *Sound-Proof: Usable Two-Factor Authentication
Based on Ambient Sound*, USENIX Security 2015). Known deviations are listed
below.

It is a **separate mechanism** from the existing acoustic keyed-echo
(`entity/c/physical/ultrasonic_com`), which it does not replace. It does **not** play any
chirp or random sound (no DoubleEcho / Listening-Watch); comparison is on
naturally occurring ambient audio only.

## Install

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # numpy, scipy
```

The tool only reads WAV files and needs no ALSA; the C entity does the
recording with `arecord`.

## Usage

Run from `entity/python/` so the package is importable:

```bash
cd entity/python

# Compare two recordings; write machine-readable outputs
python -m ambient_audio compare local.wav peer.wav --json out.json --csv bands.csv
```

`compare` prints a human summary (per-band max NCC, lag, validity) and,
with `--json`/`--csv`, writes the full result and per-band detail.

The first recording must be this endpoint's own (local) recording and the
second the peer's: the two are not interchangeable (see the band rule below).

## How the score is computed

- **Input**: mono 16-bit PCM WAV at 48 kHz (`--sample-rate`), as the C entity
  records it. A WAV at any other rate is rejected.
- **Preprocessing** (`similarity.py`): DC removal, global power in **dBFS**
  (0 dBFS = full-scale sine), clipping fraction.
- **Band split**: ISO 1/3-octave bands, centers 50 Hz–4 kHz, as 4th-order
  Butterworth **SOS** band filters applied zero-phase (`sosfiltfilt`) identically
  to both signals. Bands above the Nyquist guard are dropped.
- **Per-band normalized cross-correlation**: FFT-based cross-correlation
  normalized by the **full-signal** energy of each band; the maximum absolute
  value within ±`max_lag_ms` (default 150 ms) is the band score. Full-energy
  normalization plus the small lag window prevent a tiny high-lag overlap from
  inflating the score. A band whose energy is below `band_energy_floor` in the
  **local** recording is skipped (flagged). A band the local recording has but
  the peer's lacks scores 0, so a peer cannot narrow the score to the few bands
  it can match (e.g. by sending only a tone at the local mains-hum frequency).
- **Final score** = mean of the per-band maxima over all bands that are not
  skipped.

The score is **not a probability**: 0.13 is not "13% co-located".

## Validity and thresholds

A comparison is `accepted` only if inputs are valid (both long enough, both above
`min_power_dbfs`, at least one usable band) **and** `final_score >
similarity_threshold`.

The defaults are **placeholders pending calibration**:
`similarity_threshold=0.13` (paper reference value only) and
`min_power_dbfs=-55`. The paper's 0.13 / 40 dB are **not** copied as physical
constants for our USB microphone — power here is dBFS and must be calibrated
separately.

## Deviations from Sound-Proof

- Sound-Proof-inspired, not an exact reproduction.
- Butterworth SOS band filters (zero-phase); the paper does not fix a filter
  family/order.
- 50 Hz–4 kHz on a USB microphone; thresholds are placeholders, not the paper's
  0.13 / 40 dB. Power is expressed in dBFS.
- One phone compares in the paper; in our system either endpoint may compare for
  its own action (but two computations over the same pair are **not** two
  independent security checks).

## Tests

```bash
cd entity/python
PYTHONPATH=. .venv/bin/python -m unittest ambient_audio.tests.test_similarity -v
```

Synthetic-audio tests pin the scoring: identical and within-window-shifted
signals score high, uncorrelated signals score low, a peer that sends only the
bands it can match scores low, and silence / too-short / non-mono / other-rate
inputs are rejected.
