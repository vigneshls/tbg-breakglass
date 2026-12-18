# TBG v1.1.0 | Signed emergency access

The v1.0.0 symbolic models cover the original study only.
The remaining historical README below describes that original workflow.

The signed workflow in enhanced/scheme.py has a different API. See compare.Lab for
Policy setup, pinned keys, TrusteeAgent construction and break_glass. The fixture
holds all signing keys locally. It simulates approval and cannot establish human
consent. Missing consistency evidence between different sizes yields an
inconclusive comparison. The original tbg directory remains unchanged for comparison.

In a disposable copy with Python 3.12.16 on Linux, run

    python -m pip install -r requirements-extension.txt
    python test_revision.py
    python summarize_extension.py

The summary command regenerates extension/paired_summary.csv using archived runs.
To collect new timings in that copy, use Bash

    mv extension archived
    mkdir extension
    for i in {1..10}; do python compare.py "$i" || exit 1; done
    python summarize_extension.py

New timings will vary. See REPRODUCE.md for the original study dependencies.

---

# TBG: Post-Quantum Transparent Break-Glass for Electronic Medical Records

Reference implementation, benchmark harness, raw measurements and ProVerif model for the manuscript
"Post-Quantum Threshold Cryptography for Auditable Emergency Access to Electronic Medical Records"
by L. S. Vignesh¹* and Karthick.R².

¹ Department of Computer Science and Engineering, Nadar Saraswathi College of Engineering and Technology, Theni, Tamil Nadu, India

² Professor, Department of Computer Science and Engineering, K.L.N. College of Engineering, Sivagangai, Tamil Nadu, India

\* Corresponding author

TBG splits each record key among n trustee agents (any t can restore it). An agent releases its
share only after verifying that the emergency request is included in an RFC 9162 Merkle log,
that the log is consistent with its last view, that the request is fresh, and that the approval callback returns true. The default callback accepts automatically. Primitives: ML-KEM-768, ML-DSA-65 (NIST FIPS 203/204), AES-256-GCM, HKDF-SHA-256,
SHA-256, Shamir sharing over GF(2^8).

This is research code for measurement and verification. It is not a production system and has
not been audited.

## Repository layout
```
tbg/          scheme.py (Protect, BreakGlass, audit, rotation), merkle.py, shamir.py,
              backend.py (liboqs / pure-Python / classical), baselines.py (single escrow)
tests/        11 functional and negative tests
bench/        run_all.py (experiments E1-E8), summarize.py (statistics, bootstrap CIs)
proverif/     symbolic model (2,3) + three mutants; proverif_results_v2.05.txt is the incomplete original capture. See reported_results_ESM2.txt for transcribed verdicts.
results/
  paper_liboqs_2026-10-26/          runs reported in the paper (article tables and ESM 3)
  supplementary_purepython_2026-10-24/  pure-Python backend runs (supplementary only)
```
Each run folder holds env.json (machine, OS, library versions, arguments), timings.csv and
sizes.csv (raw measurements), functional.json (security test outcomes) and summary.csv
(computed by bench/summarize.py from timings.csv).

## Reproducing
Python 3.11+.
```
pip install -r requirements.txt
python -m pytest -q                         # 11 tests must pass
python -m bench.run_all --backend pq-oqs    # needs liboqs, see below
python -m bench.run_all --backend classical
python -m bench.summarize results/<run-folder>
```
Without liboqs, `--backend pq` falls back to pure-Python ML-KEM/ML-DSA (correct but slow;
not comparable with the C-based classical backend).

### liboqs on Windows (as used for the paper)
Visual Studio Build Tools (Desktop development with C++), Git, then in the
x64 developer prompt:
```
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs\build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=C:\oqs-install
cmake --build liboqs\build
cmake --install liboqs\build
setx OQS_INSTALL_PATH C:\oqs-install
pip install liboqs-python==0.16.0.1
```
### liboqs on Linux
```
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=$HOME/_oqs
ninja -C liboqs/build install && export OQS_INSTALL_PATH=$HOME/_oqs
pip install liboqs-python==0.16.0.1
```

### ProVerif
```
proverif proverif/tbg_threshold.pv
proverif proverif/mutant_M1_two_corrupt.pv
proverif proverif/mutant_M2_no_rid_check.pv
proverif proverif/mutant_M3_signing_key_leak.pv
```
Expected outcomes are listed in proverif/README.md.

## What the measurements include
Single process, no network: latencies are cryptographic and protocol-processing costs, including
Python-wrapper overhead. Network delay and human approval time are not measured. The escrow
baseline is a software emulation, not an HSM.

## Citation
Original release DOI https://doi.org/10.5281/zenodo.23683032

## Licence
MIT (see LICENSE). Third-party libraries keep their own licences.
