# Crypto Finder

Finds the cryptographic algorithms in a binary from their constants and tables
(S-boxes, T-tables, round constants, initial values, CRC tables, curve and
group parameters, NTT root tables), ranks each finding as low, medium or high
confidence, and annotates the view: tables are named, typed and tagged, the
functions that use them are tagged, and recognized constants are labelled in
HLIL and pseudo-C, for example `0x5a827999 /* SHA1_K0 */`. The signatures are
generated from the algorithm specifications each time the plugin runs; no
signature database is bundled. A Markdown report, a JSON report in the view
metadata and exports as JSON or as a CycloneDX 1.6 CBOM (cryptography bill of
materials) describe what was found.

All commands are in the `Plugins > Crypto Finder` menu; the settings are under
`Settings > Crypto Finder` (keys `crypto_finder.*`); log messages come from the
`Crypto Finder` logger.

## Features

- **Tables in data.** The file-backed bytes of every readable segment are
  searched (zero fill such as `.bss` is never read), in 1 MiB windows with a
  32-bit key prefilter, so the cost does not grow with the number of
  signatures. Random data, zero runs and erased flash (0xFF runs) scan at
  about the same rate (roughly 30 MiB/s in pure Python on a desktop); long
  arrays of small 16-bit numbers are slower (about 3 MiB/s) because the
  ML-KEM search must count them, and that search has a work cap. Every table is
  searched in both byte orders and in the layouts compilers and libraries use:
  bytes, 16-, 32- and 64-bit words, the four rotations of the AES T-tables,
  doubled (each entry stored twice) and interleaved T-tables, SHA-2 round
  constants with every 16-byte row stored twice (as OpenSSL's x86-64 code
  keeps them), 64-bit constants as pairs of 32-bit words in either order,
  bit-interleaved Keccak
  round constants, and big numbers as byte strings or 32- and 64-bit limbs in
  either order (plus radix-2^51 and radix-2^25.5 limbs for Curve25519). A
  table cut short is reported with its coverage when enough of its start is
  intact (see Limitations); one that still holds a whole table (the first four
  CRC-32 slicing tables, as zlib 1.2 stores them, hold the CRC-32 table) keeps
  the high confidence of that table.
- **File bytes outside the segments.** Headers, sections that are not loaded,
  the file bytes of segments that are not readable, and overlays are searched
  through the Raw view and reported with their file offsets. When the Raw view
  itself is open, its tables are annotated.
- **ML-KEM and ML-DSA.** Their NTT root tables (forward, inverse and, for
  ML-KEM, the base-case roots) are found in plain, signed, Montgomery and
  signed Montgomery form, as 16- or 32-bit elements, also when a vectorized
  build stores them in another order: a window of the table's length that
  holds at least 90% of its roots counts. The first element of a root table
  (`zetas[0]`, which no NTT reads) may hold anything, so the reference code's
  ML-DSA table with a 0 there is found as the canonical ordered table.
- **Constants in code.** Every function is scored on its own from the
  constants in its MLIL, also when they appear negated
  (`sum -= 0x61c88647`), byte-swapped, sign-extended or as the two 32-bit
  halves of a 64-bit constant, and from the amounts of its rotations and
  shifts (ChaCha20 rotates by 16, 12, 8 and 7, Salsa20 by 7, 9, 13 and 18,
  BLAKE2 and the SHA-2 functions have their own sets). Code that references a
  table found in data is reported as using it.
- **Confidence instead of every possible name.** Several constants of one
  algorithm, a complete table or matching rotation amounts are needed for
  medium or high confidence; a single shared constant (the TEA delta is also
  the golden-ratio constant of hash tables) stays low and is only listed in
  the report, and so does a single RSA DigestInfo prefix (one is part of every
  certificate and Authenticode signature; an RSA implementation holds the
  prefixes of several hash functions). When several algorithms share the
  evidence (the first four IV
  words of MD4, MD5, SHA-1 and RIPEMD-160, the SHA-256 and BLAKE2s IV, the
  ChaCha20 and Salsa20 constant), the finding names them together, such as
  `SHA256_BLAKE2S_IV`, until other evidence in the binary confirms one of
  them. The BLAKE-256 constants are the first 16 Blowfish P-array words (both
  are digits of pi): a Blowfish P array counts only whole, and code with only
  those 16 constants is reported as BLAKE-256/Blowfish until the BLAKE
  rotations or the last two P words decide. An algorithm whose evidence is a
  subset of another's in the same function is not reported on its own.
- **Annotations in one undo step.** Tables are named (`AES_TE0`; later copies
  get an address suffix), typed (`uint32_t[0x100]` when the stored byte order
  is the view's, otherwise bytes with a comment naming the stored order),
  tagged and commented, and functions are tagged, all in one undo step; the
  constants of those functions are labelled in the pseudo-code. Existing user
  names and user-typed data are kept, and running the scan again replaces
  the plugin's own comment lines and tags instead of adding more and renames
  a table the plugin named when the evidence now names it differently.
- **Reports and exports.** The report lists the algorithms, tables (with
  layout and coverage), functions and the low-confidence evidence. The JSON
  report is also stored in the view metadata. The CBOM records each
  algorithm's primitive, crypto functions, parameter set and curve where the
  evidence fixes them, the object identifier of hash functions (for SHA-2
  only when the parameter set is fixed, and the component is then named
  after it, such as SHA-384), `nistQuantumSecurityLevel` 0 for elliptic
  curves, Diffie-Hellman and RSA, and the evidence locations. Each export
  gets its own serial number. An algorithm lists at most 64 locations
  (tables, including file offsets, first, then functions); the JSON report
  gives `locations_total` and `locations_truncated`, the CBOM the property
  `crypto-finder:locationsTruncated` with the number left out, and the log
  says when this happened.

Families:

| Kind | Algorithms |
|---|---|
| Hash functions | MD4, MD5, SHA-1, RIPEMD-160, SHA-224/SHA-256, SHA-384/SHA-512 (also SHA-512/224 and SHA-512/256), SHA-3/Keccak, BLAKE2s, BLAKE2b, BLAKE-256, Whirlpool |
| Block ciphers | AES, DES/3DES (also the combined SP tables), Blowfish, Twofish (q0, q1), Camellia (Sigma), TEA, XTEA, XXTEA, RC5, RC6 |
| Stream ciphers | ChaCha20, Salsa20 |
| Public key | NIST P-256 and P-384, secp256k1, X25519/Ed25519, Diffie-Hellman MODP groups (768 to 8192 bits), RSA PKCS#1 v1.5 DigestInfo |
| Post-quantum | ML-KEM (FIPS 203), ML-DSA (FIPS 204) |
| Checksums and generators (not in the CBOM) | CRC-16 (ARC, CCITT, KERMIT), CRC-32, CRC-32/BZIP2, CRC-32C, CRC-64 (XZ, ECMA-182), MT19937, MT19937-64 |

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`) once it
is listed there, or copy (or clone) this repository into the Binary Ninja
user plugin directory (`Plugins > Open Plugin Folder...`) and restart Binary
Ninja. It needs Binary Ninja build 10601 or later with Python 3 and no other
packages.

## Usage

| Command | What it does |
|---|---|
| Plugins > Crypto Finder > Scan and Annotate | Finds the algorithms, then names, types, tags and comments the tables, tags the functions, labels their constants and stores the JSON report in the view metadata. |
| Plugins > Crypto Finder > Show Report (No Changes) | Shows the report without changing the view. |
| Plugins > Crypto Finder > Export JSON Report... | Asks for a file name and writes the JSON report there. |
| Plugins > Crypto Finder > Export CycloneDX CBOM... | Asks for a file name and writes a CycloneDX 1.6 CBOM there. |
| Plugins > Crypto Finder > Remove Annotations | Removes the names, types, tags, comment lines and constant labels the plugin added (asks first). |

Notes:

- Every command runs as a background task; cancel it in the status bar. The
  names, types, tags and comments of Scan and Annotate are a single undo
  step, and cancelling while they are applied undoes them. The constant
  labels are not part of Binary Ninja's undo history: after an Undo or Redo
  they follow the stored state the next time a Crypto Finder command runs
  (or the database is opened), and Remove Annotations clears them.
- Scan and Annotate always scans. Show Report and the two exports reuse the
  analysis of the session while the segments, the scan settings, the number
  of functions and the analysis state are unchanged. A scan that runs while
  auto-analysis is still running notes in the report that functions found
  later were not scored.
- Every scan has work caps (4096 tables per run and 256 copies of one table,
  1024 ML-KEM and ML-DSA tables and a cap on the work of that search, 2 GiB
  of bytes; per function 200,000 MLIL instructions, 4096 constants and 256
  rotation and shift amounts; 256 code references per table) and so does
  annotating (20,000 tables, 20,000 functions, 200,000 constant labels and
  10,000 tags per run, and at most 256 functions re-rendered so that their
  changed labels show at once; the others show them after their next
  analysis). A scan cap that is reached is listed under "Skipped and limits"
  in the report and an annotation cap under "Changes"; when a table cap is
  reached, a complete copy of a table still replaces a truncated one.
- Without a user interface (headless scripts) the report goes to the log and
  no message boxes are shown.
- Remove Annotations removes a name or a type only where it is still the one
  the plugin set; tags of the `Crypto Finder` tag type and comment lines that
  start with `[crypto-finder]` are always removed.
- The constant labels are stored with the database and come back when it is
  opened again; after a rebase they move with the image base.

### Scripting

Scan and Annotate stores its state in the view metadata under
`crypto_finder.state` (`format` is `crypto-finder-state` and `version` is `1`;
treat anything else as absent). Its `report` entry is the JSON report, with
addresses as `"0x..."` strings:

```python
report = bv.query_metadata("crypto_finder.state")["report"]
[(a["name"], a["confidence"]) for a in report["algorithms"]]
```

The scanner in `crypto_finder.core` works without Binary Ninja, for example on
a file:

```python
from crypto_finder.core.catalog import build_catalog
from crypto_finder.core.scan import scan_bytes

catalog = build_catalog()
result = scan_bytes(open("firmware.bin", "rb").read(), catalog)
for hit in result.hits:
    pattern = catalog.patterns[hit.pid]
    print(hex(hit.address), pattern.name, pattern.layout, hit.complete)
for hit in result.pqc:
    print(hex(hit.address), hit.name, hit.coverage)
```

## Settings

| Setting | Title | Default | Meaning |
|---|---|---|---|
| `crypto_finder.scanData` | Scan data for tables | true | Search the file-backed bytes of every segment for tables. |
| `crypto_finder.scanUnmapped` | Scan unmapped file bytes | true | Also search the file bytes outside every readable segment through the Raw view. |
| `crypto_finder.scanCode` | Scan function constants | true | Score every function from its MLIL constants and rotation and shift amounts. |
| `crypto_finder.scanPqc` | Find ML-KEM and ML-DSA tables | true | Search for the ML-KEM and ML-DSA NTT root tables, also reordered ones. |
| `crypto_finder.minConfidence` | Minimum confidence to annotate | medium | `low`, `medium` or `high`; evidence below it is only listed in the report and left out of the CBOM. |
| `crypto_finder.maxFunctions` | Most functions to scan | 0 | Score at most this many functions (0 scores every function). |
| `crypto_finder.renderConstants` | Label constants in pseudo-code | true | Show recognized constants with their names in HLIL and pseudo-C. |
| `crypto_finder.showReport` | Show report | true | Show the report after Scan and Annotate. |

Invalid values (an unknown confidence, a negative number) are replaced by the
default and reported once in the log.

## Limitations

- Only algorithms with distinctive constants or tables are found. RC4, custom
  XOR schemes and other code without constants are left to rule-based tools
  such as capa, and the plugin decrypts nothing.
- Code that uses the AES-NI or ARMv8 cryptography instructions instead of
  tables is not detected.
- Constants that code builds from 16-bit pieces (AArch64 `movz`/`movk`, MIPS
  `lui`/`ori`, PowerPC `lis`/`ori`) are found only when MLIL shows the folded
  value, and constants kept in literal pools only when MLIL shows them as
  constants.
- A table is found when enough of its start is intact: the whole table if it
  is shorter than 64 bytes, else at least its first 64 bytes, and more where
  a shorter table is a prefix of it (a truncated CRC-32 slicing-by-8 set needs
  the whole first CRC-32 table plus 64 bytes) or where two tables share their
  first bytes. Big numbers (curve parameters, MODP primes), the Blowfish P
  array and the exact ML-KEM and ML-DSA tables count only whole. Byte tables
  stored widened to 16- or 32-bit integers are not searched.
- Constants are labelled only where HLIL types them as 4- or 8-byte integers
  or typedefs of them (such as `DWORD` or `ULONG` from a type library);
  constants typed as pointers, enumerations or smaller integers keep their
  plain form.
- Scoring functions reads every MLIL instruction of every function in
  Python; for binaries with very many functions, `crypto_finder.maxFunctions`
  bounds that work.
- The 4/5 constant of Ed25519 (the base point's y coordinate) is searched only
  in its radix-limb forms; as a plain 32-byte number it has too few distinct
  bytes to search for reliably.
- The ML-KEM and ML-DSA search assumes element-aligned tables; roots
  interleaved with other values are not counted.
- DES combined S-box and permutation (SP) tables are found when all eight
  are stored one after another in order, in the standard bit order or
  rotated by one bit (Outerbridge's d3des and the libraries derived from it,
  such as mbedTLS and libtomcrypt); a single SP table on its own and other
  layouts (OpenSSL's `DES_SPtrans`, which uses a different input bit order)
  are not. The Camellia S-boxes, the signed limb forms of ref10 Curve25519
  code and the RFC 7919 groups are not covered.
- The ML-KEM and ML-DSA parameter sets (512, 768, 1024; 44, 65, 87) share
  their tables, so only the scheme is reported.
- Tables in file bytes outside the segments are reported with their file
  offsets but annotated only when the Raw view itself is scanned.
- A CBOM entry is evidence that an algorithm's constants are present, not
  proof that the program uses the algorithm.

## Prior art

Finding cryptographic algorithms through their constants is a long-established technique, and this plugin owes its approach to the tools below. Many thanks to their authors.

- [cryptoscan](https://github.com/Rami114/cryptoscan) by Ben Pottier (Rami114; MIT license) is the crypto constant scanner for Binary Ninja that is listed in the Extension Manager, and Vector 35's [Plugin Idea Wish List](https://github.com/Vector35/binaryninja-api/discussions/626) names it as the initial implementation of its "Crypto Finder" item. It scans data and MLIL constants in a background task and reports its findings with tags and a Markdown report.
- [FindCrypt and FindCrypt2](https://hex-rays.com/blog/findcrypt2) by Ilfak Guilfanov (Hex-Rays; distributed by Hex-Rays as a free download) brought crypto constant scanning to IDA. [findcrypt-yara](https://github.com/polymorf/findcrypt-yara) by David Berard (polymorf; BSD 3-Clause license), [FindCrypt3](https://github.com/HongThatCong/FindCrypt3) by HongThatCong (MIT license), [yara4ida](https://github.com/kweatherman/yara4ida) by Kevin Weatherman (MIT license for its plugin code, with bundled parts under their own licenses) and [CryptoLens](https://github.com/ShadowStrike-Labs/CryptoLens) by ShadowStrike Labs (MIT license) continue that work for IDA, and [signsrch](https://aluigi.altervista.org/mytoolz.htm) by Luigi Auriemma (GNU GPL), with its IDA ports [IDA_Signsrch](https://github.com/nihilus/IDA_Signsrch) by nihilus and [IDASignsrch](https://github.com/L4ys/IDASignsrch) by L4ys (both GNU GPL v3), searches binaries for a large signature set. [Mnemocrypt](https://github.com/theneonai/mnemocrypt) by Pacteau, Vitale, Balzarotti and Aonzo (EURECOM; BSD 3-Clause license; paper at NDSS BAR 2025) detects cryptographic functions in x86 executables with a machine-learning classifier, as an IDA Pro plugin.
- [GhidraFindcrypt](https://github.com/antoniovazquezblanco/GhidraFindcrypt) by Antonio Vazquez Blanco (GNU GPL v3), [ghidra-findcrypt](https://github.com/TorgoTorgo/ghidra-findcrypt) by TorgoTorgo (GNU GPL v3), [FindCrypt-Ghidra](https://github.com/d3v1l401/FindCrypt-Ghidra) by d3v1l401 (GNU GPL v3) and [py-findcrypt-ghidra](https://github.com/AllsafeCyberSecurity/py-findcrypt-ghidra) by Allsafe Cyber Security (Apache-2.0 license) do this for Ghidra.
- [capa](https://github.com/mandiant/capa) by Mandiant FLARE (Apache-2.0 license), with [capa explorer for Binary Ninja](https://github.com/xusheng6/capa-explorer-binja) by xusheng6 (Apache-2.0 license), detects cryptographic capabilities with rules. [BinYars](https://github.com/xorhex/BinYars) by xorhex (MIT license), [binaryninja-yara](https://github.com/starfleetcadet75/binaryninja-yara) by starfleetcadet75 (MIT license) and [binja-yara](https://github.com/trib0r3/binja-yara) by trib0r3 (MIT license) run YARA rules, crypto rule sets included, inside Binary Ninja.
- [Kestrel](https://github.com/mshaheerjunaid/Kestrel) by Muhammad Shaheer Bin Junaid (MIT license) and his paper [Static Detection of Post-Quantum Cryptographic Algorithms in Stripped Binaries for Digital Forensic Examination and Migration Assurance](https://arxiv.org/abs/2608.25122) showed that ML-KEM and ML-DSA can be found through the NTT root tables they must store, in plain and Montgomery form, scored as multiset windows. The ML-KEM and ML-DSA search in this plugin follows that idea.
- [Crypto Finder](https://github.com/scanoss/crypto-finder) by SCANOSS (GNU GPL v2 license) shares this plugin's name: it finds the cryptography a codebase and its dependencies use, from source code, and writes a findings report or a CycloneDX CBOM.
- [binary-deadline-cbom](https://github.com/PQBlocks/binary-deadline-cbom) by PQBlocks (Apache-2.0 license), [Ianus](https://github.com/Nagi77s/Ianus) by Nagi77s (GNU AGPL v3) and [pqscan](https://github.com/HarenaFiantso/pqscan) by HarenaFiantso (Apache-2.0 license) build crypto inventories from binaries outside a disassembler, and [CBOMkit](https://github.com/cbomkit/cbomkit) by the CBOMkit project (Apache-2.0 license) does so for source code and containers. The CBOM format is [OWASP CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/).
- The [armv5_binaryninja](https://github.com/ChrisKader/armv5_binaryninja) architecture plugin by ChrisKader (no license file) includes a crypto constant detector for Binary Ninja (`crypto_detector.cpp`).
- The wish-list item also points to [Codetective](https://github.com/blackthorne/Codetective) by blackthorne (no license file).

Crypto Finder generates its signatures from the algorithm specifications each time it runs, scores every function on its own, ranks constants that several algorithms share by confidence, names and types the tables it finds, labels constants in the decompiled code, also searches the file bytes outside the mapped segments, and exports a JSON report and a CycloneDX 1.6 CBOM. No code from these projects is used, and no signature data either; this implementation follows the public specifications of each algorithm (FIPS 46-3, 180-4, 186-5, 197, 202, 203 and 204, NIST SP 800-186, SEC 2, RFC 1320, 1321, 2040, 2409, 3526, 3713, 3720, 7693, 7748, 8017, 8032 and 8439, ECMA-182, ISO/IEC 10118-3, ISO 3309 and ITU-T V.42 for CRC-32, ITU-T V.41 and X.25 for CRC-16, Schneier's Blowfish paper, the Twofish paper by Schneier, Kelsey, Whiting, Wagner, Hall and Ferguson, the Salsa20 specification by Bernstein, the TEA paper and the XTEA and XXTEA reports by Wheeler and Needham, the RC6 paper by Rivest, Robshaw, Sidney and Yin, the Whirlpool paper by Barreto and Rijmen, the BLAKE SHA-3 proposal by Aumasson, Henzen, Meier and Phan, and the Mersenne Twister paper by Matsumoto and Nishimura) and the public CycloneDX 1.6 documentation. The CRC parameter names (ARC, KERMIT, XZ) and the check values the tests use are those of Greg Cook's [Catalogue of parametrised CRC algorithms](https://reveng.sourceforge.io/crc-catalogue/). This plugin is not affiliated with or endorsed by any of these projects, their authors, Hex-Rays, Mandiant, SCANOSS, Vector 35 or OWASP.

## Development

The core in `crypto_finder/core/` uses only the Python standard library. The
tests replace Binary Ninja with a stub of its Python API
(`tests/fake_binaryninja`), so no Binary Ninja installation is needed. CI runs
exactly this on Python 3.10 to 3.13 (Linux and Windows):

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The last command fails when the line and branch coverage of the core drops
below 90%. Every fixture is generated by the tests: `tests/synth.py` builds
images with the generated tables (and decoys, truncated and reordered copies)
and fake functions with given constants, and `tests/refimpl.py` holds
reference implementations, written from the specifications, that the
known-answer tests in `tests/test_core_kat.py` run on the generated tables
(each table must reproduce `hashlib`, `zlib` or a published test vector).
Tests that depend on the machine are skipped unless an environment variable
turns them on:

| Variable | Effect |
|---|---|
| `CRYPTO_FINDER_SAMPLES` | A directory: scans every file below it and checks every hit against its pattern. |
| `CRYPTO_FINDER_PERF` | Any non-empty value (such as `1`): turns on the CPU-time budgets of the catalog, fuzz, gap, inventory, perf, pqc and scan tests, and a wall-clock check of a throughput of at least 8 MiB/s on 64 MiB of mixed data. |
| `BN_PYTHON_API` | Binary Ninja's `python` directory: the API conformance test compares the stub with its sources (the usual install locations are tried without it). |

## License

Third-party material and credits, with thanks:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license), copied
  unmodified as its header invites; its notice is in `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and contains no code
  of Binary Ninja, but it repeats names, signatures and enumeration values of the Binary
  Ninja Python API ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api),
  MIT license, Copyright (c) 2015-2026 Vector 35 Inc); its notice is in
  `tests/fake_binaryninja/PROVENANCE.md`.
- No third-party data is included. The signatures are computed from the algorithm
  definitions; the few tables no formula produces (the DES S-boxes and permutations, the
  BLAKE2 message schedule, the Twofish and Whirlpool mini-boxes, the curve parameters, the
  MODP offsets and the object identifiers) are transcribed from the public standards in
  `crypto_finder/core/spec.py`, each with the section it comes from.

MIT, see [LICENSE](LICENSE).
