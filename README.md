# KOD8 — Multi-Stage Encoding and Encryption Workbench

KOD8 is an experimental Python desktop application for exploring reversible transformation pipelines and file encryption workflows. The project has evolved through several designs; the current repository contains **two distinct processing paths** with materially different security properties.

> [!CAUTION]
> **Do not use the current KOD8 implementation to protect sensitive data.** The small-input CL1–CL8 path is reversible obfuscation, not cryptographic encryption. The large-file path uses AES-256-GCM correctly as a primitive, but derives its key from the hardcoded, publicly visible seed `86247931`. A public seed is not a secret: anyone with the source can derive the same key. The current deployment therefore does not provide meaningful confidentiality or authentication against a source-aware attacker.

## Current implementation

The desktop application is launched from `kod8.py`. It imports the two processing modules below.

| Component | Input path | What it does | Security status |
|---|---|---|---|
| `kod8_engine.py` | Text and files up to 64 MiB | CL1–CL8 reversible transformations, selected by input type or explicitly supplied strategy | Obfuscation only; no authenticated encryption |
| `kod8_stream.py` | Files over 64 MiB and recognized `.kod8s` containers | Chunked AES-256-GCM with HKDF-SHA256-derived per-file keys | Genuine AEAD implementation, but compromised by a public fixed root seed |
| `kod8.py` | Desktop UI and routing | Tkinter interface, input/file handling, progress display, and dispatch to the appropriate engine | Application layer; not a separate cipher |

The large-file threshold is **64 MiB**. The stream format uses a default chunk size of **16 MiB**.

## Architecture

### 1. CL1–CL8: text and small-file pipeline

`kod8_engine.py` defines eight strategy lists:

| Strategy | Intended input class |
|---|---|
| CL1 | ASCII/plain text |
| CL2 | Numeric strings |
| CL3 | Document files |
| CL4 | Image data |
| CL5 | Video data |
| CL6 | Fallback engine 1 |
| CL7 | Fallback engine 2 |
| CL8 | Turkish special characters |

For encryption, the strategy can be selected from the input characteristics: Turkish characters route to CL8, ASCII numeric strings route to CL2, and other text defaults to CL1. Decryption requires the correct `list_id`; the ciphertext itself does not reliably identify the strategy.

The operations are reversible transformations such as hash-derived repeating XOR streams, fixed byte shifts, modular multiplication, character escaping, string rotation, and reversal. Some function names resemble real cryptographic algorithms (for example ML-KEM, Rocca-S, AEGIS, and Ascon), but those functions do **not** implement those algorithms. Their names are historical labels, not claims of cryptographic equivalence.

This path has no modern authenticated-encryption layer, no secret key management, and no cryptographic integrity protection. Treat its output as an encoding/obfuscation format only.

### 2. Streaming large-file path: `.kod8s`

Files larger than 64 MiB, and files recognized by the `KD8S` container magic, are routed to `kod8_stream.py` instead of the in-memory CL pipeline.

The stream implementation:

- Uses the `cryptography` package's AES-256-GCM implementation.
- Derives a 256-bit key with HKDF-SHA256.
- Generates a random 16-byte per-file salt and a random 4-byte nonce prefix.
- Encrypts each 16 MiB chunk in a separate GCM invocation.
- Uses a monotonically increasing chunk index in the nonce and authenticated data.
- Authenticates chunk position and the final-chunk marker, and rejects malformed, reordered, truncated, duplicated, extended, or modified streams.
- Reads and writes files incrementally, keeping working memory bounded by the chunk size rather than loading the entire file.

The container header contains the magic value, format version, salt, nonce prefix, and chunk size. Each following frame stores a length followed by ciphertext and its GCM tag.

**Key-management limitation:** the HKDF input key material is the hardcoded value `86247931`, which is present in the source. The random salt gives each file a different derived key, but it does not make a public seed secret. Anyone who knows the format and source can derive the key and decrypt or forge data. The random salt and nonce are useful construction details, but they do not fix this root-key problem.

### 3. Desktop application

`kod8.py` provides the Tkinter interface and dispatches work to the appropriate engine. It supports text entry, file selection, encryption/decryption actions, progress reporting, and the two output formats:

- `.kod8` for the CL1–CL8 text/small-file pipeline.
- `.kod8s` for the streaming large-file container.

The application is not a disk-encryption utility. The current tracked source does not implement BitLocker, LUKS, Windows volume provisioning, or an operating-system disk-encryption workflow.

## Requirements

- Python with Tkinter available.
- The `cryptography` package for the streaming engine.

Install the dependency:

```bash
python -m pip install --upgrade pip
python -m pip install cryptography
```

Tkinter is included with many standard Python distributions. On Linux, it may need to be installed separately through the distribution's package manager.

## Run

Clone the repository:

```bash
git clone https://github.com/9nightss/KOD8_ENC.git
cd KOD8_ENC
```

Launch the desktop application:

```bash
python kod8.py
```

No command-line interface or service API is currently documented as a supported entry point.

## Repository layout

```text
KOD8_ENC/
├── kod8.py                         # Tkinter desktop application
├── kod8_engine.py                  # CL1–CL8 text/small-file transforms
├── kod8_stream.py                  # Chunked AES-256-GCM .kod8s format
├── DOCS/
│   ├── README.md                   # Documentation index and implementation notes
│   ├── Current.tex                 # Historical node list / design notes
│   ├── kod8_node_atlas.tex         # Primitive-level reference
│   ├── kod8 Security Audit and Remediation Report.tex
│   ├── kod8 v3 Security Audit and Remediation Report.pdf
│   ├── kod8 v3 Security Audit and Remediation Report.docx
│   └── kod8_node_atlas.pdf
└── Slide Media/                    # Project presentation assets
```

The audit and node-atlas documents are useful historical engineering references, but some passages refer to earlier filenames and designs that are not present in the current tracked source. Verify every file reference and deployment-status statement against the current Python modules before treating those documents as descriptions of the shipped application.

## Documentation

- [Documentation index](DOCS/README.md)
- [Node atlas source](DOCS/kod8_node_atlas.tex)
- [Security audit and remediation report (LaTeX)](DOCS/kod8%20Security%20Audit%20and%20Remediation%20Report.tex)
- [Security audit report (PDF)](DOCS/kod8%20v3%20Security%20Audit%20and%20Remediation%20Report.pdf)

## Security scope and roadmap considerations

KOD8 is a research and engineering demonstrator, not a hardened encryption product. In particular:

1. Replace the hardcoded root seed with a properly designed key-management and user-key derivation system. A random salt alone is not a substitute for secret key material.
2. Keep the CL1–CL8 transformations explicitly classified as legacy obfuscation unless they are replaced by a standard, reviewed authenticated-encryption design.
3. Define a versioned container and key-rotation strategy before treating `.kod8s` as a long-term storage format.
4. Add automated tests for round trips, wrong keys, malformed headers, truncation, chunk reordering, tampering, empty files, and large-file behavior.
5. Reconcile the historical audit and node-atlas documents with the exact files and paths present in the current repository.

There is no claim here of FIPS validation, ML-KEM implementation, post-quantum protection, or production-grade volume encryption.

---

**Project:** [9nightss/KOD8_ENC](https://github.com/9nightss/KOD8_ENC)  
**Language:** Python  
**Interface:** Tkinter  
**Stage:** Experimental / research demonstrator
