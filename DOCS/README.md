# KOD8 — Documentation and Implementation Status

This directory contains the project documentation and engineering references for [KOD8](../README.md). The root README is the canonical starting point for installation, current architecture, and security scope.

## Current source of truth

The current application entry point is `../kod8.py`. It dispatches between two separate engines:

| File | Role | Current status |
|---|---|---|
| `../kod8_engine.py` | CL1–CL8 text and small-file transformations | Active in the desktop app; reversible obfuscation, not cryptographic encryption |
| `../kod8_stream.py` | Large-file `.kod8s` streaming container | Active in the desktop app; chunked AES-256-GCM with HKDF-SHA256 |
| `../kod8.py` | Tkinter application and engine routing | Active desktop entry point |

The routing threshold is 64 MiB. The stream engine uses 16 MiB chunks by default.

## Security status

The CL1–CL8 engine is composed of reversible transformations such as repeating XOR streams, fixed byte shifts, modular arithmetic, character escaping, rotation, and reversal. Algorithm-like operation names in that module are labels; they do not implement ML-KEM, Rocca-S, AEGIS, Ascon, or the other named constructions.

The stream engine uses the `cryptography` package's AES-256-GCM and HKDF-SHA256 implementations. However, its root input key material is the hardcoded public seed `86247931`. The per-file salt creates different derived keys but does not provide secrecy when the seed is public. Consequently, the current stream path must not be represented as secure against an attacker with access to the source.

See the [root README](../README.md) for the full security warning and setup instructions.

## Reference documents

- [Node atlas source](kod8_node_atlas.tex) — primitive-level descriptions and historical pipeline notes.
- [Security audit and remediation report (LaTeX)](kod8%20Security%20Audit%20and%20Remediation%20Report.tex).
- [Security audit report (PDF)](kod8%20v3%20Security%20Audit%20and%20Remediation%20Report.pdf).
- [Security audit report (DOCX)](kod8%20v3%20Security%20Audit%20and%20Remediation%20Report.docx).
- [Node atlas (PDF)](kod8_node_atlas.pdf).
- [Current node list](Current.tex).

## Documentation maintenance note

Some passages in the audit and node-atlas files refer to older filenames and architectures (including `kod8_ui.py`, `services/kod8_adapter.py`, and `kod8_unified.py`) that are not present in the current repository tree. Those documents should be reconciled against the current implementation before being used as deployment instructions or as a statement of current runtime behavior.

The repository currently contains no dependency manifest or tracked automated test suite. The supported desktop launch command is:

```bash
python -m pip install cryptography
python kod8.py
```

Tkinter must also be available in the Python installation.
