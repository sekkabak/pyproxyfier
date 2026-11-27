# Windows Proxifier-lite — Implementation Plan

**Date:** 2026-11-25  
**Design:** [../specs/2026-11-25-windows-pyproxyfier-lite-design.md](../specs/2026-11-25-windows-pyproxyfier-lite-design.md)

High-level sequence for later agents. Phase 1 (scaffold) is done when package layout, docs, example rules, deps, and stub modules exist — **no** WinDivert/TLS/rules engine logic yet.

## Phase 1 — Scaffold (this phase)

- Package layout under `pyproxyfier/`
- Stub modules with docstrings only
- Stub CLI subcommands (`run`, `install-ca`, `uninstall-ca`, `doctor`)
- `config/rules.example.yaml` + `config/rules.yaml`
- Bundled `assets/jquery.min.js`
- `pyproject.toml` / `requirements.txt` (pydivert, cryptography, PyYAML; Python ≥3.11)
- Smoke test + README (Windows-only, admin, WinDivert, CA, offline DoD, non-goals)

## Phase 2 — Rules + process matching

- YAML load/validate against rule schema
- First-match wins
- Process glob matching (`*`, `curl.exe`, etc.)
- Unit tests (no WinDivert)

## Phase 3 — Certs / CA

- Generate and persist local CA under `%LOCALAPPDATA%/pyproxyfier/`
- Per-SNI leaf certs signed by CA
- `install-ca` / `uninstall-ca` for Current User Trusted Root

## Phase 4 — TLS MITM + MOCK HTTP

- Local TLS listener; terminate with SNI leaf
- MOCK serves file bytes + content-type
- BLOCK resets/closes; DIRECT reserved for later stack path
- Testable without WinDivert via direct connect + SNI

## Phase 5 — DNS MITM

- WinDivert UDP/53 (TCP/53 if needed)
- Forge A records for ruled hosts into `240.0.0.0/4`
- Maintain fake-IP ↔ hostname map
- Unmatched DNS reinjected

## Phase 6 — TCP divert + process_info

- Divert fake-IP:port TCP to local MITM
- Conn table: host + PID
- Resolve PID → exe name/path for rule eval

## Phase 7 — CLI `run` / `doctor`

- Wire all components
- Elevation and dependency checks
- Fail-fast messages for non-admin / missing WinDivert / bad rules

## Phase 8 — DoD verification

- Offline curl DoD (byte-identical MOCK body)
- BLOCK path check
- Unit suite green without WinDivert driver
- README verification steps accurate; no upstream-proxy claims

## Parallelism note

After Phase 1, **rules-engine** and **certs** can proceed in parallel (Phases 2–3) against stub modules. DNS/TCP divert and TLS MITM depend on those plus each other for full wiring.
