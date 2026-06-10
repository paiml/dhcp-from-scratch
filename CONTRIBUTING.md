# Contributing

This repository contains **DHCP from Scratch**, a single PAIML course that teaches how a host gets an address — the DORA exchange, leases, the BOOTP wire format and options TLV — and builds the contract-governed Rust crate `dhcpwire` as its capstone artifact.

## Repository Structure

- `outline.md` — Week-by-week course outline (4 weeks, lessons, video/reading map)
- `labs.md` — Runnable labs: `tcpdump`/`dhclient`/`nmcli` capture, byte inspection, and the `dhcpwire` build track
- `capstone.md` — Capstone brief (`## Deliverables`, `## Evaluation Criteria`, `## Share Your Work`)
- `coursera-assets/` — Key terms, reflections, role plays, course page, and banner SVGs
- `slides/` — Title-slide SVG animations (`N.N-title.svg` plus per-frame SVGs)
- `dhcpwire/` — The capstone Rust crate (BOOTP codec, options TLV, builders, typed accessors)
- `contracts/` — Provable contracts: `dhcpwire-v1.yaml` and `dhcpwire-binding.yaml` (`pv`-valid)
- `assets/` — `hero.svg` and other shared visual source
- `Makefile`, `.github/workflows/ci.yml`, `.githooks/` — Tooling and CI
- `LICENSE` — MIT

## Authorization Rule for Capture-Related Contributions

Any lab, fixture, or example that involves observing DHCP traffic must observe **your own host's** exchange only. This is non-negotiable:

- Capture with `tcpdump` (or Wireshark) on a machine and network you control.
- Never run a rogue DHCP server, answer `DISCOVER`s, or hand out addresses on a network you do not own — that disrupts every other host on the link.
- Never flood `DISCOVER`s or otherwise generate DHCP traffic on a shared network.
- The `dhcpwire` crate builds and parses byte buffers **offline**; it transmits nothing, and contributions must keep it that way.
- Any captured-OFFER fixture you add must be **MAC-anonymized** and documented so the totality and real-parse tests stay reproducible offline.

If a contribution cannot be exercised without sending packets onto a network you do not control, it is out of scope.

## Check-In Policy

Commit **source only**. Rendered media is regenerated, never committed.

- **Commit:** `.svg`, `.md`, and `.lua` source files.
- **Do not commit:** rendered `.png`, `.jpg`, `.gif`, `.webp`, `.mp4`, `.mov`, `.webm`, or other generated previews — these are produced from the SVG/Lua sources and are ignored via `.gitignore`.

The SVG animations in `slides/` and the banners in `coursera-assets/` are the source of record; their rendered previews are build artifacts.

## Development Workflow

### Run all checks before committing

```bash
make check
```

This runs the full gate: `make lint` (markdown tab detection), `make lint-contracts` (`pv validate` on `contracts/*-v*.yaml`), `make comply` (PMAT quality gate), `make rust` (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test` on the `dhcpwire` crate), and `make validate` (structural checks on the outline, capstone, assets, and README).

### Pre-commit hooks

Point git at the bundled hook so `make check` runs automatically before every commit:

```bash
git config core.hooksPath .githooks
```

The `.githooks/pre-commit` hook runs `make check` and aborts the commit on any failure.

### Available targets

```bash
make help            # Show all targets
make lint            # Markdown lint (no tabs)
make lint-contracts  # Validate provable contracts with pv
make comply          # PMAT quality gate
make rust            # fmt-check + clippy + test the dhcpwire crate
make validate        # Structural checks (outline, capstone, assets, README)
make check           # Full gate: lint + lint-contracts + comply + rust + validate
make clean           # Remove build/tooling artifacts
```

## Regenerating Rendered Previews

Rendered previews are not checked in, so regenerate them locally from the SVG sources when you need to inspect them:

```bash
rmedia svg2png slides/1.1-title.svg
rmedia svg2png assets/hero.svg
```

These outputs are git-ignored. Edit the `.svg` (or the `.lua` that emits it), regenerate, and commit only the source.

## Working on the `dhcpwire` Crate

`dhcpwire` is built **contract-first**: its invariants live in `contracts/dhcpwire-v1.yaml` and are wired to functions through `contracts/dhcpwire-binding.yaml`. Change the contract before the code.

1. Edit or extend the contract in `contracts/dhcpwire-v1.yaml`, then validate it: `pv validate contracts/dhcpwire-v1.yaml`.
2. Implement against it in `dhcpwire/src/` (or scaffold stubs with `pv scaffold contracts/dhcpwire-v1.yaml`).
3. Keep the governing properties enforced as `cargo test` cases: BOOTP header round-trip, options-TLV totality and round-trip (bounds-checked, `PAD`/`END` handled, truncated length is an `Err` and never a panic), magic-cookie validation, `build_discover`/`parse` round-trip, and the real-OFFER parse.
4. Run `make rust` (and `make check` before committing).

## Adding or Editing the Capstone

1. Edit `capstone.md`.
2. Ensure all three required sections are present: `## Deliverables`, `## Evaluation Criteria`, and `## Share Your Work`.
3. Run `make check` to validate structure and links.
4. Commit and push.

## References

- RFC 2131 — Dynamic Host Configuration Protocol: <https://www.rfc-editor.org/rfc/rfc2131>
- RFC 2132 — DHCP Options and BOOTP Vendor Extensions: <https://www.rfc-editor.org/rfc/rfc2132>
- RFC 951 — Bootstrap Protocol (BOOTP): <https://www.rfc-editor.org/rfc/rfc951>
- `dhclient(8)`: <https://manpages.debian.org/dhclient.8>
- `nmcli(1)`: <https://networkmanager.dev/docs/api/latest/nmcli.html>
