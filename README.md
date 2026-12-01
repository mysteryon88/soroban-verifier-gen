# Soroban Groth16 Verifier Generator

[![dependency status](https://deps.rs/repo/github/mysteryon88/soroban-verifier-gen/status.svg)](https://deps.rs/repo/github/mysteryon88/soroban-verifier-gen)

**Soroban Groth16 Verifier Generator** is a CLI tool and Rust library for generating **Groth16** Soroban smart contracts.

It supports **BN254** and **BLS12-381** verification artifacts from **snarkjs**, **Gnark**, **SP1**, and **Arkworks**. Supported inputs include JSON, native Gnark binary files, SP1 Groth16 wrapper proofs, Arkworks JSON/hex files, and compact Arkworks bundles. The curve and input format are auto-detected.

By default, when proof data is supplied, the tool verifies it locally and generates Rust tests with the contract. `--skip-local-verify` skips the CLI check after loading. Format auto-detection for some Arkworks and Gnark artifacts can still verify proofs while loading. VK-only generation is also supported.

## Installation

```bash
cargo install soroban-verifier-gen

# Help
soroban-verifier-gen --help
```

## Import as a library

```bash
cargo add soroban-verifier-gen-core
```

```rust
use soroban_verifier_gen_core::{
    generate_verifier_contract_to_dir, Curve, GenerateOptions,
};
```

Most users only need the CLI. Use the core crate when embedding verifier generation into another Rust tool.

## Usage CLI

```sh
# From snarkjs-compatible verification_key.json:
soroban-verifier-gen --vk ./verification_key.json --out ./generated/verifier

# Include proof data for local verification and generated Rust tests:
soroban-verifier-gen --vk ./verification_key.json --proof ./proof.json --public ./public.json --out ./generated/verifier

# From native Gnark JSON or binary artifacts:
soroban-verifier-gen --vk ./verification_key_gnark.json --proof ./proof_gnark.json --public ./public.json --out ./generated/gnark_verifier
soroban-verifier-gen --vk ./verification_key.bin --proof ./proof.bin --public ./public.json --out ./generated/gnark_verifier

# From an SP1 Groth16 wrapper proof:
soroban-verifier-gen --vk ./groth16_vk.bin --proof ./sp1_proof.bin --out ./generated/sp1_verifier

# From a compact Arkworks bundle:
soroban-verifier-gen --bundle ./groth16_artifacts.json --out ./generated/arkworks_verifier

# Customize the generated contract:
soroban-verifier-gen --vk ./verification_key.json --out ./generated/verifier --crate-name verifier --contract-name Groth16Verifier

# Generate a contract for Soroban SDK 26 instead of SDK 27:
soroban-verifier-gen --vk ./verification_key.json --out ./generated/verifier --soroban-sdk-version v26
```

`--out` defaults to `verifier`, `--crate-name` defaults to `verifier`, `--contract-name` defaults to `Groth16Verifier`, and `--soroban-sdk-version` defaults to `v27`.

## Security

Generated contracts expose `verify_proof` and `vk_fingerprint` and are stateless. `verify_proof` checks only whether a Groth16 proof is valid for the embedded verification key and supplied public inputs; it does not authorize an application action or prevent replay. Treat only `Ok(true)` as success.

For authorization, bind a domain separator, current contract address, network, operation, canonical nullifier, and expected VK or circuit identity into the circuit's public inputs. Recompute those inputs on-chain from trusted application context instead of forwarding caller-selected values. Persist replay state, reject used nullifiers, and record a nullifier only after successful verification. See the [stateful gatekeeper example](./examples/stateful-gatekeeper/).

`verify_proof` rejects non-canonical scalar encodings in its `Vec<BytesN<32>>` inputs. This prevents field-element aliases, but it does not bind application meaning or provide replay protection.

The manifest's `vk_sha256` and contract's `vk_fingerprint` identify the embedded verification key and support integrity checks only when compared with an independently trusted expected value. They do not authenticate artifact provenance, independently identify the intended circuit, or prove that a trusted setup was honest. Treat the source artifacts, setup and provenance, and generated contract as security-critical; authenticate and review them before deployment. VK-only generation and `--skip-local-verify` do not establish proof correctness, circuit intent, or artifact authenticity.

## License

MIT.

## References

- [Soroban smart contract documentation](https://developers.stellar.org/docs/build/smart-contracts)
- [Examples](./examples/)
- [gnark-to-snarkjs](https://github.com/mysteryon88/gnark-to-snarkjs)
- [ark-snarkjs](https://github.com/mysteryon88/ark-snarkjs)
- [Circom](https://docs.circom.io/)
- [Noname](https://github.com/zksecurity/noname)
- [Gnark](https://github.com/Consensys/gnark)
- [SP1](https://github.com/succinctlabs/sp1)
- [Arkworks](https://github.com/arkworks-rs)


## Output directory safety

Generation rejects `..` before creating any parent and refuses filesystem roots, the current directory and its ancestors. Every existing path component must be a real directory, without symlinks or Windows reparse points. Windows output currently requires a local drive path; UNC/device paths are unsupported.

Output is written through retained directory handles into exclusive, private staging (Linux mode `0700`; Windows protected, inheritable owner/SYSTEM DACL). Files are created exclusively. Publication, force backup, rollback and cleanup use native operations relative to retained handles. Linux requires `renameat2(RENAME_NOREPLACE)`; Windows uses a held source handle and `FILE_RENAME_INFORMATION` with `ReplaceIfExists = FALSE`. Existing destinations, including raced empty directories, files and symlinks, are never replaced without force. An unsupported filesystem fails safely instead of falling back to a replacing rename. WSL DrvFS does not provide the required rename operation on the tested host; use a native Linux filesystem such as ext4 or run the Windows generator. Parsing remains available on other platforms, where generation returns `Unsupported`.
Published packages retain the staging permissions (Linux directories `0700` and files `0600`). To build as a separate user, have the operator copy the generated package to a workspace that account owns and can traverse. Grant access only to that copy and keep the original private for regeneration. Destination trust checks still apply to every generated output. Forced replacement also requires reliable read-only identities for the current directory and its ancestors.


Force compares the target and actual backup against held cwd/ancestor directory identities, including alternate path spellings and aliases. It validates the actual directory moved to backup. A failed commit restores it only if the destination is still absent. If a concurrent destination prevents rollback, both it and the backup survive and the error reports the recovery location. Failed transactions retain staging for inspection; paths in errors are the last known locations and can become stale if an ancestor was renamed. Successful cleanup remains handle-relative and refuses unexpected symlinks or uncertain directory identities. Linux checks the entire backup before deleting anything. Cleaning up a nonempty backup requires the openat2 syscall (Linux 5.6 or newer upstream). If preflight fails, the backup remains in staging. A cleanup error after the new output's identity is confirmed reports that the output is installed and gives the last known staging path. A cleanup I/O failure can leave a partial backup.

## Public scalar encodings

Arkworks and compact public inputs use the same grammar in JSON strings and raw scalar files: unprefixed digits are decimal at every length, `0x`/`0X` is a numeric big-endian hexadecimal integer, and `le:` followed by exactly 64 hex characters is one serialized 32-byte little-endian scalar. Bare 64-character hex containing `a-f` remains accepted for legacy byte artifacts; use `le:` for new serialized inputs so digit-only bytes cannot change meaning. Values must still fit the selected curve's scalar field. For an older short bare hexadecimal integer with letters, add the explicit `0x` prefix.

When upgrading from 0.4.x, rewrite existing Arkworks 32-byte little-endian scalar strings with an explicit `le:` prefix. Strip an old `0x` prefix before adding `le:`. This preserves the meaning of digit-only byte strings and of formerly prefixed little-endian values. Short digit-only strings such as `0x10` were previously read as decimal in Arkworks inputs. Write `10` to preserve that value. Use `0x` for numeric hexadecimal values.

The Arkworks MiMC producer writes the explicit `le:` marker in both `groth16_artifacts.json` and `public_input.hex`; VK/proof `.hex` files remain ordinary byte hex. JSON collection and aggregate structural limits are checked before allocating artifact trees, so oversized collections now fail at the JSON boundary.

SP1 wrapper loading rejects an explicitly supplied `--public` file; it never silently substitutes the wrapper statement for that file.

On Linux, each traversed parent must be owned by the effective UID or root and must have no group/other write permission unless sticky. Newly created directories must be effective-UID-owned and private. Untrusted owners and writable nonsticky traversal parents are rejected with `Unsupported`; this can reject WSL DrvFS before publication is attempted. This boundary excludes same-UID and privileged attackers. Parent trust is checked before opening each next component and before every directory creation; an unexpected newly opened object is preserved, without chmod/chown or deletion.
