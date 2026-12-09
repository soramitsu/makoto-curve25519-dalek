# Edwards25519 arithmetic for Makoto

This [Apache-2.0](LICENSE) Kamotsu library implements Edwards25519 point and scalar operations used by Iroha's Ed25519 signer and verifier. It is compared with Rust `curve25519-dalek` 5.0.0. The Makoto library has no dependencies.

## API

- `basepoint_bytes` returns the compressed point for a little-endian scalar. It uses a fixed 256-round schedule, complete point additions and mask-based selection. `reduce_scalar` and `scalar_mul_add` perform modular scalar arithmetic with fixed loop counts. The generated machine code has not undergone an independent timing audit.
- The variable-time public-input predicate `is_prime_order_key(key)` checks that the bytes canonically encode a
  nonidentity point A with [L]A equal to the identity, where L is the
  prime subgroup order. It decides this without decompressing A or
  multiplying by L: like Iroha's `strict_point::is_strict_encoding`, it
  applies the Divide-and-Pair test of Dai, El Housni, Koshelev and
  Reijnders (eprint 2026/749) to y, which costs four field
  exponentiations. The conformance consumer compares it with [L]A,
  computed independently, on every torsion component of several keys.
- `verify_equation(key, r, s, challenge)` checks the group equation used by
  Dalek's strict single-signature verifier. It requires S below L, rejects
  small-order A and R, and checks that the canonical encoding of
  [S]B − [k]A equals the supplied R. Here B is the basepoint and k is the
  little-endian challenge reduced modulo L. Canonical decoding of R followed
  by projective point equality enforces the byte comparison without inversion.

For plain Ed25519, compute the **full 64-byte SHA-512 digest** of the original
32-byte R, original 32-byte key and message concatenated in that order.
Never accept a caller-supplied digest in place of hashing the signed message.
The equation alone permits some noncanonical and mixed-order public keys.
Iroha single-signature admission requires both predicates. Applications can
use the separate `ed25519_dalek` package for message verification.

The [implementation](src/edwards.mkt) uses ten alternating 26-bit and 25-bit
limbs modulo 2²⁵⁵ − 19, bounded unsigned 64-bit products, extended Edwards
coordinates and a joint binary scalar scan. All buffers have fixed sizes.

The package also exports `edwards::montgomery_mul_clamped` for the RFC 7748
Montgomery u-coordinate operation. It shares field reduction, inversion and
serialization with Edwards arithmetic. The [X25519 consumer](https://github.com/soramitsu/makoto-x25519-dalek)
compares complete public keys, shared secrets and contributory decisions with Rust.

## Tests

Run these commands from the package directory with Kamotsu on the path.

```sh
kamotsu check
kamotsu test
python3 conformance/compare.py --native-only
python3 conformance/compare.py
```

The unit tests exercise field and scalar boundaries, group operations and
point decoding. The native consumer checks 296 known answers, including RFC
8032 section 7.1 test 1, noncanonical encodings, every torsion component of
prime-order keys under both signs of x, encodings on both sides of y = p and
full-width challenge reductions. Most cases test arithmetic directly with
constructed challenges. The last command uses Cargo and the pinned Rust
reference to compare both predicates on those cases and 48 additional
deterministic inputs. Supply `--kamotsu PATH` for a local toolchain.

## Remaining work

- TODO: Extend cross-implementation coverage, prove arithmetic bounds and
  group identities, and obtain independent review before production use.
- TODO: Benchmark the portable implementation against Rust. Evaluate
  fixed-base tables and SIMD acceleration with the same conformance corpus
  on each supported architecture.
