# Edwards25519 arithmetic for Makoto

This [Apache-2.0](LICENSE) Kamotsu library implements Edwards25519 point and scalar operations used by Iroha's Ed25519 signer and verifier. It is compared with Rust `curve25519-dalek` 5.0.0. The Makoto library has no dependencies.

## API

- `basepoint_bytes` returns the compressed point for a little-endian scalar.
  It reduces the scalar modulo L, recodes it into 64 signed radix-16 digits
  and adds one entry of a precomputed table per digit (ref10 schedule:
  64 mixed additions and 4 doublings). Each table lookup scans all eight
  candidates with masks and negates by mask, so the memory access pattern
  and branch sequence are independent of the scalar. `reduce_scalar` and
  `scalar_mul_add` use ref10 signed 21-bit digits with fixed loop counts.
  `basepoint_bytes_pair(first, second)` returns both encodings, concatenated,
  with one inversion shared through Montgomery's trick; Ed25519 signing uses
  it for the key and the nonce point.
  The generated machine code has not undergone an independent timing audit.
- The variable-time public-input predicate `is_prime_order_key(key)` checks
  that the bytes canonically encode a nonidentity point A with [L]A equal to
  the identity, where L is the prime subgroup order. It is the
  Divide-and-Pair predicate of `iroha_crypto` (`strict_point.rs`) on the y
  coordinate; the decoder's square root of u/v supplies the first of its
  square roots, so decoding and admission take four exponentiations.
- `verify_equation(key, r, s, challenge)` checks the group equation used by
  Dalek's strict single-signature verifier. It requires S below L, rejects
  small-order A and R, and checks that the canonical encoding of
  [S]B − [k]A equals the supplied R. Here B is the basepoint and k is the
  little-endian challenge reduced modulo L.
- `verify_prime_order(key, r, s, challenge)` returns exactly
  `is_prime_order_key(key) && verify_equation(key, r, s, challenge)`. It
  decodes A once, rejects the identity encoding of R and compares the
  compressed [S]B − [k]A with the R bytes. Against a prime-order A that point
  lies in the prime-order subgroup, so R is never decoded.

- Batch verification support, for public inputs only and variable time:
  `admit_point` admits a key by the same rule as `is_prime_order_key` and
  stores the canonical encoding of its x coordinate, so later batches
  rebuild the point without a square root; `point_matches_key` re-checks a
  stored x against its key. `batch_accumulate` adds
  `[b]B + sum [z_i]R_i + sum [z_i k_i]A_i` for up to 1024 entries to an
  accumulator. It admits every nonce point R_i by the same prime-order rule,
  two points at a time with their exponentiation chains interleaved, and
  fails the call if one is refused. It uses Straus with width-5 NAFs up to 64
  points and signed-digit Pippenger buckets above that; `batch_is_identity`
  tests the sum without a cofactor, as ed25519-dalek's `verify_batch` does.
  `equation_with_point` is the single equation against a stored key.

For plain Ed25519, compute the **full 64-byte SHA-512 digest** of the original
32-byte R, original 32-byte key and message concatenated in that order.
Never accept a caller-supplied digest in place of hashing the signed message.
The equation alone permits some noncanonical and mixed-order public keys.
Iroha single-signature admission uses `verify_prime_order`. Applications can
use the separate `ed25519_dalek` package for message verification.

The [implementation](src/edwards.mkt) uses five 51-bit limbs modulo
2²⁵⁵ − 19 with 128-bit column sums written in the multiply-add idioms that
the Makoto back end lowers to native wide multiplication, a dedicated
squaring with 15 products, lazy reduction of sums and differences, and
extended, completed, projective and Niels coordinates (Hisil, Wong, Carter
and Dawson). Variable-base verification interleaves a width-5 NAF of k over
odd multiples of −A with a width-8 NAF of S over a precomputed table of 64
odd multiples of B. The constant tables at the end of the source are
produced by [`conformance/gen_tables.py`](conformance/gen_tables.py);
`python3 conformance/gen_tables.py --check` recomputes them from the curve
equation and compares every value. All buffers have fixed sizes.

The package also exports `edwards::montgomery_mul_clamped` for the RFC 7748
Montgomery u-coordinate operation: a 255-step ladder with masked swaps and a
final inversion, sharing field arithmetic and serialization with Edwards
arithmetic. The [X25519 consumer](https://github.com/soramitsu/makoto-x25519-dalek)
compares complete public keys, shared secrets and contributory decisions with Rust.

## Tests

Run these commands from the package directory with Kamotsu on the path.

```sh
kamotsu check
kamotsu test
python3 conformance/compare.py --native-only
python3 conformance/compare.py
```

The unit tests exercise field and scalar boundaries, group operations, point
decoding and agreement of the fixed-base, variable-base and joint products.
The native consumer runs 116 cases, 109 with known answers, including RFC 8032 section 7.1
test 1, noncanonical encodings, keys carrying each of the eight torsion
components (with challenges that cancel the torsion part, so the equation
holds while admission rejects the key) and full-width challenge reductions,
and confirms on every case that `verify_prime_order` equals the conjunction
of the two predicates. The last command uses Cargo and the pinned Rust
reference to compare both predicates on those cases and 48 additional
deterministic inputs. Supply `--kamotsu PATH` for a local toolchain and
`--reference PATH` for an already built reference.

## Remaining work

- TODO: Prove arithmetic bounds and group identities, and obtain independent
  review, including a timing review of the generated signing code, before
  production use.
