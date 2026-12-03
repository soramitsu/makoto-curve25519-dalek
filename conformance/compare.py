"""Exercise both public predicates in a native consumer, optionally against Rust."""

import argparse
from hashlib import sha512
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
SIGN = 1 << 255
BASE = (4 * pow(5, -1, P)) % P


def le(n, size=32):
    return n.to_bytes(size, "little")


def vectors(differential):
    # Each expected pair records prime-order key admission, then equation validity.
    # RFC 8032 section 7.1, test 1 (empty message).
    a = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    r = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155")
    s = bytes.fromhex("5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    h = sha512(r + a).digest()
    yield "RFC 8032", a + r + s + h, "11"
    yield "different message", a + r + s + sha512(r + a + b"x").digest(), "10"
    yield "S + L", a + r + le(int.from_bytes(s, "little") + L) + h, "10"

    # The remaining rows supply public arithmetic inputs directly. They isolate
    # group and encoding decisions independently of message hashing.
    def row(name, key, nonce, scalar, challenge, expected):
        return name, le(key) + le(nonce) + le(scalar) + le(challenge, 64), expected

    # Adding the order-two point (0, -1) sends (x, y) to (-x, -y).
    mixed = SIGN + P - BASE
    yield row("mixed key and R", mixed, mixed, 2, L + 1, "01")
    yield row("mixed key", mixed, BASE, 3, L + 2, "01")
    yield row("mixed R", BASE, mixed, 2, 1, "10")
    yield row("noncanonical key", P + 3, SIGN + 3, 0, 1, "01")
    yield row("noncanonical R", SIGN + 3, P + 3, 0, 1, "00")
    yield row("R sign changed", BASE, BASE + SIGN, 2, 1, "10")
    yield row("negative base", BASE + SIGN, BASE, 0, 1, "11")
    yield row("S equals order", BASE, BASE + SIGN, L, 1, "10")
    yield row("S maximum", BASE, BASE, 2**256 - 1, 1, "10")
    for y in [0, 1, 2, P - 1, P, P + 1]:
        for sign in [0, SIGN]:
            point = y + sign
            yield row(f"excluded key {point}", point, BASE, 1, 0, "00")
            yield row(f"excluded R {point}", BASE, point, 1, 1, "10")

    challenges = [0, 1, L - 2, L - 1, L, L + 1, 2**511, 2**512 - 1]
    for i in range(24):
        digest = sha512(b"public equation" + bytes([i])).digest()
        challenges.append(int.from_bytes(digest, "little"))
        if differential:
            # Compare decompression and subgroup decisions on unrelated encodings.
            key = int.from_bytes(digest[:32], "little")
            yield row(f"sample key {i}", key, BASE, 1, 0, None)
            yield row(f"sample point {i}", key, key ^ SIGN, 0, 1, None)
    for i, h in enumerate(challenges):
        yield row(f"wide challenge {i}", BASE, BASE, (1 + h) % L, h, "11")
        yield row(f"wrong scalar {i}", BASE, BASE, (2 + h) % L, h, "10")


def run(command, cases):
    payload = bytes([len(cases)]) + b"".join(data for _, data, _ in cases)
    output = subprocess.check_output(command, cwd=HERE, input=payload).decode("ascii").splitlines()
    if len(output) != len(cases) or any(x not in {"00", "01", "10", "11"} for x in output):
        raise SystemExit(f"Malformed result from {command}")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", default="kamotsu")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--native-only", action="store_true", help="run known answers without Rust")
    mode.add_argument("--reference", type=Path, help="use an already built reference.rs binary")
    args = parser.parse_args()
    kamotsu = shutil.which(args.kamotsu)
    if not kamotsu:
        parser.error(f"Cannot find {args.kamotsu}")
    subprocess.run([Path(kamotsu).resolve(), "build"], check=True, cwd=HERE)
    cases = list(vectors(not args.native_only))
    actual = run([HERE / "target/debug/curve_vectors"], cases)
    rust = None
    if not args.native_only:
        command = [args.reference.resolve()] if args.reference else ["cargo", "run", "--locked", "--quiet"]
        rust = run(command, cases)
    for i, (name, _, expected) in enumerate(cases):
        if expected is not None and actual[i] != expected:
            raise SystemExit(f"{name}: expected {expected}, got {actual[i]}")
        if rust is not None and actual[i] != rust[i]:
            raise SystemExit(f"{name}: Rust returned {rust[i]}, Makoto returned {actual[i]}")
    print(f"{len(cases)} native cases passed" + (" against Rust Dalek 5.0.0" if rust else ""))


if __name__ == "__main__":
    main()
