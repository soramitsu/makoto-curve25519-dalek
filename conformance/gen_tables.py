"""Generate or check the constant tables at the end of src/edwards.mkt.

Field constants are five canonical 51-bit limbs. BASE_ODD holds the odd
multiples 1, 3, ..., 127 of B for width-8 wNAF; BASE_RADIX16 holds
(j+1) * 256^i * B for the signed radix-16 fixed-base walk. Points are affine
Niels triples (y+x, y-x, 2dxy). Without arguments the declarations are printed;
with --check every declaration in src/edwards.mkt is compared with them.
"""
import re
import sys
from pathlib import Path

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, -1, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
BY = 4 * pow(5, -1, P) % P


def recover_x(y, sign):
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * SQRT_M1 % P
    assert (x * x - xx) % P == 0
    if x & 1 != sign:
        x = P - x
    return x


BX = recover_x(BY, 0)


def add(p, q):
    (x1, y1), (x2, y2) = p, q
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P
    return x3, y3


def mul(k, p):
    r = (0, 1)
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


def limbs(v):
    v %= P
    return [(v >> (51 * i)) & (2**51 - 1) for i in range(5)]


def niels(p):
    x, y = p
    return limbs(y + x) + limbs(y - x) + limbs(2 * D * x * y)


def const(name, values, ty="u64"):
    body = ", ".join(str(v) for v in values)
    return f"const {name}: [{ty}; {len(values)}] = [{body}];"


def tables():
    out = []
    base = (BX, BY)
    assert mul(L, base) == (0, 1)
    out.append(const("D", limbs(D)))
    out.append(const("D2", limbs(2 * D)))
    out.append(const("SQRT_M1", limbs(SQRT_M1)))
    # Divide-and-Pair constants (iroha_crypto strict_point.rs): a = -1.
    a_minus_d = (-1 - D) % P
    mont_a = 2 * (D - 1) % P
    out.append(const("A_MINUS_D", limbs(a_minus_d)))
    out.append(const("ONE_PLUS_D", limbs(1 + D)))
    out.append(const("MONT_A", limbs(mont_a)))
    b_prime = a_minus_d * a_minus_d % P
    s2 = 2 * (mont_a * mont_a - 4 * b_prime) % P
    root = pow(s2, (P + 3) // 8, P)
    if (root * root - s2) % P:
        root = root * SQRT_M1 % P
    assert (root * root - s2) % P == 0
    # Match the canonical constant of strict_point.rs.
    expected = int.from_bytes(bytes.fromhex(
        "4c40eb97c83e9f1a09e458feee48bedc8d4b8660e4a7cfecdf760a985b374e18"), "little")
    assert root == expected or P - root == expected
    out.append(const("SQRT_2_B_PRIME", limbs(expected)))
    out.append(const("BASE_X", limbs(BX)))
    out.append(const("BASE_Y", limbs(BY)))
    out.append(const("BASE_T", limbs(BX * BY)))
    # Odd multiples 1, 3, ..., 127 of B for width-8 wNAF.
    wnaf = []
    twice = add(base, base)
    point = base
    for _ in range(64):
        wnaf += niels(point)
        point = add(point, twice)
    out.append(const("BASE_ODD", wnaf))
    # table[i][j] = (j+1) * 256^i * B for the signed radix-16 fixed-base walk.
    fixed = []
    row = base
    for i in range(32):
        point = row
        for j in range(8):
            fixed += niels(point)
            point = add(point, row)
        row = mul(256, row)
    out.append(const("BASE_RADIX16", fixed))
    return out


def main():
    out = tables()
    if sys.argv[1:] != ["--check"]:
        print("\n".join(out))
        return
    text = Path(__file__).resolve().parent.parent.joinpath("src/edwards.mkt").read_text()
    for line in out:
        name = line.split(":")[0].split()[1]
        found = re.search(rf"const {name}: \[u64; (\d+)\] = \[([^\]]*)\];", text)
        if not found:
            raise SystemExit(f"{name} is missing from src/edwards.mkt")
        values = [int(v) for v in found.group(2).replace(",", " ").split()]
        expected = [int(v) for v in line.split("= [")[1].rstrip("];").split(", ")]
        if values != expected:
            raise SystemExit(f"{name} differs from the generated table")
    print(f"{len(out)} tables match")


if __name__ == "__main__":
    main()
