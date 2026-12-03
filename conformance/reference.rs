//! Compare public key admission and the strict Ed25519 equation using Rust Dalek.

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use std::io::{self, Read};

fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let [count] = read(&mut input)?;
    for _ in 0..count {
        let key = CompressedEdwardsY(read(&mut input)?);
        let r = CompressedEdwardsY(read(&mut input)?);
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(read(&mut input)?));
        let k = Scalar::from_bytes_mod_order_wide(&read(&mut input)?);
        let signer = key.decompress();
        let admitted = signer
            .is_some_and(|a| a.compress() == key && !a.is_small_order() && a.is_torsion_free());
        let valid = match (signer, r.decompress(), s) {
            (Some(a), Some(nonce), Some(s)) if !a.is_small_order() && !nonce.is_small_order() => {
                EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-a), &s).compress() == r
            }
            _ => false,
        };
        println!("{}{}", u8::from(admitted), u8::from(valid));
    }
    assert_eq!(input.read(&mut [0])?, 0);
    Ok(())
}
