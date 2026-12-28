//! FIT signature verification (feature `uboot-sig`).
//!
//! A signature node's `algo` is `<hash>,<crypto>`: sha1/sha256/sha384/sha512
//! with rsa2048/rsa3072/rsa4096 (`padding` = `pkcs-1.5` or `pss`) or with
//! ecdsa256/ecdsa384/ecdsa521, whose value is the raw `r || s` pair.

use super::keys::{EcCurve, KeyMaterial, PublicKey};
use purecrypto::bignum::BoxedUint;
use purecrypto::ec::{BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId};
use purecrypto::hash::{Digest, Sha1, Sha256, Sha384, Sha512};
use purecrypto::rsa::{BoxedRsaPublicKey, Pkcs1Digest};

/// Why a key did not verify a signature.
pub(crate) enum Failure {
    /// The algorithm is unknown or the key is of another kind or size.
    Unsupported(String),
    /// The signature does not match.
    Mismatch,
}

fn rsa<D: Digest + Pkcs1Digest>(
    key: &BoxedRsaPublicKey,
    pss: bool,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Failure> {
    if pss {
        // mkimage has used several salt lengths over time.
        key.verify_pss_any_salt::<D>(msg, sig)
    } else {
        key.verify_pkcs1v15::<D>(msg, sig)
    }
    .map_err(|_| Failure::Mismatch)
}

fn ecdsa<D: Digest>(
    key: &BoxedEcdsaPublicKey,
    msg: &[u8],
    sig: &BoxedEcdsaSignature,
) -> Result<(), Failure> {
    key.verify::<D>(msg, sig).map_err(|_| Failure::Mismatch)
}

/// Verify `sig` over `msg` with `key` under the FIT algorithm `algo`.
pub(crate) fn verify(
    key: &PublicKey,
    algo: &str,
    padding: Option<&str>,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Failure> {
    let unsupported = |what: &str| Failure::Unsupported(format!("{what} ({algo})"));
    let (hash, crypto) = algo
        .split_once(',')
        .ok_or_else(|| unsupported("malformed algorithm"))?;
    if !matches!(hash, "sha1" | "sha256" | "sha384" | "sha512") {
        return Err(unsupported("unknown hash"));
    }
    if let Some(bits) = crypto.strip_prefix("rsa") {
        let bits: usize = match bits {
            "2048" => 2048,
            "3072" => 3072,
            "4096" => 4096,
            _ => return Err(unsupported("unknown RSA size")),
        };
        let KeyMaterial::Rsa { modulus, exponent } = &key.material else {
            return Err(unsupported("key is not an RSA key"));
        };
        let pss = match padding {
            None | Some("pkcs-1.5") => false,
            Some("pss") => true,
            Some(_) => return Err(unsupported("unknown padding")),
        };
        if modulus.len() > 1024 || exponent.len() > 32 {
            return Err(unsupported("oversized RSA key"));
        }
        let n = BoxedUint::from_be_bytes(modulus);
        if n.bit_len() != bits {
            return Err(unsupported("RSA key size differs from the algorithm"));
        }
        if sig.len() != bits / 8 {
            return Err(Failure::Mismatch);
        }
        let key = BoxedRsaPublicKey::try_new(n, BoxedUint::from_be_bytes(exponent))
            .map_err(|_| unsupported("invalid RSA key"))?;
        match hash {
            "sha1" => rsa::<Sha1>(&key, pss, msg, sig),
            "sha256" => rsa::<Sha256>(&key, pss, msg, sig),
            "sha384" => rsa::<Sha384>(&key, pss, msg, sig),
            _ => rsa::<Sha512>(&key, pss, msg, sig),
        }
    } else {
        let want = match crypto {
            "ecdsa256" => EcCurve::P256,
            "ecdsa384" => EcCurve::P384,
            "ecdsa521" | "secp521r1" => EcCurve::P521,
            _ => return Err(unsupported("unknown signature algorithm")),
        };
        let KeyMaterial::Ecdsa { curve, x, y } = &key.material else {
            return Err(unsupported("key is not an ECDSA key"));
        };
        if *curve != want {
            return Err(unsupported("ECDSA curve differs from the algorithm"));
        }
        let n = want.coordinate_len();
        if x.len() > n || y.len() > n {
            return Err(unsupported("oversized ECDSA key"));
        }
        if sig.len() != n * 2 {
            return Err(Failure::Mismatch);
        }
        let mut sec1 = vec![0u8; 1 + 2 * n];
        sec1[0] = 4;
        sec1[1 + n - x.len()..1 + n].copy_from_slice(x);
        sec1[1 + 2 * n - y.len()..].copy_from_slice(y);
        let id = match want {
            EcCurve::P256 => CurveId::P256,
            EcCurve::P384 => CurveId::P384,
            EcCurve::P521 => CurveId::P521,
        };
        let key = BoxedEcdsaPublicKey::from_sec1(id, &sec1)
            .map_err(|_| unsupported("invalid ECDSA key"))?;
        let (r, s) = sig.split_at(n);
        let sig = BoxedEcdsaSignature::from_components(
            BoxedUint::from_be_bytes(r),
            BoxedUint::from_be_bytes(s),
        );
        match hash {
            "sha1" => ecdsa::<Sha1>(&key, msg, &sig),
            "sha256" => ecdsa::<Sha256>(&key, msg, &sig),
            "sha384" => ecdsa::<Sha384>(&key, msg, &sig),
            _ => ecdsa::<Sha512>(&key, msg, &sig),
        }
    }
}
