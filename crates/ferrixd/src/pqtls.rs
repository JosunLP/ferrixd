//! Post-quantum hybrid key exchange for TLS 1.3.
//!
//! The BSI (TR-02102-1/-2) recommends using post-quantum key establishment
//! **only in hybrid** with a classical, well-studied elliptic-curve key
//! exchange, with ML-KEM (FIPS 203) at security category 3 (ML-KEM-768) or,
//! preferably, category 5 (ML-KEM-1024). This module adds three hybrid groups
//! from `draft-ietf-tls-ecdhe-mlkem` to the `ring` crypto provider:
//!
//! | group                | code   | classical | KEM          |
//! | -------------------- | ------ | --------- | ------------ |
//! | `SecP384r1MLKEM1024` | 0x11ED | ECDH P-384| ML-KEM-1024  |
//! | `SecP256r1MLKEM768`  | 0x11EB | ECDH P-256| ML-KEM-768   |
//! | `X25519MLKEM768`     | 0x11EC | X25519    | ML-KEM-768   |
//!
//! They are preferred in that order: two ferrixd servers (an S2S link)
//! settle on ML-KEM-1024 + P-384, the strongest combination; browsers, which
//! today ship `X25519MLKEM768`, get that one. A peer without any hybrid group
//! falls back to the classical groups — unless the operator sets
//! `[tls] post_quantum = "require"`, which offers the hybrid groups only.
//!
//! The session key is derived from the concatenation of both shared secrets
//! (TLS 1.3 then runs it through HKDF), so the exchange stays secure as long
//! as *either* component is unbroken. ML-KEM comes from the pure-Rust
//! RustCrypto implementation; ECDH, randomness and everything else from `ring`.

use std::sync::Arc;

use ml_kem::{Decapsulate, KeyExport, MlKem768, MlKem1024};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use serde::Deserialize;

/// How the TLS endpoints use post-quantum key exchange (`[tls] post_quantum`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PostQuantum {
    /// Offer the hybrid groups first, fall back to classical ECDHE.
    #[default]
    Prefer,
    /// Offer only hybrid groups: peers without one fail the handshake
    /// (TLS 1.3 only, since TLS 1.2 has no hybrid key exchange).
    Require,
    /// Classical ECDHE only.
    Off,
}

/// The `SecP384r1MLKEM1024` code point (0x11ed). rustls names it since 0.23.49
/// and parses it off the wire as this variant, so `NamedGroup::Unknown(0x11ed)`
/// would no longer match what a peer offers.
pub const SECP384R1_MLKEM1024: NamedGroup = NamedGroup::secp384r1MLKEM1024;

/// Which hybrid this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    X25519MlKem768,
    P256MlKem768,
    P384MlKem1024,
}

impl Kind {
    fn name(self) -> NamedGroup {
        match self {
            Kind::X25519MlKem768 => NamedGroup::X25519MLKEM768,
            Kind::P256MlKem768 => NamedGroup::secp256r1MLKEM768,
            Kind::P384MlKem1024 => SECP384R1_MLKEM1024,
        }
    }

    fn curve(self) -> &'static agreement::Algorithm {
        match self {
            Kind::X25519MlKem768 => &agreement::X25519,
            Kind::P256MlKem768 => &agreement::ECDH_P256,
            Kind::P384MlKem1024 => &agreement::ECDH_P384,
        }
    }

    /// Length of the classical public key share.
    fn ec_len(self) -> usize {
        match self {
            Kind::X25519MlKem768 => 32,
            Kind::P256MlKem768 => 65,
            Kind::P384MlKem1024 => 97,
        }
    }

    /// Lengths of the ML-KEM encapsulation key and ciphertext.
    fn kem_lens(self) -> (usize, usize) {
        match self {
            Kind::X25519MlKem768 | Kind::P256MlKem768 => (1184, 1088),
            Kind::P384MlKem1024 => (1568, 1568),
        }
    }

    /// `X25519MLKEM768` puts the ML-KEM part first; the NIST-curve hybrids
    /// put the ECDH part first (draft-ietf-tls-ecdhe-mlkem §4).
    fn kem_first(self) -> bool {
        self == Kind::X25519MlKem768
    }

    /// Split a peer share into (ecdh, kem) given the KEM part's length.
    fn split(self, share: &[u8], kem_len: usize) -> Option<(&[u8], &[u8])> {
        if share.len() != self.ec_len() + kem_len {
            return None;
        }
        Some(if self.kem_first() {
            let (kem, ec) = share.split_at(kem_len);
            (ec, kem)
        } else {
            share.split_at(self.ec_len())
        })
    }

    /// Join (ecdh, kem) parts in this group's order.
    fn join(self, ec: &[u8], kem: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ec.len() + kem.len());
        if self.kem_first() {
            out.extend_from_slice(kem);
            out.extend_from_slice(ec);
        } else {
            out.extend_from_slice(ec);
            out.extend_from_slice(kem);
        }
        out
    }
}

/// An ML-KEM decapsulation key of either size.
enum Dk {
    K768(Box<ml_kem::DecapsulationKey<MlKem768>>),
    K1024(Box<ml_kem::DecapsulationKey<MlKem1024>>),
}

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(out)
}

fn invalid() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

impl Dk {
    fn generate(kind: Kind) -> Result<(Self, Vec<u8>), Error> {
        let seed = ml_kem::Seed::from(random::<64>()?);
        Ok(match kind {
            Kind::P384MlKem1024 => {
                let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed);
                let ek = dk.encapsulation_key().to_bytes().to_vec();
                (Dk::K1024(Box::new(dk)), ek)
            }
            _ => {
                let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
                let ek = dk.encapsulation_key().to_bytes().to_vec();
                (Dk::K768(Box::new(dk)), ek)
            }
        })
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Dk::K768(dk) => {
                let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct).map_err(|_| invalid())?;
                dk.decapsulate(&ct).to_vec()
            }
            Dk::K1024(dk) => {
                let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct).map_err(|_| invalid())?;
                dk.decapsulate(&ct).to_vec()
            }
        })
    }
}

/// Encapsulate to a peer's ML-KEM key: (ciphertext, shared secret).
fn encapsulate(kind: Kind, ek: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let m = ml_kem::B32::from(random::<32>()?);
    Ok(match kind {
        Kind::P384MlKem1024 => {
            let key = ml_kem::Key::<ml_kem::EncapsulationKey<MlKem1024>>::try_from(ek)
                .map_err(|_| invalid())?;
            let ek = ml_kem::EncapsulationKey::<MlKem1024>::new(&key).map_err(|_| invalid())?;
            let (ct, ss) = ek.encapsulate_deterministic(&m);
            (ct.to_vec(), ss.to_vec())
        }
        _ => {
            let key = ml_kem::Key::<ml_kem::EncapsulationKey<MlKem768>>::try_from(ek)
                .map_err(|_| invalid())?;
            let ek = ml_kem::EncapsulationKey::<MlKem768>::new(&key).map_err(|_| invalid())?;
            let (ct, ss) = ek.encapsulate_deterministic(&m);
            (ct.to_vec(), ss.to_vec())
        }
    })
}

fn ecdh(kind: Kind, private: EphemeralPrivateKey, peer: &[u8]) -> Result<Vec<u8>, Error> {
    agreement::agree_ephemeral(
        private,
        &UnparsedPublicKey::new(kind.curve(), peer),
        <[u8]>::to_vec,
    )
    .map_err(|_| invalid())
}

fn ephemeral(kind: Kind) -> Result<(EphemeralPrivateKey, Vec<u8>), Error> {
    let rng = SystemRandom::new();
    let private = EphemeralPrivateKey::generate(kind.curve(), &rng)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    let public = private
        .compute_public_key()
        .map_err(|_| Error::General("ECDH public key".into()))?
        .as_ref()
        .to_vec();
    Ok((private, public))
}

/// One hybrid group, usable by client and server.
#[derive(Debug, Clone, Copy)]
pub struct Hybrid(Kind);

/// `SecP384r1MLKEM1024`: ECDH P-384 + ML-KEM-1024 (category 5).
pub static SECP384R1MLKEM1024: Hybrid = Hybrid(Kind::P384MlKem1024);
/// `SecP256r1MLKEM768`: ECDH P-256 + ML-KEM-768 (category 3).
pub static SECP256R1MLKEM768: Hybrid = Hybrid(Kind::P256MlKem768);
/// `X25519MLKEM768`: X25519 + ML-KEM-768 (category 3; what browsers offer).
pub static X25519MLKEM768: Hybrid = Hybrid(Kind::X25519MlKem768);

impl SupportedKxGroup for Hybrid {
    /// Client side: an ephemeral ECDH key and a fresh ML-KEM key pair.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let kind = self.0;
        let (ec_private, ec_public) = ephemeral(kind)?;
        let (dk, ek) = Dk::generate(kind)?;
        Ok(Box::new(Active {
            kind,
            ec_private,
            dk,
            share: kind.join(&ec_public, &ek),
        }))
    }

    /// Server side: ECDH against the client's point, and encapsulate to its
    /// ML-KEM key.
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let kind = self.0;
        let (ek_len, _) = kind.kem_lens();
        let (peer_ec, peer_ek) = kind.split(peer, ek_len).ok_or_else(invalid)?;
        let (ec_private, ec_public) = ephemeral(kind)?;
        let ec_secret = ecdh(kind, ec_private, peer_ec)?;
        let (ct, kem_secret) = encapsulate(kind, peer_ek)?;
        Ok(CompletedKeyExchange {
            group: kind.name(),
            pub_key: kind.join(&ec_public, &ct),
            secret: SharedSecret::from(kind.join(&ec_secret, &kem_secret)),
        })
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A client's in-flight hybrid exchange.
struct Active {
    kind: Kind,
    ec_private: EphemeralPrivateKey,
    dk: Dk,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let kind = self.kind;
        let (_, ct_len) = kind.kem_lens();
        let (peer_ec, ct) = kind.split(peer, ct_len).ok_or_else(invalid)?;
        let kem_secret = self.dk.decapsulate(ct)?;
        let ec_secret = ecdh(kind, self.ec_private, peer_ec)?;
        Ok(SharedSecret::from(kind.join(&ec_secret, &kem_secret)))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.kind.name()
    }
}

/// The hybrid groups in preference order.
#[must_use]
pub fn hybrid_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![&SECP384R1MLKEM1024, &SECP256R1MLKEM768, &X25519MLKEM768]
}

/// The `ring` provider with key exchange groups per `mode`.
#[must_use]
pub fn provider(mode: PostQuantum) -> CryptoProvider {
    // rustls 0.23.48 deprecates ring's provider for lacking post-quantum key
    // exchange. This module adds exactly that (the hybrid groups above), and
    // ring keeps the build free of cmake, so the deprecation does not apply.
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    match mode {
        PostQuantum::Off => {}
        PostQuantum::Prefer => {
            let mut groups = hybrid_groups();
            groups.extend(provider.kx_groups.iter().copied());
            provider.kx_groups = groups;
        }
        PostQuantum::Require => provider.kx_groups = hybrid_groups(),
    }
    provider
}

/// [`provider`] behind an `Arc`.
#[must_use]
pub fn provider_arc(mode: PostQuantum) -> Arc<CryptoProvider> {
    Arc::new(provider(mode))
}

/// A human-readable name for a negotiated group (for logs and `WHOIS`).
#[must_use]
pub fn group_name(group: NamedGroup) -> String {
    match group {
        g if g == SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024".to_owned(),
        NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768".to_owned(),
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Whether a negotiated group is post-quantum hybrid.
#[must_use]
pub fn is_hybrid(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768
    ) || group == SECP384R1_MLKEM1024
}

/// Whether a group name (as [`group_name`] spells it) is a hybrid.
#[must_use]
pub fn is_hybrid_name(name: &str) -> bool {
    name.contains("MLKEM")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn roundtrip(group: &Hybrid) {
        let client = group.start().unwrap();
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, group.name());
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        let (_, kem_len) = group.0.kem_lens();
        let ec_secret_len = match group.0 {
            Kind::P384MlKem1024 => 48,
            _ => 32,
        };
        assert_eq!(client_secret.secret_bytes().len(), ec_secret_len + 32);
        assert_eq!(server.pub_key.len(), group.0.ec_len() + kem_len);
    }

    #[test]
    fn all_hybrids_agree() {
        roundtrip(&SECP384R1MLKEM1024);
        roundtrip(&SECP256R1MLKEM768);
        roundtrip(&X25519MLKEM768);
    }

    #[test]
    fn rejects_malformed_shares() {
        for group in [&SECP384R1MLKEM1024, &SECP256R1MLKEM768, &X25519MLKEM768] {
            assert!(group.start_and_complete(&[0u8; 10]).is_err());
            let client = group.start().unwrap();
            assert!(client.complete(&[1u8; 5]).is_err());
        }
    }

    #[test]
    fn tampered_ciphertext_changes_the_secret() {
        let client = X25519MLKEM768.start().unwrap();
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let mut share = server.pub_key.clone();
        share[10] ^= 0xff; // inside the ML-KEM ciphertext (KEM part first)
        // ML-KEM's implicit rejection yields a different (pseudo-random) key.
        let secret = client.complete(&share).unwrap();
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn modes_shape_the_group_list() {
        assert_eq!(provider(PostQuantum::Require).kx_groups.len(), 3);
        let prefer = provider(PostQuantum::Prefer);
        assert_eq!(prefer.kx_groups[0].name(), SECP384R1_MLKEM1024);
        assert!(prefer.kx_groups.len() > 3);
        assert!(
            provider(PostQuantum::Off)
                .kx_groups
                .iter()
                .all(|g| !is_hybrid(g.name()))
        );
    }
}
