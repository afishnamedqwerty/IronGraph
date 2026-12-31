//! NIST FIPS 204 ML-DSA-87 (CNSA 2.0 / Category 5 Post-Quantum Digital Signature)
//! unified cryptographic primitive replacing Ed25519 across IronGraph.
//!
//! All key generation, signing, verification, and PEM/hex encoding across Rust crates
//! and Python operational tooling (`irongraph-server pqc`) flows through this module.
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// NIST FIPS 204 ML-DSA-87 byte lengths.
pub const ML_DSA_87_PK_LEN: usize = ml_dsa_87::PK_LEN; // 2,592 bytes
pub const ML_DSA_87_SK_LEN: usize = ml_dsa_87::SK_LEN; // 4,896 bytes
pub const ML_DSA_87_SIG_LEN: usize = ml_dsa_87::SIG_LEN; // 4,627 bytes

pub const ML_DSA_87_ALG_NAME: &str = "ML-DSA-87";

const PEM_PRIV_HEADER: &str = "-----BEGIN ML-DSA-87 PRIVATE KEY-----";
const PEM_PRIV_FOOTER: &str = "-----END ML-DSA-87 PRIVATE KEY-----";
const PEM_PUB_HEADER: &str = "-----BEGIN ML-DSA-87 PUBLIC KEY-----";
const PEM_PUB_FOOTER: &str = "-----END ML-DSA-87 PUBLIC KEY-----";

fn encode_pem(header: &str, footer: &str, raw: &[u8]) -> String {
    let b64 = BASE64_STD.encode(raw);
    let mut out =
        String::with_capacity(header.len() + footer.len() + b64.len() + b64.len() / 64 + 8);
    out.push_str(header);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii base64"));
        out.push('\n');
    }
    out.push_str(footer);
    out.push('\n');
    out
}

fn decode_pem(pem: &str, header: &str, footer: &str) -> Result<Vec<u8>> {
    let trimmed = pem.trim();
    let body = trimmed
        .strip_prefix(header)
        .and_then(|s| s.strip_suffix(footer))
        .ok_or_else(|| anyhow!("missing expected PEM armor ({header})"))?;
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    BASE64_STD
        .decode(compact)
        .context("invalid base64 inside ML-DSA-87 PEM")
}

/// Validated NIST FIPS 204 ML-DSA-87 public key (2,592 bytes).
///
/// Serializes as lowercase hex (5,184 chars) and deserializes from either hex strings
/// or JSON byte arrays of length 2,592.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MlDsa87PublicKey(Vec<u8>);

pub type PubKey = MlDsa87PublicKey;

impl MlDsa87PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == ML_DSA_87_PK_LEN,
            "invalid ML-DSA-87 public key length: expected {ML_DSA_87_PK_LEN}, got {}",
            bytes.len()
        );
        let arr: [u8; ML_DSA_87_PK_LEN] = bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-87 public key length"))?;
        ml_dsa_87::PublicKey::try_from_bytes(arr)
            .map_err(|e| anyhow!("invalid ML-DSA-87 public key encoding: {e}"))?;
        Ok(Self(bytes.to_vec()))
    }

    pub fn from_hex(hex_str: &str) -> Result<Self> {
        let bytes = hex::decode(hex_str.trim()).context("invalid ML-DSA-87 public key hex")?;
        Self::from_bytes(&bytes)
    }

    pub fn from_pem(pem: &str) -> Result<Self> {
        let raw = decode_pem(pem, PEM_PUB_HEADER, PEM_PUB_FOOTER)?;
        Self::from_bytes(&raw)
    }

    /// Parse a public key from PEM armor, raw 2,592 bytes, or 5,184-char hex text.
    pub fn from_pem_or_hex_or_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() == ML_DSA_87_PK_LEN {
            return Self::from_bytes(raw);
        }
        let text = std::str::from_utf8(raw).context("unrecognized ML-DSA-87 public key bytes")?;
        let trimmed = text.trim();
        if trimmed.starts_with(PEM_PUB_HEADER) {
            Self::from_pem(trimmed)
        } else {
            Self::from_hex(trimmed)
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }

    pub fn to_pem(&self) -> String {
        encode_pem(PEM_PUB_HEADER, PEM_PUB_FOOTER, &self.0)
    }

    /// 32-byte SHA-256 thumbprint of the 2,592-byte ML-DSA-87 public key (RFC 9449 `jkt` / compact ID).
    pub fn thumbprint_sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.0).into()
    }

    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        ensure!(
            signature.len() == ML_DSA_87_SIG_LEN,
            "invalid ML-DSA-87 signature length: expected {ML_DSA_87_SIG_LEN}, got {}",
            signature.len()
        );
        let pk_arr: [u8; ML_DSA_87_PK_LEN] = self
            .0
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-87 public key"))?;
        let pk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| anyhow!("invalid ML-DSA-87 public key: {e}"))?;
        let sig_arr: [u8; ML_DSA_87_SIG_LEN] = signature
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-87 signature length"))?;
        ensure!(
            pk.verify(message, &sig_arr, b""),
            "invalid ML-DSA-87 signature"
        );
        Ok(())
    }
}

impl AsRef<[u8]> for MlDsa87PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Serialize for MlDsa87PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for MlDsa87PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum HexOrBytes {
            Hex(String),
            Bytes(Vec<u8>),
        }
        match HexOrBytes::deserialize(deserializer)? {
            HexOrBytes::Hex(s) => Self::from_hex(&s).map_err(de::Error::custom),
            HexOrBytes::Bytes(b) => Self::from_bytes(&b).map_err(de::Error::custom),
        }
    }
}

/// NIST FIPS 204 ML-DSA-87 signing keypair (private key heap-boxed for async stack safety
/// and zeroized on drop via `fips204`'s `ZeroizeOnDrop`).
#[derive(Clone)]
pub struct MlDsa87KeyPair {
    sk: Box<ml_dsa_87::PrivateKey>,
    pk: MlDsa87PublicKey,
}

impl MlDsa87KeyPair {
    /// Generate a fresh ML-DSA-87 keypair from OS CSPRNG (`FIPS 204 Algorithm 1`).
    pub fn generate() -> Result<Self> {
        let (pk, sk) =
            ml_dsa_87::try_keygen().map_err(|e| anyhow!("ML-DSA-87 keygen failed: {e}"))?;
        let pk_bytes = pk.into_bytes();
        Ok(Self {
            sk: Box::new(sk),
            pk: MlDsa87PublicKey(pk_bytes.to_vec()),
        })
    }

    /// Deterministically derive an ML-DSA-87 keypair from a 32-byte seed (`FIPS 204 Algorithm 6`).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(seed);
        let pk_bytes = pk.into_bytes();
        Self {
            sk: Box::new(sk),
            pk: MlDsa87PublicKey(pk_bytes.to_vec()),
        }
    }

    /// Load a private key from raw 4,896 FIPS 204 bytes OR PEM (`-----BEGIN ML-DSA-87 PRIVATE KEY-----`).
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let sk_bytes = if raw.len() == ML_DSA_87_SK_LEN {
            raw.to_vec()
        } else {
            let text =
                std::str::from_utf8(raw).context("unrecognized ML-DSA-87 private key encoding")?;
            decode_pem(text, PEM_PRIV_HEADER, PEM_PRIV_FOOTER)?
        };
        ensure!(
            sk_bytes.len() == ML_DSA_87_SK_LEN,
            "invalid ML-DSA-87 private key length: expected {ML_DSA_87_SK_LEN}, got {}",
            sk_bytes.len()
        );
        let arr: [u8; ML_DSA_87_SK_LEN] = sk_bytes
            .try_into()
            .map_err(|_| anyhow!("invalid ML-DSA-87 private key length"))?;
        let sk = ml_dsa_87::PrivateKey::try_from_bytes(arr)
            .map_err(|e| anyhow!("invalid ML-DSA-87 private key: {e}"))?;
        let pk_bytes = sk.get_public_key().into_bytes();
        Ok(Self {
            sk: Box::new(sk),
            pk: MlDsa87PublicKey(pk_bytes.to_vec()),
        })
    }

    pub fn from_pem(pem: &str) -> Result<Self> {
        Self::from_bytes(pem.as_bytes())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        (*self.sk).clone().into_bytes().to_vec()
    }

    pub fn to_pem(&self) -> String {
        let raw = self.to_bytes();
        encode_pem(PEM_PRIV_HEADER, PEM_PRIV_FOOTER, &raw)
    }

    pub fn public_key(&self) -> &MlDsa87PublicKey {
        &self.pk
    }

    pub fn public_key_pem(&self) -> String {
        self.pk.to_pem()
    }

    /// Sign `message` with hedged randomized FIPS 204 ML-DSA-87 (`Algorithm 2`, empty context `b""`).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .sk
            .try_sign(message, b"")
            .map_err(|e| anyhow!("ML-DSA-87 signing failed: {e}"))?;
        Ok(sig.to_vec())
    }

    /// Deterministic FIPS 204 signing using explicit 32-byte `rnd` seed (useful for reproducible fixtures).
    pub fn sign_deterministic(&self, rnd: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .sk
            .try_sign_with_seed(rnd, message, b"")
            .map_err(|e| anyhow!("ML-DSA-87 deterministic signing failed: {e}"))?;
        Ok(sig.to_vec())
    }
}

/// Standalone ML-DSA-87 verification helper for raw public key bytes.
pub fn verify_ml_dsa_87(pub_key_bytes: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let pk = MlDsa87PublicKey::from_bytes(pub_key_bytes)?;
    pk.verify(message, signature)
}

/// Compact serde helper for `Vec<u8>` signatures: serializes as lowercase hex,
/// deserializes from either hex string or JSON byte array.
pub mod serde_sig_bytes {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum HexOrBytes {
            Hex(String),
            Bytes(Vec<u8>),
        }
        match HexOrBytes::deserialize(deserializer)? {
            HexOrBytes::Hex(s) => hex::decode(s.trim()).map_err(de::Error::custom),
            HexOrBytes::Bytes(b) => Ok(b),
        }
    }
}

/// Compact serde helper for `Vec<(PubKey, Vec<u8>)>` approval lists.
pub mod serde_pub_sig_pairs {
    use super::PubKey;
    use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize)]
    struct PairRef<'a>(&'a PubKey, String);

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SigVal {
        Hex(String),
        Bytes(Vec<u8>),
    }

    pub fn serialize<S: Serializer>(
        pairs: &[(PubKey, Vec<u8>)],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded: Vec<PairRef<'_>> = pairs
            .iter()
            .map(|(k, s)| PairRef(k, hex::encode(s)))
            .collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<(PubKey, Vec<u8>)>, D::Error> {
        let raw: Vec<(PubKey, SigVal)> = Vec::deserialize(deserializer)?;
        raw.into_iter()
            .map(|(k, s)| {
                let bytes = match s {
                    SigVal::Hex(h) => hex::decode(h.trim()).map_err(de::Error::custom)?,
                    SigVal::Bytes(b) => b,
                };
                Ok((k, bytes))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_87_roundtrip_pem_hex_and_verify() {
        let kp = MlDsa87KeyPair::from_seed(&[42u8; 32]);
        assert_eq!(kp.public_key().as_bytes().len(), ML_DSA_87_PK_LEN);
        let pem = kp.to_pem();
        let reloaded = MlDsa87KeyPair::from_pem(&pem).unwrap();
        assert_eq!(kp.public_key(), reloaded.public_key());

        let pub_pem = kp.public_key_pem();
        let pk_from_pem = MlDsa87PublicKey::from_pem(&pub_pem).unwrap();
        let pk_from_hex = MlDsa87PublicKey::from_hex(&kp.public_key().to_hex()).unwrap();
        assert_eq!(&pk_from_pem, kp.public_key());
        assert_eq!(&pk_from_hex, kp.public_key());

        let msg = b"irongraph-fips-204-ml-dsa-87-test";
        let sig = reloaded.sign(msg).unwrap();
        assert_eq!(sig.len(), ML_DSA_87_SIG_LEN);
        pk_from_pem.verify(msg, &sig).unwrap();
        assert!(pk_from_pem.verify(b"tampered", &sig).is_err());

        // Serde round-trip (hex serialization + byte-array compatibility)
        let json_str = serde_json::to_string(kp.public_key()).unwrap();
        let back: MlDsa87PublicKey = serde_json::from_str(&json_str).unwrap();
        assert_eq!(&back, kp.public_key());
    }
}
