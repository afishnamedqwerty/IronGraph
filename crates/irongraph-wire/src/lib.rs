//! Common, domain-separated messages signed with NIST FIPS 204 ML-DSA-87.
//! Trust anchors are configuration, never envelope fields.
pub mod pqc;
use anyhow::{ensure, Result};
pub use pqc::{
    serde_pub_sig_pairs, serde_sig_bytes, verify_ml_dsa_87, MlDsa87KeyPair, MlDsa87PublicKey,
    PubKey, ML_DSA_87_ALG_NAME, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_SK_LEN,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 32-byte SHA-256 digest, nonce, manifest hash, or public-key thumbprint (`jkt`).
pub type Key = [u8; 32];

pub trait Message: Serialize {
    const DOMAIN: &'static str;
}
pub fn hash(data: &impl Serialize) -> Result<Key> {
    Ok(Sha256::digest(serde_json::to_vec(data)?).into())
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub tenant: String,
    pub audience: String,
    pub issued: i64,
    pub expires: i64,
    pub body: T,
    #[serde(with = "pqc::serde_sig_bytes")]
    pub signature: Vec<u8>,
}
impl<T: Message> Signed<T> {
    pub fn bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            T::DOMAIN,
            &self.tenant,
            &self.audience,
            self.issued,
            self.expires,
            &self.body,
        ))?)
    }
    pub fn sign(
        tenant: &str,
        audience: &str,
        issued: i64,
        expires: i64,
        body: T,
        key: &MlDsa87KeyPair,
    ) -> Result<Self> {
        let mut m = Self {
            tenant: tenant.into(),
            audience: audience.into(),
            issued,
            expires,
            body,
            signature: vec![],
        };
        m.signature = key.sign(&m.bytes()?)?;
        Ok(m)
    }
    pub fn verify(
        &self,
        tenant: &str,
        audience: &str,
        now: i64,
        max_age: i64,
        key: &PubKey,
    ) -> Result<()> {
        ensure!(
            !tenant.is_empty()
                && !audience.is_empty()
                && self.tenant == tenant
                && self.audience == audience
                && self.issued >= 0
                && self.issued <= now
                && now < self.expires
                && self.expires - self.issued <= max_age,
            "wrong domain or expired message"
        );
        key.verify(&self.bytes()?, &self.signature)
            .map_err(|_| anyhow::anyhow!("invalid message signature"))
    }
}

macro_rules! message{
    ($name:ident,$domain:literal,{$($field:ident:$ty:ty),+ $(,)?})=>{
        #[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
        #[serde(deny_unknown_fields)]
        pub struct $name{$(pub $field:$ty),+}
        impl Message for $name{const DOMAIN:&'static str=$domain;}
    }
}

message!(Authority,"authority.snapshot.v1",{
    context:String, subject:String, class:String, runtime:String, tool:String,
    manifest:Key, downstream:String, operation:String, target:String, args_digest:Key,
    sender:PubKey, policy_epoch:i64, graph_revision:u64, nonce:Key, protected:bool
});
message!(Usage,"graph.edge_usage.v1",{
    authority:Key, nonce:Key, context:String, downstream:String, operation:String,target:String,
    request_id:String, succeeded:bool
});
message!(Delta,"graph.delta.v1",{
    plan:Key, revision:i64, mapping:String, context:String, target:String, expected_loss:Vec<String>
});
message!(Containment,"containment.v1",{
    scope:String, target:String, epoch:i64, plan:Key, reason:String
});
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    Denied,
    Partial,
    Unknown,
    Failed,
}
message!(Receipt,"effect.receipt.v1",{
    plan:Key, subject:String, action:String, revision:i64, outcome:Outcome, request_id:String
});
message!(Delivery,"irongraph.case.receipt.v1",{
    case_id:String, digest:Key, remote_id:String
});
