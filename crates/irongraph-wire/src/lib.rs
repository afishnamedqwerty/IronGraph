//! Common, domain-separated messages. Trust anchors are configuration, never envelope fields.
use anyhow::{ensure, Result};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
        key: &Ed25519KeyPair,
    ) -> Result<Self> {
        let mut m = Self {
            tenant: tenant.into(),
            audience: audience.into(),
            issued,
            expires,
            body,
            signature: vec![],
        };
        m.signature = key.sign(&m.bytes()?).as_ref().to_vec();
        Ok(m)
    }
    pub fn verify(
        &self,
        tenant: &str,
        audience: &str,
        now: i64,
        max_age: i64,
        key: &Key,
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
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.bytes()?, &self.signature)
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
    sender:Key, policy_epoch:i64, graph_revision:u64, nonce:Key, protected:bool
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
