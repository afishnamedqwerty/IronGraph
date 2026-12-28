use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Pinned official OCSF schema version (comments.md §1.6.1: OCSF 1.10.0 shipped Nov 20, 2026).
pub const PINNED_OCSF_VERSION: &str = "1.10.0";

/// Supported official OCSF schema versions accepted by IronGraph CI and normalizers.
pub fn is_known_ocsf_version(version: &str) -> bool {
    matches!(
        version,
        "1.10.0" | "1.9.0" | "1.8.0" | "1.7.0" | "1.6.0" | "1.5.0" | "1.4.0" | "1.3.0"
    )
}

/// Mandatory OCSF v1.10.0 Event Classes (§1.2.2 + OCSF 1.9/1.10 User Management [3007])
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum OcsfClassUid {
    FileSystemActivity = 1001,
    ProcessActivity = 1007,
    DetectionFinding = 2004,
    /// Legacy pre-1.9 Account Change (deprecated in OCSF 1.9+ in favor of UserManagement [3007]).
    AccountChange = 3001,
    Authentication = 3002,
    AuthorizeSession = 3003,
    EntityManagement = 3004,
    UserAccessManagement = 3005,
    GroupManagement = 3006,
    /// Canonical OCSF 1.9/1.10 User Management class replacing deprecated 3001/3005.
    UserManagement = 3007,
    NetworkActivity = 4001,
    DnsActivity = 4003,
    WebResourcesActivity = 6001,
    ApiActivity = 6003,
}

impl OcsfClassUid {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1001 => Some(Self::FileSystemActivity),
            1007 => Some(Self::ProcessActivity),
            2004 => Some(Self::DetectionFinding),
            3001 => Some(Self::AccountChange),
            3002 => Some(Self::Authentication),
            3003 => Some(Self::AuthorizeSession),
            3004 => Some(Self::EntityManagement),
            3005 => Some(Self::UserAccessManagement),
            3006 => Some(Self::GroupManagement),
            3007 => Some(Self::UserManagement),
            4001 => Some(Self::NetworkActivity),
            4003 => Some(Self::DnsActivity),
            6001 => Some(Self::WebResourcesActivity),
            6003 => Some(Self::ApiActivity),
            _ => None,
        }
    }

    pub fn is_identity_cdc_lane(self) -> bool {
        matches!(
            self,
            Self::AccountChange
                | Self::EntityManagement
                | Self::UserAccessManagement
                | Self::GroupManagement
                | Self::UserManagement
                | Self::ApiActivity
        )
    }
}

/// Mandatory metadata extensions for forensic non-repudiation and per-source lag accounting (§1.2.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfMetadataExtensions {
    pub raw_sha256: String,
    pub source_event_time: DateTime<Utc>,
    pub source_received_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfMetadata {
    pub version: String,
    pub uid: String,
    pub source: String,
    #[serde(default)]
    pub source_account_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    pub extensions: OcsfMetadataExtensions,
}

/// OCSF `ai_operation` profile for LLM agent gateways and MCP PEPs (§1.2.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiOperationProfile {
    pub ai_model: Option<String>,
    pub ai_capability_kind: Option<String>, // tool | resource | prompt
    pub ai_capability_name: Option<String>,
    pub serving_system: Option<String>,
    pub transport: Option<String>,
    pub schema_digest: Option<String>,
    pub permission_result_id: Option<u32>,
    pub stop_reason_id: Option<u32>,
    #[serde(default)]
    pub delegation_chain: Vec<String>,
    /// Prompt text is strictly isolated through AWF feature extraction before any verdict prompt.
    pub message_context_ref: Option<String>,
}

/// Cryptographic / authoritative session & token lineage headers carried on edge usage events (§1.4 D2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CryptographicLineage {
    pub session_uid: Option<String>,
    pub parent_token_jti: Option<String>,
    pub token_jti: Option<String>,
    pub rfc8693_act_chain: Vec<String>,
    pub aws_source_identity: Option<String>,
    pub device_tpm_id: Option<String>,
    pub verified_itsm_ticket: Option<String>,
    pub resource_object_sha: Option<String>,
    pub source_asn: Option<u32>,
}

/// Normalized OCSF v1.10.0 Event Envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcsfEvent {
    pub class_uid: u32,
    pub activity_name: String,
    pub time: DateTime<Utc>,
    pub metadata: OcsfMetadata,
    pub actor_native_id: String,
    pub actor_kind: String,
    pub canonical_actor_uuid: Option<String>,
    pub target_native_id: Option<String>,
    pub target_canonical_id: Option<String>,
    pub target_kind: Option<String>,
    /// Cryptographically bound identity join keys ONLY (never attacker-writable strings).
    #[serde(default)]
    pub crypto_join_keys: HashMap<String, String>,
    /// Attacker-writable fields captured explicitly for Stage B isolation & feature extraction.
    #[serde(default)]
    pub untrusted_fields: HashMap<String, String>,
    /// Lineage proof attributes for D2 SHARED_HUB correlation.
    #[serde(default)]
    pub lineage: CryptographicLineage,
    /// Optional OCSF `ai_operation` profile payload.
    #[serde(default)]
    pub ai_operation: Option<AiOperationProfile>,
    /// Any vendor-specific attributes absent from pinned OCSF v1.10.0 MUST reside in `unmapped`.
    #[serde(default)]
    pub unmapped: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub is_mutating: bool,
    #[serde(default)]
    pub unmanaged_device: bool,
    #[serde(default)]
    pub is_new_asn: bool,
}

impl OcsfEvent {
    pub fn source_lag_seconds(&self) -> i64 {
        (self.metadata.extensions.source_received_at - self.metadata.extensions.source_event_time)
            .num_seconds()
            .max(0)
    }
}
