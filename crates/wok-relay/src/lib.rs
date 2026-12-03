//! Transport-neutral Nostr relay core.

#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]

pub mod abuse;
pub mod capabilities;
pub mod config;
pub mod metrics;
pub mod moderation;
pub mod plugin;
pub mod protocol;
pub mod restrict;
pub mod rlimit;
pub mod server;
pub mod source;

pub use abuse::{ConnectionRefusal, ConnectionSlot};
pub use capabilities::{
    relay_capabilities, supported_nips, CapabilityCondition, NipId, RelayCapability,
    RELAY_CAPABILITY_CATALOG,
};
pub use config::{AccessPolicy, Config, EphemeralPersistence, Preset, StrfryConfigTranslation};
pub use moderation::{
    is_member, management_level, ManagementCmd, ManagementLevel, Role, WriteGrant,
};
pub use protocol::{ClientCommand, EoseHints, RelayMessage};
pub use rlimit::apply_nofiles_limit;
pub use server::{
    start, start_without_maintenance, BackupError, BoundAddresses, ConnectionGuard, HeldMessages,
    Outbound, OutboundFrame, RelayHandle, HELD_MESSAGE_OVERHEAD,
};
pub use source::TransportSource;
