//! Tests that need an S3 endpoint, served by a local Versity Gateway.

mod cache;
mod client;
mod closes;
mod dirmove;
mod dirs;
mod faults;
pub(super) mod fixture;
mod gateway;
mod jobs;
mod list;
mod listings;
mod lookup;
mod lookups;
mod moves;
mod overlay;
pub(crate) mod proxy;
mod readonly;
mod reads;
mod recovery;
pub(super) mod share;
pub(super) mod uploads;
mod wire;
mod writes;
