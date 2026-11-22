//! Hook-side transport.
//!
//! The channel itself lives in `protocol::client` so any in-process consumer can
//! use the very same attach/handshake/correlation code; this module is only the
//! re-export surface the stubs call, which keeps the call sites short.

pub use protocol::client::{
    adopt, adopt_as, armed, attach, broker_handle, broker_std, dead, open_object, open_process,
    process_from_section,
};
