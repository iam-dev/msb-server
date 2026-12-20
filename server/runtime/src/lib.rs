//! Runtime boundary for the server and its integration tests.

mod fake;
#[cfg(feature = "sdk")]
mod sdk;
mod types;
mod validate;

pub use fake::FakeRuntime;
#[cfg(feature = "sdk")]
pub use sdk::MicrosandboxRuntime;
pub use types::*;
pub use validate::{image_reference_digest, image_reference_key};
