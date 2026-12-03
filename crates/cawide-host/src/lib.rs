//! Cawide Host
//!
//! Foundational daemon host engine for Cawide remote vibe coding.

pub mod agent;
pub mod auth;
pub mod cloud;
pub mod daemon;
pub mod devices;
pub mod forge;
pub mod net;
pub mod ports;
pub mod power;
pub mod profile;
pub mod pty;
pub mod push;
pub mod rpc;
pub mod ui;
pub mod update;
pub mod watch;
pub mod web;
pub use auth::{
    AccountLink, AuthError, AuthorizedEntry, AuthorizedKeysStore, KeySource, PairingManager,
    PairingTicket,
};
pub use pty::{
    AttachStart, PtyError, PtySession, PtySpawnOptions, SessionOutput, SliceResult, Utf8RingBuffer,
    BROADCAST_CHANNEL_CAPACITY, DEFAULT_RING_BUFFER_CAPACITY, MAX_REPLAY_BYTES,
    SNAPSHOT_MODE_BASELINE, SNAPSHOT_SCROLLBACK_LINES,
};

#[cfg(test)]
pub(crate) mod test_env {
    use parking_lot::{Mutex, MutexGuard};
    use std::ffi::{OsStr, OsString};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) struct EnvGuard {
        saved: Vec<(&'static str, Option<OsString>)>,
        _lock: MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        pub(crate) fn lock() -> Self {
            Self {
                saved: Vec::new(),
                _lock: ENV_LOCK.lock(),
            }
        }

        pub(crate) fn set(&mut self, key: &'static str, val: impl AsRef<OsStr>) {
            self.save(key);
            std::env::set_var(key, val);
        }

        pub(crate) fn remove(&mut self, key: &'static str) {
            self.save(key);
            std::env::remove_var(key);
        }

        fn save(&mut self, key: &'static str) {
            if !self.saved.iter().any(|(k, _)| *k == key) {
                self.saved.push((key, std::env::var_os(key)));
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, prev) in self.saved.drain(..).rev() {
                match prev {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}
