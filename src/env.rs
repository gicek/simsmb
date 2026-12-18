//! Randomness and time supplied by the caller.

use crate::Result;
use std::time::SystemTime;

/// Source of cryptographic randomness and wall-clock time.
///
/// `fill_random` must use a cryptographically secure generator: its output becomes NTLM client challenges,
/// exported session keys, pre-authentication salts and encryption nonce prefixes.
pub trait Environment: Send {
    /// Fill `buf` with cryptographically secure random bytes.
    ///
    /// # Errors
    /// Returns [`crate::Error::Random`] if no randomness is available.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()>;

    /// Current wall-clock time. Used for the NTLMv2 timestamp when the server does not provide one.
    fn now(&self) -> SystemTime;
}

/// Operating-system randomness (`getrandom`) and [`SystemTime::now`].
#[cfg(feature = "getrandom")]
#[cfg_attr(docsrs, doc(cfg(feature = "getrandom")))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemEnvironment;

#[cfg(feature = "getrandom")]
impl Environment for SystemEnvironment {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        getrandom::fill(buf).map_err(|_| crate::Error::Random)
    }

    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

impl<E: Environment + ?Sized> Environment for &mut E {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        (**self).fill_random(buf)
    }

    fn now(&self) -> SystemTime {
        (**self).now()
    }
}

impl<E: Environment + ?Sized> Environment for Box<E> {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        (**self).fill_random(buf)
    }

    fn now(&self) -> SystemTime {
        (**self).now()
    }
}

/// Deterministic environment for tests: a SHA-256 counter-mode stream and a fixed clock.
#[cfg(any(test, feature = "testing"))]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
#[derive(Clone, Debug)]
pub struct FixedEnvironment {
    seed: [u8; 32],
    counter: u64,
    now: SystemTime,
}

#[cfg(any(test, feature = "testing"))]
impl FixedEnvironment {
    /// Deterministic stream derived from `seed`, reporting `now` as the time. Never use outside tests.
    #[must_use]
    pub fn new(seed: u64, now: SystemTime) -> Self {
        use sha2::Digest;
        Self { seed: sha2::Sha256::digest(seed.to_le_bytes()).into(), counter: 0, now }
    }
}

#[cfg(any(test, feature = "testing"))]
impl Environment for FixedEnvironment {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<()> {
        use sha2::Digest;
        for chunk in buf.chunks_mut(32) {
            let block = sha2::Sha256::new().chain_update(self.seed).chain_update(self.counter.to_le_bytes()).finalize();
            self.counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }

    fn now(&self) -> SystemTime {
        self.now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_environment_is_deterministic_and_distinct() {
        let mut a = FixedEnvironment::new(1, SystemTime::UNIX_EPOCH);
        let mut b = FixedEnvironment::new(1, SystemTime::UNIX_EPOCH);
        let (mut x, mut y) = ([0; 40], [0; 40]);
        a.fill_random(&mut x).unwrap();
        b.fill_random(&mut y).unwrap();
        assert_eq!(x, y);
        a.fill_random(&mut x).unwrap();
        assert_ne!(x, y);
    }

    #[cfg(feature = "getrandom")]
    #[test]
    fn system_environment_fills() {
        let mut buf = [0; 32];
        SystemEnvironment.fill_random(&mut buf).unwrap();
        assert_ne!(buf, [0; 32]);
    }
}
