//! SMB2 dialects.

use std::fmt;

/// SMB2 protocol dialect ([MS-SMB2] 2.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Dialect {
    /// SMB 2.0.2.
    Smb202,
    /// SMB 2.1.
    Smb210,
    /// SMB 3.0.
    Smb300,
    /// SMB 3.0.2.
    Smb302,
    /// SMB 3.1.1.
    Smb311,
}

impl Dialect {
    /// Every dialect this crate implements, oldest first.
    pub const ALL: [Self; 5] = [Self::Smb202, Self::Smb210, Self::Smb300, Self::Smb302, Self::Smb311];

    /// Dialects offered by default: 2.1 and later.
    pub const DEFAULT: [Self; 4] = [Self::Smb210, Self::Smb300, Self::Smb302, Self::Smb311];

    /// Wire revision number.
    #[must_use]
    pub const fn revision(self) -> u16 {
        match self {
            Self::Smb202 => 0x0202,
            Self::Smb210 => 0x0210,
            Self::Smb300 => 0x0300,
            Self::Smb302 => 0x0302,
            Self::Smb311 => 0x0311,
        }
    }

    /// Parse a wire revision number. The wildcard `0x02FF` is not a dialect and returns `None`.
    #[must_use]
    pub const fn from_revision(revision: u16) -> Option<Self> {
        Some(match revision {
            0x0202 => Self::Smb202,
            0x0210 => Self::Smb210,
            0x0300 => Self::Smb300,
            0x0302 => Self::Smb302,
            0x0311 => Self::Smb311,
            _ => return None,
        })
    }

    /// SMB 3.x family: AES signing, encryption, key derivation.
    #[must_use]
    pub const fn is_smb3(self) -> bool {
        matches!(self, Self::Smb300 | Self::Smb302 | Self::Smb311)
    }
}

impl fmt::Display for Dialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r = self.revision();
        write!(f, "SMB {}.{}.{}", r >> 8, (r >> 4) & 0xF, r & 0xF)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revisions_round_trip_and_order() {
        for d in Dialect::ALL {
            assert_eq!(Dialect::from_revision(d.revision()), Some(d));
        }
        assert_eq!(Dialect::from_revision(0x02FF), None);
        assert!(Dialect::Smb311 > Dialect::Smb210);
        assert_eq!(Dialect::Smb302.to_string(), "SMB 3.0.2");
        assert!(!Dialect::Smb210.is_smb3());
    }
}
