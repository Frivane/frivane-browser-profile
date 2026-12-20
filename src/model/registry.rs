use super::*;
use std::{fmt, sync::OnceLock};

/// Explicit refusal with available alternatives; never a fallback selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileError {
    /// The exact key is absent. Alternatives are ordered by similarity.
    Unavailable {
        /// Unavailable requested key.
        requested: ProfileId,
        /// Up to eight closest available keys; no key is selected automatically.
        nearest: Vec<ProfileId>,
    },
    /// Explicit latest selection has no entry for these three dimensions.
    NoProfiles {
        /// Requested browser.
        browser: Browser,
        /// Requested operating system.
        os: Os,
        /// Requested release channel.
        channel: Channel,
        /// Available keys for diagnostics, never an implicit selection.
        available: Vec<ProfileId>,
    },
    /// Repeated composite key, even if the profile data are identical.
    Duplicate(ProfileId),
    /// Invalid schema, field or cross-protocol relationship.
    Invalid(String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable { requested, nearest } => write!(
                f,
                "profile {requested} unavailable; nearest available: {nearest:?}"
            ),
            Self::NoProfiles {
                browser,
                os,
                channel,
                available,
            } => write!(
                f,
                "no profiles for {browser:?}/{os:?}/{channel:?}; available: {available:?}"
            ),
            Self::Duplicate(id) => write!(f, "duplicate profile {id}"),
            Self::Invalid(message) => write!(f, "invalid profile: {message}"),
        }
    }
}

impl std::error::Error for ProfileError {}

/// Validated registry keyed by all four profile dimensions.
#[derive(Clone, Debug)]
pub struct Registry {
    entries: Vec<Profile>,
}

impl Registry {
    /// Build a registry, refusing duplicate keys. Empty registries are allowed.
    /// User-provided registries are data collections, not release attestations.
    pub fn new(mut entries: Vec<Profile>) -> Result<Self, ProfileError> {
        entries.sort_by_key(Profile::id);
        for pair in entries.windows(2) {
            if pair[0].id() == pair[1].id() {
                return Err(ProfileError::Duplicate(pair[0].id()));
            }
        }
        Ok(Self { entries })
    }

    /// Only the measured Chrome 157.0.8103.38 baseline on Linux and macOS.
    /// Historical test observations never enter exact or nearest selection.
    pub fn embedded() -> &'static Self {
        static REGISTRY: OnceLock<Registry> = OnceLock::new();
        REGISTRY.get_or_init(|| {
            Self::new(super::measured::profiles()).expect("validated bundled typed profile")
        })
    }

    /// Exact lookup. Missing keys produce diagnostics without choosing another.
    pub fn get(&self, id: ProfileId) -> Result<&Profile, ProfileError> {
        self.entries
            .binary_search_by_key(&id, Profile::id)
            .map(|index| &self.entries[index])
            .map_err(|_| ProfileError::Unavailable {
                requested: id,
                nearest: self.nearest(id),
            })
    }

    /// Explicit opt-in latest version for exactly this browser, OS and channel.
    /// Never crosses any of these dimensions and never uses host platform state.
    pub fn latest(
        &self,
        browser: Browser,
        os: Os,
        channel: Channel,
    ) -> Result<&Profile, ProfileError> {
        self.entries
            .iter()
            .filter(|p| {
                let id = p.id();
                id.browser == browser && id.os == os && id.channel == channel
            })
            .max_by_key(|p| p.id().version)
            .ok_or_else(|| ProfileError::NoProfiles {
                browser,
                os,
                channel,
                available: self.ids().collect(),
            })
    }

    /// Available identities in deterministic composite-key order.
    pub fn ids(&self) -> impl Iterator<Item = ProfileId> + '_ {
        self.entries.iter().map(Profile::id)
    }

    fn nearest(&self, requested: ProfileId) -> Vec<ProfileId> {
        let mut ids: Vec<_> = self.ids().collect();
        ids.sort_by_key(|id| {
            let distance = super::selection::distance(id.version, requested.version);
            (
                id.browser != requested.browser,
                id.os != requested.os,
                id.channel != requested.channel,
                distance,
                *id,
            )
        });
        ids.truncate(8);
        ids
    }
}
