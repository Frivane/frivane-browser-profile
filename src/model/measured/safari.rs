//! Measured safari populations; no version or OS projection.
use super::*;
mod v26;

const LOADERS: &[fn() -> Vec<Profile>] = &[v26::profiles];

pub(super) fn profiles() -> Vec<Profile> {
    LOADERS.iter().flat_map(|load| load()).collect()
}
