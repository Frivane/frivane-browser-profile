use super::ProfileError;
use std::{fmt, str::FromStr};

/// Browser family; measurements remain specific to version, OS and channel.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    /// Google Chrome.
    Chrome,
    /// Mozilla Firefox.
    Firefox,
    /// Apple Safari.
    Safari,
    /// Microsoft Edge.
    Edge,
    /// Opera.
    Opera,
}

/// Explicit client platform; never inferred from the machine running the library.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    /// Microsoft Windows.
    Windows,
    /// Apple macOS.
    Macos,
    /// GNU/Linux.
    Linux,
    /// Android.
    Android,
    /// Apple iOS.
    Ios,
}

/// Browser release channel; channels are separate registry identities.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Stable release.
    Stable,
    /// Beta release.
    Beta,
    /// Developer release.
    Dev,
    /// Canary release.
    Canary,
    /// Nightly release.
    Nightly,
    /// Extended support release.
    Esr,
}

/// Canonical numeric version with two to four components, preserving precision.
///
/// `157.0`, `157.0.0` and `157.0.0.0` are distinct identities. Numeric ordering
/// compares components first, then precision; it never compares decimal strings.
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct Version {
    components: [u32; 4],
    precision: u8,
}

impl Version {
    /// Construct a full four-component version.
    pub const fn new(major: u32, minor: u32, build: u32, patch: u32) -> Self {
        Self {
            components: [major, minor, build, patch],
            precision: 4,
        }
    }

    /// Borrow only the explicitly supplied numeric components.
    pub fn components(&self) -> &[u32] {
        &self.components[..usize::from(self.precision)]
    }
}

impl FromStr for Version {
    type Err = ProfileError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut components = [0; 4];
        let mut precision = 0;
        for (index, part) in value.split('.').enumerate() {
            if index >= 4
                || part.is_empty()
                || (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(ProfileError::Invalid(
                    "version must have 2..4 canonical numeric components".into(),
                ));
            }
            components[index] = part
                .parse()
                .map_err(|_| ProfileError::Invalid("version component exceeds u32".into()))?;
            precision += 1;
        }
        if precision < 2 {
            return Err(ProfileError::Invalid(
                "version requires at least two components".into(),
            ));
        }
        Ok(Self {
            components,
            precision,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, component) in self.components().iter().enumerate() {
            if index != 0 {
                f.write_str(".")?;
            }
            write!(f, "{component}")?;
        }
        Ok(())
    }
}

impl TryFrom<String> for Version {
    type Error = ProfileError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<Version> for String {
    fn from(value: Version) -> Self {
        value.to_string()
    }
}

/// Composite profile key. There is no default browser, platform or channel.
///
/// ```compile_fail
/// use frivane_browser_profile::{ProfileId, Version};
/// let id = ProfileId::new(Version::new(157, 0, 8103, 38));
/// ```
#[derive(
    Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct ProfileId {
    /// Browser family.
    pub browser: Browser,
    /// Exact numeric browser version.
    pub version: Version,
    /// Client operating system.
    pub os: Os,
    /// Release channel.
    pub channel: Channel,
}

impl ProfileId {
    /// Specify every selection dimension explicitly.
    pub const fn new(browser: Browser, version: Version, os: Os, channel: Channel) -> Self {
        Self {
            browser,
            version,
            os,
            channel,
        }
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?}/{}/{:?}/{:?}",
            self.browser, self.version, self.os, self.channel
        )
    }
}
