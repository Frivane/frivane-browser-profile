//! Browser families, client OS, request kinds and the per-family rules trait
//! (interface v1, v1.1, v1.1a and v1.1b of the browsers line).

use serde::Deserialize;


#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Chrome,
    Edge,
    Opera,
    Firefox,
    Safari,
}

impl Family {
    pub const fn engine(self) -> Engine {
        match self {
            Family::Chrome | Family::Edge | Family::Opera => Engine::Chromium,
            Family::Firefox => Engine::Gecko,
            Family::Safari => Engine::WebKit,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// Engine family used to dispatch schema rules.
pub enum Engine {
    /// Chrome, Edge and Opera.
    Chromium,
    /// Firefox.
    Gecko,
    /// Safari.
    WebKit,
}

/// Client OS supplied in the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientOs {
    Windows,
    Macos,
    Linux,
    Android,
    Ios,
}



#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Quic,
}

/// Family admission on an OS. `Pending` is allowed but not qualified (as
/// Chrome on Android today); `Refused` fails before any handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsAdmission {
    Pending,
    Refused,
}

/// The request kind selects the header order and the H2 priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    Navigation,
    FetchPost,
    Connect,
    /// v1.1b (Edge and Opera capture): GET, `sec-fetch-dest: image`.
    Image,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}
