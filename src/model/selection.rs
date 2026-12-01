use super::*;

/// Version selection is strict unless the caller explicitly opts in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionPolicy {
    /// Require all four identity dimensions to match.
    Exact,
    /// Choose the nearest measured version, retaining browser, OS and channel.
    /// Distance is lexicographic absolute numeric component difference, padded
    /// with zeroes, then precision difference. Ties prefer the lower version.
    NearestMeasured,
}

/// Auditable outcome of explicit version selection; no claim about unmeasured bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectionReport {
    /// Original request.
    pub requested: ProfileId,
    /// Identity actually returned.
    pub selected: ProfileId,
    /// Selected minus requested components, padded to four components.
    pub component_delta: [i64; 4],
    /// Whether the number of supplied version components differs.
    pub precision_changed: bool,
    /// True when a different measured identity was explicitly substituted.
    pub substituted: bool,
    /// Limits of this comparison; target fingerprints cannot be inferred.
    pub limitation: &'static str,
}

/// A selected immutable profile together with its mandatory difference report.
#[derive(Debug)]
pub struct Selection<'a> {
    /// The measured profile that will be used.
    pub profile: &'a Profile,
    /// Request-versus-selection differences.
    pub report: SelectionReport,
}

/// Coverage for one browser, OS and release channel, including absent captures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coverage {
    /// Requested browser family.
    pub browser: Browser,
    /// Requested operating system.
    pub os: Os,
    /// Requested channel.
    pub channel: Channel,
    /// Observed identities or an explicit reason why no profile exists.
    pub measured: Captured<Vec<ProfileId>>,
}

impl Registry {
    /// Explicit selection API. Nearest selection never crosses identity dimensions
    /// and never includes source-derived schema-v1 adapter entries.
    pub fn select(
        &self,
        requested: ProfileId,
        policy: SelectionPolicy,
    ) -> Result<Selection<'_>, ProfileError> {
        let profile = match policy {
            SelectionPolicy::Exact => self.get(requested)?,
            SelectionPolicy::NearestMeasured => self
                .ids()
                .filter(|id| same_dimensions(*id, requested))
                .filter_map(|id| self.get(id).ok())
                .filter(|p| p.data().schema == 2)
                .min_by_key(|p| {
                    let version = p.id().version;
                    (
                        distance(version, requested.version),
                        version
                            .components()
                            .len()
                            .abs_diff(requested.version.components().len()),
                        version,
                    )
                })
                .ok_or_else(|| ProfileError::Unavailable {
                    requested,
                    nearest: Vec::new(),
                })?,
        };
        let selected = profile.id();
        let mut component_delta = [0; 4];
        for (index, delta) in component_delta.iter_mut().enumerate() {
            *delta = i64::from(*selected.version.components().get(index).unwrap_or(&0))
                - i64::from(*requested.version.components().get(index).unwrap_or(&0));
        }
        Ok(Selection {
            profile,
            report: SelectionReport {
                requested,
                selected,
                component_delta,
                precision_changed: selected.version.components().len()
                    != requested.version.components().len(),
                substituted: requested != selected,
                limitation:
                    "Version distance only; differences in an unmeasured fingerprint are unknown",
            },
        })
    }

    /// Exhaustive coverage matrix for all supported OS and channel variants.
    /// Unavailable entries are diagnostics, never selectable placeholder profiles.
    pub fn coverage(&self) -> Vec<Coverage> {
        let mut result = Vec::new();
        for browser in [
            Browser::Chrome,
            Browser::Firefox,
            Browser::Safari,
            Browser::Edge,
            Browser::Opera,
        ] {
            for os in [Os::Windows, Os::Macos, Os::Linux, Os::Android, Os::Ios] {
                for channel in [
                    Channel::Stable,
                    Channel::Beta,
                    Channel::Dev,
                    Channel::Canary,
                    Channel::Nightly,
                    Channel::Esr,
                ] {
                    let ids: Vec<_> = self
                        .ids()
                        .filter(|id| self.get(*id).is_ok_and(|p| p.data().schema == 2))
                        .filter(|id| id.browser == browser && id.os == os && id.channel == channel)
                        .collect();
                    let measured = if ids.is_empty() {
                        Captured::NotCaptured(coverage_reason(browser, os, channel).into())
                    } else {
                        Captured::Observed(ids)
                    };
                    result.push(Coverage {
                        browser,
                        os,
                        channel,
                        measured,
                    });
                }
            }
        }
        result
    }
}

pub(super) fn distance(a: Version, b: Version) -> [u32; 4] {
    let mut result = [0; 4];
    for (index, item) in result.iter_mut().enumerate() {
        *item = a
            .components()
            .get(index)
            .unwrap_or(&0)
            .abs_diff(*b.components().get(index).unwrap_or(&0));
    }
    result
}

fn same_dimensions(a: ProfileId, b: ProfileId) -> bool {
    a.browser == b.browser && a.os == b.os && a.channel == b.channel
}

fn coverage_reason(browser: Browser, os: Os, channel: Channel) -> &'static str {
    if browser == Browser::Safari && os == Os::Ios {
        "Not measured on physical iOS: simulator-only TLS/HTTP1 evidence is excluded by its provenance; no accepted browser version/channel capture"
    } else if channel == Channel::Beta {
        "Not measured: no complete identity-bound beta capture in the supplied sources; candidate H2 observations do not establish a browser profile"
    } else {
        "Not measured: no browser/version/OS/channel capture in this registry; UA projections and adjacent versions are not measurements"
    }
}
