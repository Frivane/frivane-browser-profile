use super::*;

/// Required provenance of the primary profile measurement.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    /// Public fixture name, measurement reference, or source document identifier.
    pub source: String,
    /// Calendar date in YYYY-MM-DD format.
    pub measured_on: String,
    /// Browser actually measured.
    pub browser: Browser,
    /// Full measured browser version, including supplied precision.
    pub version: Version,
    /// Operating system of the measured browser.
    pub os: Os,
}

/// Mutable input to validated construction and the versioned serialization DTO.
///
/// `Profile::new` and serde deserialization of `Profile` validate this data.
/// Deserializing this DTO alone deliberately does not confer validation.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileData {
    /// Stable typed data schema; must be 1 (legacy adapter) or 2 (measured data).
    pub schema: u32,
    /// Explicit browser, version, OS and release channel.
    pub id: ProfileId,
    /// Primary measurement provenance, matching the identity.
    pub provenance: Provenance,
    /// Source content identity when available (not an authenticity assertion).
    pub source_content_id: Option<String>,
    /// TCP ClientHello.
    pub tls: ClientHello,
    /// HTTP/2 settings; None when unmeasured in schema 2; ALPN alone is not a capture.
    pub http2: Option<Http2>,
    /// QUIC/HTTP3 offer and parameters, if supported by this profile.
    pub quic: Option<Quic>,
    /// Ordinary headers in measured emission order for the documented request.
    pub headers: Vec<Header>,
    /// Explicit measurement gaps and scope of inherited legacy values.
    pub not_captured: Vec<String>,
    /// Schema-v2 evidence. Required for schema 2; absent on the legacy adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurements: Option<Measurements>,
}

/// An internally consistent, immutable profile; selection never fills missing data.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "ProfileData", into = "ProfileData")]
pub struct Profile(ProfileData);

impl Profile {
    /// Validate the entire profile, including protocol and provenance relationships.
    pub fn new(data: ProfileData) -> Result<Self, ProfileError> {
        super::check::validate(&data)?;
        Ok(Self(data))
    }

    /// The exact composite selection key.
    pub fn id(&self) -> ProfileId {
        self.0.id
    }
    /// Required measurement origin.
    pub fn provenance(&self) -> &Provenance {
        &self.0.provenance
    }
    /// TCP ClientHello.
    pub fn tls(&self) -> &ClientHello {
        &self.0.tls
    }
    /// HTTP/2 connection and request settings.
    pub fn http2(&self) -> Option<&Http2> {
        self.0.http2.as_ref()
    }
    /// QUIC/HTTP3 data, with a separate TLS offer.
    pub fn quic(&self) -> Option<&Quic> {
        self.0.quic.as_ref()
    }
    /// Ordered ordinary request headers and their value provenance.
    pub fn headers(&self) -> &[Header] {
        &self.0.headers
    }
    /// Detailed measurements; legacy schema 1 has no field-level evidence.
    pub fn measurements(&self) -> Option<&Measurements> {
        self.0.measurements.as_ref()
    }
    /// All validated data through an immutable view.
    pub fn data(&self) -> &ProfileData {
        &self.0
    }
    /// Consume the validated wrapper to edit and revalidate its data.
    pub fn into_data(self) -> ProfileData {
        self.0
    }
}

impl TryFrom<ProfileData> for Profile {
    type Error = ProfileError;
    fn try_from(data: ProfileData) -> Result<Self, Self::Error> {
        Self::new(data)
    }
}

impl From<Profile> for ProfileData {
    fn from(profile: Profile) -> Self {
        profile.into_data()
    }
}
