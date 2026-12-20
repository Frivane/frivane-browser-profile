use super::*;

#[test]
fn empty_platform_hint_does_not_assert_a_different_identity() {
    let id = ProfileId::new(
        Browser::Edge,
        Version::new(95, 0, 1020, 40),
        Os::Linux,
        Channel::Stable,
    );
    assert!(super::check::identity_value("sec-ch-ua-platform", "", &id).is_ok());
    assert!(super::check::identity_value("sec-ch-ua-platform", "\"Linux\"", &id).is_ok());
    assert!(super::check::identity_value("sec-ch-ua-platform", "\"macOS\"", &id).is_err());
}
