//! All inputs in this directory are unqualified, repository-only fixtures.
use frivane_browser_profile::schema2::{parse_profile, Engine};
use frivane_browser_profile::{Browser, Registry};

const CANDIDATES: &[(&str, Browser, Engine)] = &[
    (
        include_str!("edge-157.0.4341.60.toml"),
        Browser::Edge,
        Engine::Chromium,
    ),
    (
        include_str!("opera-140.0.6074.18.toml"),
        Browser::Opera,
        Engine::Chromium,
    ),
    (
        include_str!("firefox-160.0.toml"),
        Browser::Firefox,
        Engine::Gecko,
    ),
    (
        include_str!("safari-26.3.1.toml"),
        Browser::Safari,
        Engine::WebKit,
    ),
];

#[test]
fn validation_does_not_authorize_a_release() {
    for &(text, browser, engine) in CANDIDATES {
        let p = parse_profile(text).unwrap();
        assert_eq!(p.browser(), browser);
        assert_eq!(p.engine(), engine);
        assert!(!p.claims_qualification());
        p.validate_family().unwrap();
        assert!(p.matches_reference(&p));
        let changed =
            parse_profile(&text.replace("qualified = false", "qualified = true")).unwrap();
        assert!(changed.claims_qualification());
        assert!(!p.matches_reference(&changed));
        assert!(Registry::embedded().ids().all(|id| id.browser != browser));
    }
}

#[test]
fn reject_inconsistent_family_fields_after_structural_validation() {
    for &(text, _, _) in CANDIDATES {
        let mut doc: toml::Value = toml::from_str(text).unwrap();
        doc["identity"]["major"] = toml::Value::Integer(999);
        let candidate = parse_profile(&toml::to_string(&doc).unwrap()).unwrap();
        assert!(candidate.validate_family().is_err());
        assert!(!candidate.matches_reference(&parse_profile(text).unwrap()));
    }
}

#[test]
fn deferred_esr_groups_stay_unsupported() {
    let source = include_str!("firefox-153.7.0.toml");
    for qualified in [false, true] {
        let text = source.replace("qualified = false", &format!("qualified = {qualified}"));
        let error = parse_profile(&text).unwrap_err();
        assert!(error.to_string().contains("unknown group ffdhe2048"));
    }
}
