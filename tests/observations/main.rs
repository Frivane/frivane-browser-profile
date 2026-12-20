//! Non-release samples used only to test the offline verifier.
use frivane_browser_profile::*;
use std::sync::OnceLock;

mod browser_lines;
#[path = "../../src/model/chrome.rs"]
mod chrome;
mod measured;
mod quic_adapter;
mod requests;
mod tests_measured;

fn observations() -> &'static Registry {
    static ALL: OnceLock<Registry> = OnceLock::new();
    ALL.get_or_init(|| Registry::new(measured::profiles()).unwrap())
}

#[test]
fn only_the_exact_baseline_is_distributed() {
    let packaged = Registry::embedded();
    assert_eq!(packaged.ids().count(), 2);
    for id in observations().ids() {
        let baseline = id.browser == Browser::Chrome
            && id.version == Version::new(157, 0, 8103, 38)
            && id.channel == Channel::Stable
            && matches!(id.os, Os::Linux | Os::Macos);
        assert_eq!(packaged.get(id).is_ok(), baseline);
        if baseline {
            assert_eq!(packaged.get(id), observations().get(id));
        }
    }
}
