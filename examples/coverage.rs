use frivane_browser_profile::Registry;
fn main() {
    for entry in Registry::embedded().coverage() {
        println!("{entry:?}");
    }
}
