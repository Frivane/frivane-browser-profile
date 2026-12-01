//! CI entry point. Errors=2, mismatch=1, incomplete strict reference=3, match=0.
#![forbid(unsafe_code)]
use crate::verify::{adapter, capture, verify, Provenance, Reference, Result, MAX_INPUT};
use std::{env, fs, io::Read, process::ExitCode};

fn read(path: &str) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(|_| "cannot open input")?;
    let mut bytes = Vec::new();
    file.take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read input")?;
    if bytes.len() > MAX_INPUT {
        return Err("input exceeds limit".into());
    }
    Ok(bytes)
}
fn run(args: Vec<String>) -> Result<u8> {
    if args.first().is_some_and(|s| s == "typed") {
        return typed(&args[1..]);
    }
    if args.first().is_some_and(|s| s == "import") {
        if args.len() < 4 || args.len() > 5 {
            return Err(
                "usage: verify import capture.pcap provenance.json FLOW_INDEX [--keylog=PATH]"
                    .into(),
            );
        }
        let provenance: Provenance =
            serde_json::from_slice(&read(&args[2])?).map_err(|_| "invalid provenance JSON")?;
        let i: usize = args[3].parse().map_err(|_| "invalid flow index")?;
        let flows = capture::read_capture(&read(&args[1])?)?;
        let flow = flows.get(i).ok_or("flow index not present")?;
        let reference = if let Some(option) = args.get(4) {
            let path = option
                .strip_prefix("--keylog=")
                .ok_or("unknown import option")?;
            let mut bytes = read(path)?;
            let text = std::str::from_utf8(&bytes).map_err(|_| "invalid key log text")?;
            let log = crate::verify::secrets::KeyLog::parse(text)?;
            zeroize::Zeroize::zeroize(&mut bytes);
            flow.reference_decrypted(provenance, &log, 0)?
        } else {
            flow.reference(provenance)?
        };
        println!("{}", reference.to_json()?);
        return Ok(0);
    }
    Err("usage: verify typed ... | import ...".into())
}
fn typed(args: &[String]) -> Result<u8> {
    use crate::{Browser, Channel, Os, ProfileId, Registry};
    if args.len() < 5 {
        return Err("usage: verify typed reference.json chrome VERSION linux stable [--no-sni] [--json] [--strict]".into());
    }
    let browser = match args[1].as_str() {
        "chrome" => Browser::Chrome,
        "firefox" => Browser::Firefox,
        "safari" => Browser::Safari,
        "edge" => Browser::Edge,
        "opera" => Browser::Opera,
        _ => return Err("unknown browser".into()),
    };
    let version = args[2].parse().map_err(|_| "invalid browser version")?;
    let os = match args[3].as_str() {
        "windows" => Os::Windows,
        "macos" => Os::Macos,
        "linux" => Os::Linux,
        "android" => Os::Android,
        "ios" => Os::Ios,
        _ => return Err("unknown OS".into()),
    };
    let channel = match args[4].as_str() {
        "stable" => Channel::Stable,
        "beta" => Channel::Beta,
        "dev" => Channel::Dev,
        "canary" => Channel::Canary,
        "nightly" => Channel::Nightly,
        "esr" => Channel::Esr,
        _ => return Err("unknown channel".into()),
    };
    let mut sni = true;
    let mut json = false;
    let mut strict = false;
    for flag in &args[5..] {
        match flag.as_str() {
            "--no-sni" => sni = false,
            "--json" => json = true,
            "--strict" => strict = true,
            _ => return Err("unknown typed CLI option".into()),
        }
    }
    let profile = Registry::embedded()
        .get(ProfileId::new(browser, version, os, channel))
        .map_err(|e| e.to_string())?;
    let expected = adapter::typed::profile(profile, sni)?;
    let reference = Reference::from_json(&read(&args[0])?)?;
    let report = verify(&expected, &reference)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|_| "report encoding")?
        );
    } else {
        print!("{}", report.text());
    }
    Ok(report.exit_code(strict))
}

/// Run the offline CLI using process arguments.
pub fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}
