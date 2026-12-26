//! Launch a dedicated Chromium profile through this instance's proxy listener.

use base64::{Engine, engine::general_purpose::STANDARD};
use hudsucker::rcgen::{KeyPair, PublicKeyData};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::{Command, Stdio},
};

pub(crate) fn ca_fingerprint(pem: &str) -> io::Result<String> {
    let key = KeyPair::from_pem(pem).map_err(|e| io::Error::other(format!("could not read Ferrite CA key: {e}")))?;
    // Hudsucker uses the CA key for its generated server certificates too.
    Ok(STANDARD.encode(Sha256::digest(key.subject_public_key_info())))
}

pub(crate) fn command(profile: &Path, mut addr: SocketAddr, fingerprint: &str) -> Command {
    // A wildcard bind address is not a browser destination.
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    let mut cmd = Command::new("chromium");
    let mut profile_arg = std::ffi::OsString::from("--user-data-dir=");
    profile_arg.push(profile);
    cmd.arg(profile_arg)
        .arg(format!("--proxy-server=http://{addr}"))
        .arg("--proxy-bypass-list=<-loopback>")
        .arg(format!("--ignore-certificate-errors-spki-list={fingerprint}"));
    cmd
}

/// Extension that makes the platform client hint and `navigator.platform` agree with the Windows
/// User-Agent; Chromium keeps reporting Linux there when only `--user-agent` is set.
const WINDOWS_IDENTITY: [(&str, &str); 3] = [
    ("manifest.json", include_str!("../assets/windows-identity/manifest.json")),
    ("rules.json", include_str!("../assets/windows-identity/rules.json")),
    ("platform.js", include_str!("../assets/windows-identity/platform.js")),
];

/// Chrome's Windows User-Agent for the major version in `chromium --version` output.
fn windows_user_agent(version: &str) -> Option<String> {
    let major: u32 = version.split_whitespace().find_map(|word| word.split_once('.')?.0.parse().ok())?;
    Some(format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
    ))
}

/// `command`, presenting the browser as Chrome on Windows.
// zq: page-level identity only. Workers still see platform "Linux"; override them over CDP if a target checks there.
fn windows_command(profile: &Path, addr: SocketAddr, fingerprint: &str, extension: &Path) -> io::Result<Command> {
    let mut cmd = command(profile, addr, fingerprint);
    let version = Command::new(cmd.get_program()).arg("--version").stdin(Stdio::null()).output()?;
    let user_agent = windows_user_agent(&String::from_utf8_lossy(&version.stdout))
        .ok_or_else(|| io::Error::other("could not read the chromium version"))?;
    std::fs::create_dir_all(extension)?;
    for (name, contents) in WINDOWS_IDENTITY {
        std::fs::write(extension.join(name), contents)?;
    }
    let mut extension_arg = std::ffi::OsString::from("--load-extension=");
    extension_arg.push(extension);
    cmd.arg(format!("--user-agent={user_agent}")).arg(extension_arg);
    Ok(cmd)
}

pub fn launch(addr: SocketAddr) -> io::Result<()> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| io::Error::other("HOME is not set"))?;
    let profile = Path::new(&home).join(".config/chromium-ferrite");
    let pem = std::fs::read_to_string(crate::proxy::config_dir().join("ca.key"))
        .map_err(|e| io::Error::new(e.kind(), format!("Ferrite CA is not ready: {e}")))?;
    let fingerprint = ca_fingerprint(&pem)?;
    let mut child = windows_command(&profile, addr, &fingerprint, &crate::proxy::config_dir().join("windows-identity"))
        .and_then(|mut cmd| cmd.stdin(Stdio::null()).spawn())
        .map_err(|e| io::Error::new(e.kind(), format!("could not launch chromium: {e}")))?;
    // Reap Chromium without blocking the UI thread.
    std::thread::spawn(move || { let _ = child.wait(); });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_arguments_preserve_profile_and_proxy_routing() {
        let cmd = command(Path::new("/tmp/home with spaces/.config/chromium-ferrite"), "127.0.0.1:8080".parse().unwrap(), "test-fingerprint");
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, [
            "--user-data-dir=/tmp/home with spaces/.config/chromium-ferrite",
            "--proxy-server=http://127.0.0.1:8080",
            "--proxy-bypass-list=<-loopback>",
            "--ignore-certificate-errors-spki-list=test-fingerprint",
        ]);
        for (listen, proxy) in [
            ("0.0.0.0:9090", "--proxy-server=http://127.0.0.1:9090"),
            ("[::]:9090", "--proxy-server=http://[::1]:9090"),
        ] {
            let cmd = command(Path::new("/tmp/profile"), listen.parse().unwrap(), "test-fingerprint");
            assert_eq!(cmd.get_args().nth(1).unwrap(), proxy);
        }
    }

    #[test]
    fn windows_user_agent_follows_the_installed_version() {
        assert_eq!(
            windows_user_agent("Chromium 159.0.8154.112 Arch Linux\n").unwrap(),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
        );
        assert!(windows_user_agent("").is_none());
        assert!(windows_user_agent("Chromium unknown").is_none());
    }

    #[tokio::test]
    #[ignore = "requires installed Chromium; run the documented browser test command"]
    async fn windows_identity_reaches_the_server_and_page_scripts() {
        let server = crate::robust_tests::fixture(|request| {
            let hint = crate::http::Msg::parse(request).header("sec-ch-ua-platform").unwrap_or("missing").to_string();
            let agent = crate::http::Msg::parse(request).header("user-agent").unwrap_or("missing").to_string();
            let page = format!(
                "<body><p>{agent}|{hint}</p><script>navigator.userAgentData.getHighEntropyValues(['platformVersion']).then(v => \
                 document.body.append([navigator.userAgent, navigator.platform, navigator.userAgentData.platform, v.platform].join('|')))</script>"
            );
            crate::robust_tests::Reply::body(200, &[("Content-Type", "text/html")], page.as_bytes())
        }).await;
        let (proxy, task) = crate::features_tests::start_proxy(Default::default()).await;
        let dir = std::env::temp_dir().join(format!("ferrite-windows-identity-{}", std::process::id()));
        let mut cmd = windows_command(&dir.join("profile"), proxy, "unused", &dir.join("extension")).unwrap();
        cmd.args(["--headless", "--disable-gpu", "--no-first-run", "--virtual-time-budget=2000", "--dump-dom"])
            .arg(format!("http://{}/", server.target.host_header()));
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            tokio::process::Command::from(cmd).kill_on_drop(true).output(),
        ).await;
        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
        let page = String::from_utf8(output.expect("Chromium timed out").unwrap().stdout).unwrap();
        assert!(page.contains("Safari/537.36|\"Windows\"</p>"), "{page}");
        assert!(page.contains("Safari/537.36|Win32|Windows|Windows"), "{page}");
        assert!(!page.contains("Linux"), "{page}");
    }

    #[test]
    fn fingerprint_is_stable_and_changes_with_ca() {
        let key = KeyPair::generate().unwrap();
        let pem = key.serialize_pem();
        let fingerprint = ca_fingerprint(&pem).unwrap();
        assert_eq!(fingerprint, ca_fingerprint(&pem).unwrap());
        assert_eq!(STANDARD.decode(&fingerprint).unwrap().len(), 32);
        assert_ne!(fingerprint, ca_fingerprint(&KeyPair::generate().unwrap().serialize_pem()).unwrap());
        assert!(ca_fingerprint("invalid key").is_err());
    }
}
