//! Certificate trust and subprocess settings, without changing the proxy's environment.
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    ffi::{CString, OsStr, OsString},
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
};

fn accessible(path: &Path, mode: libc::c_int) -> bool {
    CString::new(path.as_os_str().as_bytes()).is_ok_and(|path| {
        // access only inspects the calling user's permissions; it changes no state.
        unsafe { libc::access(path.as_ptr(), mode) == 0 }
    })
}

fn executable(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join(name))
                .collect::<Vec<_>>()
        })
        .find(|path| path.is_file() && accessible(path, libc::X_OK))
}

fn run(args: &[OsString], administrator: bool) -> Result<()> {
    // Only this explicit installation command escalates. Hook environments never
    // install trust, and no global environment mutation leaks into other tasks.
    let sudo = administrator && unsafe { libc::geteuid() } != 0;
    let mut command = if sudo {
        let sudo =
            executable("sudo").context("Installing system certificate trust requires sudo")?;
        let mut command = Command::new(sudo);
        command.args(args);
        command
    } else {
        let mut command = Command::new(&args[0]);
        command.args(&args[1..]);
        command
    };
    let output = command
        .output()
        .with_context(|| format!("Running {}", args[0].to_string_lossy()))?;
    if !output.status.success() {
        let detail = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        bail!(
            "{} failed: {}",
            if sudo {
                OsStr::new("sudo")
            } else {
                Path::new(&args[0]).file_name().unwrap_or(&args[0])
            }
            .to_string_lossy(),
            String::from_utf8_lossy(detail).trim()
        );
    }
    Ok(())
}

fn arguments(items: &[&OsStr]) -> Vec<OsString> {
    items.iter().map(|item| item.to_os_string()).collect()
}

fn certificate(path: &Path) -> Result<pem::Pem> {
    let certificate = pem::parse(fs::read(path)?)?;
    if certificate.tag() != "CERTIFICATE" {
        bail!("Expected a PEM certificate: {}", path.display());
    }
    x509_parser::parse_x509_certificate(certificate.contents())
        .map_err(|error| anyhow::anyhow!("Invalid certificate: {error}"))?;
    Ok(certificate)
}

pub fn install_ca(path: &Path) -> Result<usize> {
    let cert = certificate(path)?;
    // Independent proxy data directories have independent authorities. Naming by
    // fingerprint preserves trust for every authority already installed.
    let fingerprint = hex::encode(Sha256::digest(cert.contents()));
    let name = format!("archivebox-proxy-{}", &fingerprint[..16]);
    if cfg!(target_os = "macos") {
        run(
            &arguments(&[
                "security".as_ref(),
                "add-trusted-cert".as_ref(),
                "-d".as_ref(),
                "-r".as_ref(),
                "trustRoot".as_ref(),
                "-k".as_ref(),
                "/Library/Keychains/System.keychain".as_ref(),
                path.as_os_str(),
            ]),
            true,
        )?;
        run(
            &arguments(&[
                "security".as_ref(),
                "verify-cert".as_ref(),
                "-c".as_ref(),
                path.as_os_str(),
                "-p".as_ref(),
                "basic".as_ref(),
                "-l".as_ref(),
                "-L".as_ref(),
            ]),
            false,
        )?;
    } else if cfg!(target_os = "linux") {
        let (target, refresh, bundle) = if executable("update-ca-trust").is_some() {
            (
                Path::new("/etc/pki/ca-trust/source/anchors").join(format!("{name}.pem")),
                vec!["update-ca-trust".into(), "extract".into()],
                "/etc/pki/tls/certs/ca-bundle.crt",
            )
        } else if executable("update-ca-certificates").is_some() {
            (
                Path::new("/usr/local/share/ca-certificates").join(format!("{name}.crt")),
                vec!["update-ca-certificates".into()],
                "/etc/ssl/certs/ca-certificates.crt",
            )
        } else {
            bail!(
                "Install your distribution's ca-certificates package, then run --install-ca again"
            );
        };
        run(
            &arguments(&[
                "install".as_ref(),
                "-m".as_ref(),
                "0644".as_ref(),
                path.as_os_str(),
                target.as_os_str(),
            ]),
            true,
        )?;
        run(&refresh, true)?;
        // Verify the actual refreshed OS bundle, not SSL_CERT_FILE inherited
        // from a previous proxy hook invocation.
        if !pem::parse_many(fs::read(bundle)?)?
            .iter()
            .any(|root| root.contents() == cert.contents())
        {
            bail!("Certificate was not added to the system trust bundle");
        }
    } else {
        bail!("Automatic certificate trust supports macOS and Linux");
    }

    let certutil = executable("certutil").or_else(|| {
        if cfg!(target_os = "macos") {
            [
                "/opt/homebrew/opt/nss/bin/certutil",
                "/usr/local/opt/nss/bin/certutil",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| accessible(path, libc::X_OK))
        } else {
            None
        }
    });
    let Some(certutil) = certutil else {
        return Ok(0);
    };
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")?;
    let mut profiles = BTreeSet::from([
        home.join(".pki/nssdb"),
        home.join("snap/chromium/current/.pki/nssdb"),
        PathBuf::from("/etc/pki/nssdb"),
    ]);
    for directory in [
        ".mozilla/firefox",
        "snap/firefox/common/.mozilla/firefox",
        "Library/Application Support/Firefox/Profiles",
    ] {
        match fs::read_dir(home.join(directory)) {
            Ok(entries) => {
                for entry in entries {
                    profiles.insert(entry?.path());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let mut installed = 0;
    for profile in profiles {
        let (kind, db) = if profile.join("cert9.db").is_file() {
            ("sql", profile.join("cert9.db"))
        } else {
            ("dbm", profile.join("cert8.db"))
        };
        if !db.is_file() {
            continue;
        }
        let database = format!("{kind}:{}", profile.display());
        let administrator =
            !accessible(&profile, libc::W_OK | libc::X_OK) || !accessible(&db, libc::W_OK);
        // Let NSS modify its own database; import and validation use identical
        // privileges so system and browser profile trust remain intact.
        run(
            &arguments(&[
                certutil.as_os_str(),
                "-A".as_ref(),
                "-d".as_ref(),
                database.as_ref(),
                "-t".as_ref(),
                "C,,".as_ref(),
                "-n".as_ref(),
                name.as_ref(),
                "-i".as_ref(),
                path.as_os_str(),
            ]),
            administrator,
        )?;
        run(
            &arguments(&[
                certutil.as_os_str(),
                "-V".as_ref(),
                "-d".as_ref(),
                database.as_ref(),
                "-u".as_ref(),
                "L".as_ref(),
                "-n".as_ref(),
                name.as_ref(),
            ]),
            administrator,
        )?;
        installed += 1;
    }
    Ok(installed)
}

pub fn hook_environment(
    data: &Path,
    ca_dir: &Path,
    proxy: &str,
) -> Result<HashMap<String, String>> {
    let mut env: HashMap<String, String> = std::env::vars().collect();
    for key in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "all_proxy",
    ] {
        env.insert(key.into(), proxy.into());
    }
    for key in ["NO_PROXY", "no_proxy"] {
        env.insert(key.into(), "localhost,127.0.0.1,::1".into());
    }
    let ca_path = ca_dir.join("proxelar-ca.pem");
    env.insert(
        "NODE_EXTRA_CA_CERTS".into(),
        ca_path.to_string_lossy().into_owned(),
    );
    env.insert("NODE_USE_ENV_PROXY".into(), "1".into());
    let trust_path = data.join("trust.pem");
    for key in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
    ] {
        env.insert(key.into(), trust_path.to_string_lossy().into_owned());
    }
    // Export platform trust as well as our CA: replacing it with just the proxy
    // certificate breaks legitimate direct requests and NO_PROXY destinations.
    let roots = rustls_native_certs::load_native_certs();
    if roots.certs.is_empty() {
        bail!("No system CA roots loaded; configure SSL_CERT_FILE");
    }
    let mut bundle = String::new();
    for root in roots.certs {
        bundle.push_str(&pem::encode(&pem::Pem::new("CERTIFICATE", root.as_ref())));
    }
    let cert = certificate(&ca_path)?;
    bundle.push_str(&pem::encode(&cert));
    fs::write(&trust_path, bundle)?;
    let wgetrc = data.join("wgetrc");
    fs::write(
        &wgetrc,
        format!(
            "use_proxy = on\nhttp_proxy = {proxy}\nhttps_proxy = {proxy}\nca_certificate = {}\n",
            trust_path.display()
        ),
    )?;
    env.insert("WGETRC".into(), wgetrc.to_string_lossy().into_owned());

    let mut chrome: Vec<String> =
        serde_json::from_str(env.get("CHROME_ARGS_EXTRA").map_or("[]", String::as_str))
            .context("CHROME_ARGS_EXTRA must be a JSON array of strings")?;
    // Chrome's stale PAC/no-proxy settings override --proxy-server. Preserve
    // unrelated user flags while routing this hook through its worker listener.
    chrome.retain(|arg| {
        arg != "--no-proxy-server"
            && arg != "--proxy-auto-detect"
            && !arg.starts_with("--proxy-server=")
            && !arg.starts_with("--proxy-pac-url=")
    });
    chrome.push(format!("--proxy-server={proxy}"));
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.contents())
        .map_err(|error| anyhow::anyhow!("Invalid certificate: {error}"))?;
    let pin = STANDARD.encode(Sha256::digest(parsed.public_key().raw));
    let mut pins: Vec<String> = chrome
        .iter()
        .filter_map(|arg| {
            arg.strip_prefix("--ignore-certificate-errors-spki-list=")
                .map(String::from)
        })
        .collect();
    chrome.retain(|arg| !arg.starts_with("--ignore-certificate-errors-spki-list="));
    pins.push(pin);
    // SPKI scopes Chrome's exception to this CA, preserving checks for every
    // unrelated certificate rather than disabling TLS verification globally.
    chrome.push(format!(
        "--ignore-certificate-errors-spki-list={}",
        pins.join(",")
    ));
    env.insert("CHROME_ARGS_EXTRA".into(), serde_json::to_string(&chrome)?);
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ca_preserves_system_roots_and_scopes_browser_trust() -> Result<()> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let directory = tempfile::tempdir()?;
        let ca = directory.path().join("ca");
        proxyapi::ca::Ssl::load_or_generate(&ca)?;
        let env = hook_environment(directory.path(), &ca, "http://127.0.0.1:8082")?;
        let cert = certificate(&ca.join("proxelar-ca.pem"))?;
        let roots = pem::parse_many(fs::read(directory.path().join("trust.pem"))?)?;
        assert!(roots.len() > 1);
        assert_eq!(roots.last().unwrap().contents(), cert.contents());
        for key in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "all_proxy",
        ] {
            assert_eq!(env[key], "http://127.0.0.1:8082");
        }
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1");
        let chrome: Vec<String> = serde_json::from_str(&env["CHROME_ARGS_EXTRA"])?;
        assert!(chrome.contains(&"--proxy-server=http://127.0.0.1:8082".to_string()));
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.contents()).unwrap();
        let pin = STANDARD.encode(Sha256::digest(parsed.public_key().raw));
        assert!(chrome.iter().any(
            |arg| arg.starts_with("--ignore-certificate-errors-spki-list=") && arg.ends_with(&pin)
        ));
        assert!(fs::read_to_string(directory.path().join("wgetrc"))?.contains("use_proxy = on\n"));
        Ok(())
    }
}
