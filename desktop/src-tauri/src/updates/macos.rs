//! Hand off the confirmed installer to macOS. A one-shot user process can
//! survive the normal shutdown of the old app, without a login item or daemon.
use super::*;
use std::io::Seek;
use std::os::unix::{fs::MetadataExt, process::CommandExt};
use std::time::{SystemTime, UNIX_EPOCH};

const REOPEN: &str = include_str!("reopen-macos.sh");
const EXECUTABLE: &str = "Applications/WirePilot.app/Contents/MacOS/WirePilot";
const LIMIT: u64 = 8192;

fn app_digest(payload: &[u8]) -> Result<&str> {
    let mut entries = std::str::from_utf8(payload)
        .map_err(|_| INVALID)?
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter(|(_, path)| *path == EXECUTABLE);
    let (digest, _) = entries.next().ok_or(INVALID)?;
    if !digest_ok(digest) || entries.next().is_some() {
        return Err(INVALID);
    }
    Ok(digest)
}

fn read_payload(mut file: &File) -> Result<Vec<u8>> {
    // Read only data from the same descriptor verified against update.json.
    // Do not unpack any bundles or execute anything from the downloaded PKG.
    file.rewind().map_err(|_| INVALID)?;
    let mut child = Command::new("/bin/bash")
        .args([
            "-o",
            "pipefail",
            "-c",
            "/usr/bin/tar -xOf - Scripts | /usr/bin/tar -xOf - ./payload.sha256",
        ])
        .current_dir("/")
        .env_clear()
        .stdin(file.try_clone().map_err(|_| INVALID)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| INSTALL)?;
    let mut payload = Vec::new();
    let count = child
        .stdout
        .take()
        .ok_or(INSTALL)?
        .take(LIMIT + 1)
        .read_to_end(&mut payload);
    if !child.wait().is_ok_and(|s| s.success()) || count.map_err(|_| INVALID)? as u64 > LIMIT {
        return Err(INVALID);
    }
    Ok(payload)
}

pub(super) fn launch(path: &Path, mut file: &File, release: &Release) -> Result<()> {
    let stage = path.parent().ok_or(INVALID)?;
    let payload = read_payload(file)?;
    let expected = app_digest(&payload)?;
    file.rewind().map_err(|_| INVALID)?;
    release.verify(file)?;
    same_file(file, path)?;
    let meta = file.metadata().map_err(|_| INVALID)?;
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| INSTALL)?
        .as_secs();
    let status = Command::new("/usr/bin/open")
        .args(["-a", "/System/Library/CoreServices/Installer.app"])
        .arg(path)
        .status()
        .map_err(|_| INSTALL)?;
    if !status.success() {
        return Err(INSTALL);
    }
    // Installer now owns the interaction and requires WirePilot to exit.
    // If spawning fails, leave the package in place and allow manual reopening.
    let _ = Command::new("/bin/sh")
        .args(["-c", REOPEN, "wirepilot-update"])
        .arg(&release.version)
        .arg(expected)
        .arg(started.to_string())
        .arg(format!("{}:{}", meta.dev(), meta.ino()))
        .current_dir(stage)
        .env_clear()
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise the same shell decisions with a private fixture. All macOS
    // lookups and the only launch command are replaced in the test copy.
    #[test]
    fn relaunch_requires_a_new_receipt_and_exact_installed_copy() {
        let stubs = r#"
id() { echo 501; }
stat() {
    case "$3" in
        .) echo 501:700 ;;
        /dev/console) echo 501 ;;
        *.pkg) echo 1:2 ;;
        *) echo 0:755 ;;
    esac
}
pkgutil() {
    echo "package-id: dev.wirepilot.installer"
    echo "volume: /"
    echo "version: $receipt_version"
    echo "install-time: $receipt_time"
}
plutil() {
    case "$2" in
        CFBundleIdentifier) echo dev.wirepilot.desktop ;;
        CFBundleExecutable) echo WirePilot ;;
        CFBundleShortVersionString) echo 1.2.3 ;;
    esac
}
shasum() { echo "expected  $3"; }
codesign() { [ "$signature" = valid ]; }
pgrep() { return 1; }
sleep() { :; }
date() { echo 110; }
record() { echo "$1" > ../opened; }
"#;
        let watcher = REOPEN
            .replace("/usr/bin/open", "record")
            .replace("/Applications", "../Applications");
        assert!(watcher.contains("record \"$app\""));
        for (version, time, digest, signature, identity, opens) in [
            ("1.2.3", "105", "expected", "valid", "1:2", true),
            ("1.2.3", "100", "expected", "valid", "1:2", false),
            ("1.2.4", "105", "expected", "valid", "1:2", false),
            ("1.2.3", "105", "wrong", "valid", "1:2", false),
            ("1.2.3", "105", "expected", "invalid", "1:2", false),
            ("1.2.3", "99", "expected", "valid", "3:4", false),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let stage = tmp.path().join("WirePilot-update-synthetic");
            let contents = tmp.path().join("Applications/WirePilot.app/Contents");
            std::fs::create_dir(&stage).unwrap();
            std::fs::create_dir_all(contents.join("MacOS")).unwrap();
            File::create(contents.join("MacOS/WirePilot")).unwrap();
            File::create(contents.join("Info.plist")).unwrap();
            let package = stage.join("WirePilot-1.2.3-macos-arm64.pkg");
            File::create(&package).unwrap();
            let status = Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!("{stubs}\n{watcher}"),
                    "test",
                    "1.2.3",
                    digest,
                    "100",
                    identity,
                ])
                .current_dir(&stage)
                .env_clear()
                .env("receipt_version", version)
                .env("receipt_time", time)
                .env("signature", signature)
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success());
            let opened = tmp.path().join("opened");
            assert_eq!(opened.exists(), opens);
            if opens {
                assert_eq!(
                    std::fs::read_to_string(opened).unwrap().trim(),
                    "../Applications/WirePilot.app"
                );
            }
            assert_eq!(package.exists(), identity != "1:2");
        }
    }

    #[test]
    fn only_a_single_exact_app_digest_can_authorize_reopening() {
        let hash = "a".repeat(64);
        let entry = format!("{hash}  {EXECUTABLE}\n");
        let other = format!("{hash}  {EXECUTABLE}-old\n");
        assert_eq!(
            app_digest(format!("{other}{entry}").as_bytes()),
            Ok(hash.as_str())
        );
        for invalid in [
            other,
            entry.repeat(2),
            entry.to_ascii_uppercase(),
            entry.replace("  ", " "),
            format!("bad  {EXECUTABLE}\n"),
            format!("{hash}  /{EXECUTABLE}\n"),
        ] {
            assert_eq!(app_digest(invalid.as_bytes()), Err(INVALID));
        }
    }
}
