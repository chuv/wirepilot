use super::*;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const CORE_SHA256: &str = include_str!("../../desktop/core/darwin-arm64.sha256");

// Holding the file open does not prevent replacement on Darwin. Check
// identity at lookup, after hashing and after exec, before giving the child
// any credentials. Keep the original descriptor alive for inode stability.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct Identity {
    dev: u64,
    inode: u64,
    length: u64,
    changed: (i64, i64),
}

impl Identity {
    fn read(metadata: io::Result<std::fs::Metadata>) -> Result<Self> {
        let m = metadata.map_err(|_| "core_unavailable")?;
        if !m.is_file() || m.mode() & 0o6022 != 0 || m.mode() & 0o111 == 0 {
            return Err("invalid_core_path");
        }
        Ok(Self {
            dev: m.dev(),
            inode: m.ino(),
            length: m.len(),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }

    fn require(&self, path: &Path) -> Result<()> {
        if *self != Self::read(path.symlink_metadata())? {
            return Err("unexpected_core");
        }
        Ok(())
    }
}

impl SingBox {
    pub(crate) fn bundled() -> Result<Self> {
        let mut path = std::env::current_exe().map_err(|_| "invalid_core_path")?;
        path.set_file_name("sing-box");
        if !path.is_absolute() {
            return Err("invalid_core_path");
        }
        let image = OpenOptions::new()
            .read(true)
            .custom_flags(0x100 | 0x4) // Darwin O_NOFOLLOW | O_NONBLOCK
            .open(&path)
            .map_err(|_| "core_unavailable")?;
        let identity = Identity::read(image.metadata())?;
        let image = verify(image, CORE_SHA256.trim())?;
        identity.require(&path)?;
        Ok(Self {
            path,
            _image: image,
            identity,
        })
    }

    pub(super) fn command(&self, check: bool) -> Result<Command> {
        self.identity.require(&self.path)?;
        let mut command = Command::new(&self.path);
        command
            .arg(if check { "check" } else { "run" })
            .current_dir("/")
            .env_clear();
        Ok(command)
    }

    pub(super) fn verify_child(&self, pid: u32) -> Result<()> {
        let path = wirepilot::darwin::image_path(pid).map_err(|_| "unexpected_core")?;
        self.identity.require(&path)?;
        self.identity.require(&self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_image_has_the_expected_identity() {
        let exe = std::env::current_exe().unwrap();
        let image = wirepilot::darwin::image_path(std::process::id()).unwrap();
        let identity = Identity::read(exe.metadata()).unwrap();
        identity.require(&image).unwrap();
        assert!(identity.require(Path::new("/usr/bin/true")).is_err());
    }
}
