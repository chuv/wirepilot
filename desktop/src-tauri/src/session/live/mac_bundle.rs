//! Only siblings of the actual desktop binary can serve this session.
//! Check the image again after exec before writing even the first request.
use super::*;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const BAD: &str = "bundle_invalid";
const CORE: &str = include_str!("../../../../core/darwin-arm64.sha256");

struct Pin {
    file: File,
    identity: (u64, u64, u64, i64, i64),
}

impl Pin {
    fn identity(meta: io::Result<std::fs::Metadata>) -> Result<(u64, u64, u64, i64, i64)> {
        let m = meta.map_err(|_| BAD)?;
        if !m.is_file() || m.mode() & 0o6022 != 0 || m.mode() & 0o111 == 0 {
            return Err(BAD);
        }
        Ok((m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec()))
    }
    fn open(path: &Path, expected: &str) -> Result<Self> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(0x100 | 0x4) // Darwin O_NOFOLLOW | O_NONBLOCK
            .open(path)
            .map_err(|_| BAD)?;
        let identity = Self::identity(file.metadata())?;
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash).map_err(|_| BAD)?;
        if format!("{:x}", hash.finalize()) != expected.trim() {
            return Err(BAD);
        }
        let pin = Self { file, identity };
        pin.require(path)?;
        Ok(pin)
    }
    fn require(&self, path: &Path) -> Result<()> {
        if Self::identity(self.file.metadata())? != self.identity
            || Self::identity(path.symlink_metadata())? != self.identity
        {
            return Err(BAD);
        }
        Ok(())
    }
}

pub(super) struct Bundle {
    path: PathBuf,
    manager: Pin,
    core: Pin,
}

impl Bundle {
    pub(super) fn open() -> Result<Self> {
        let exe = std::env::current_exe().map_err(|_| BAD)?;
        let path = exe.parent().ok_or(BAD)?.to_owned();
        let manager = Pin::open(
            &path.join("wp-manager"),
            option_env!("WIREPILOT_MANAGER_SHA256").ok_or(BAD)?,
        )?;
        let core = Pin::open(&path.join("sing-box"), CORE)?;
        Ok(Self {
            path,
            manager,
            core,
        })
    }
    pub(super) fn manager(&self) -> Result<Peer<CoreReport>> {
        let path = self.path.join("wp-manager");
        self.manager.require(&path)?;
        self.core.require(&self.path.join("sing-box"))?;
        let mut cmd = Command::new(&path);
        cmd.arg("--desktop").current_dir("/").env_clear();
        let peer = Peer::open(cmd)?;
        let child = wirepilot::darwin::image_path(peer.process.0.id()).map_err(|_| BAD)?;
        self.manager.require(&child)?;
        self.manager.require(&path)?;
        Ok(peer)
    }
    pub(super) fn relay(&self, front: &public::Front) -> Result<Child> {
        let path = self.path.join("wp-manager");
        self.manager.require(&path)?;
        let mut child = Command::new(&path)
            .arg("--mac-relay")
            .current_dir("/")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Dedicated inherited descriptor. The supervisor never logs
            // to stderr and installs /dev/null as the extension CLI stderr.
            .stderr(Stdio::from(front.reserve()?))
            .spawn()
            .map_err(|_| BAD)?;
        let verified = (|| {
            let actual = sockets::image_path(child.id()).map_err(|_| BAD)?;
            self.manager.require(&actual)?;
            self.manager.require(&path)?;
            sockets::owns_listener(child.id(), front.listener().port)
                .unwrap_or(false)
                .then_some(())
                .ok_or(BAD)
        })();
        if let Err(code) = verified {
            // No profile has been sent yet. No CLI can have started.
            let _ = child.kill();
            let _ = child.wait();
            return Err(code);
        }
        Ok(child)
    }
}
pub fn available() -> bool {
    Bundle::open().is_ok()
}
