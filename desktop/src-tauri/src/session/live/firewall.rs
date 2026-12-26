//! Windows delivers a redirected packet as inbound to the relay. Scope its
//! allowance to the pinned executable and just the two relay sockets. The
//! relay separately drops network-originated packets before loading the DLL.
use super::*;

const FAILED: &str = "firewall_failed";
const SCRIPT: &str = include_str!("relay.ps1");

pub(super) struct Firewall {
    path: PathBuf,
    id: String,
    open: bool,
    pub(super) udp: bool,
}

impl Firewall {
    pub(super) fn install(path: PathBuf, udp: bool) -> Result<Self> {
        let mut lease = Self {
            path,
            id: format!("WirePilot-{}", Uuid::new_v4()),
            open: true,
            udp,
        };
        if let Err(e) = lease.run(if udp { "both" } else { "tcp" }) {
            let _ = lease.release();
            return Err(e);
        }
        Ok(lease)
    }

    pub(super) fn set_udp(&mut self, enabled: bool) -> Result<()> {
        if self.udp != enabled {
            self.run(if enabled { "add_udp" } else { "remove_udp" })?;
            self.udp = enabled;
        }
        Ok(())
    }

    fn run(&self, action: &str) -> Result<()> {
        let system = crate::health::system_dir()?;
        let modules = system.join(r"WindowsPowerShell\v1.0\Modules");
        let mut command = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"));
        // No paths or other caller data interpolated into the script.
        command
            .current_dir(&system)
            .env("PSModulePath", modules)
            .env("WP_RELAY", &self.path)
            .env("WP_ID", &self.id)
            .env("WP_OPERATION", action)
            .args([
                "-NoLogo",
                "-NonInteractive",
                "-NoProfile",
                "-Command",
                SCRIPT,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn().map_err(|_| FAILED)?;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(18) {
            if let Some(status) = child.try_wait().map_err(|_| FAILED)? {
                return status.success().then_some(()).ok_or(FAILED);
            }
            thread::sleep(Duration::from_millis(40));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(FAILED)
    }

    pub(super) fn release(&mut self) -> Result<()> {
        if self.open {
            self.run("remove")?;
            self.open = false;
        }
        Ok(())
    }
}
impl Drop for Firewall {
    fn drop(&mut self) {
        let _ = self.release();
    }
}
