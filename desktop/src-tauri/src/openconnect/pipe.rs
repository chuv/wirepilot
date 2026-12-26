//! The CLI reads a short, in-memory --config. No host, group or key ID in
//! argv, inherited environment or a plaintext file. Only our child may read.
use super::{FAILED, Result, access::Profile};
use std::fs::File;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::process::Child;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_OUTBOUND},
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_NOWAIT,
        PIPE_REJECT_REMOTE_CLIENTS,
    },
};

pub(super) struct Pipe {
    pub name: String,
    file: File,
}

impl Pipe {
    pub fn new() -> Result<Self> {
        let name = format!(r"\\.\pipe\WirePilot-{}", uuid::Uuid::new_v4());
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        // SAFETY: local-only first instance, no inherited handles. The bounded
        // write fits entirely in the output buffer even before the first read.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                0,
                0,
                null(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            return Err(FAILED);
        }
        // SAFETY: sole owner of the valid new pipe.
        let file = unsafe { File::from_raw_handle(raw) };
        Ok(Self { name, file })
    }

    pub fn deliver(mut self, child: &mut Child, profile: &Profile) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let raw = self.file.as_raw_handle();
            if child.try_wait().map_err(|_| FAILED)?.is_some() {
                return Err(FAILED);
            }
            // SAFETY: handle remains live and the pipe was opened synchronously,
            // in nonblocking mode. No overlapped pointer survives the call.
            let state = unsafe {
                if ConnectNamedPipe(raw, null_mut()) != 0 {
                    ERROR_PIPE_LISTENING
                } else {
                    GetLastError()
                }
            };
            match state {
                ERROR_PIPE_CONNECTED => {
                    let mut pid = 0;
                    // SAFETY: output is a writable DWORD.
                    if unsafe { GetNamedPipeClientProcessId(raw, &mut pid) } == 0
                        || pid != child.id()
                    {
                        return Err(FAILED);
                    }
                    break;
                }
                ERROR_PIPE_LISTENING if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => return Err(FAILED),
            }
        }
        let data = config(&profile.host, &profile.group, &profile.key_id)?;
        self.file.write_all(data.as_bytes()).map_err(|_| FAILED)
    }
}

fn config(host: &str, group: &str, key: &str) -> Result<String> {
    if !crate::cisco::valid_gateway(host, group)
        || key.len() != 40
        || !key.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("oc_profile");
    }
    let mut result = format!("server=https://{host}\ncertificate=system:win:id={key}\n");
    if !group.is_empty() {
        result.push_str(&format!("authgroup={group}\n"));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_valid_profile_can_add_options() {
        let id = "a".repeat(40);
        let text = config("vpn.test", "work", &id).unwrap();
        assert_eq!(
            text,
            format!("server=https://vpn.test\ncertificate=system:win:id={id}\nauthgroup=work\n")
        );
        assert!(!config("vpn.test", "", &id).unwrap().contains("authgroup"));
        assert!(config("vpn.test\nscript=x", "work", &id).is_err());
        assert!(config("vpn.test", "corp\rproxy=y", &id).is_err());
        assert!(config("vpn.test", "work", "id").is_err());
    }
}
