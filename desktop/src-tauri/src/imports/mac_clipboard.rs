use super::{INVALID, MAX_DOCUMENT, Result};

unsafe extern "C" {
    fn wp_paste_source(output: *mut u8, capacity: usize) -> i32;
}

pub(super) fn one_link() -> Result<String> {
    let mut bytes = vec![0; MAX_DOCUMENT];
    // SAFETY: the synchronous Swift call writes at most capacity UTF-8 bytes.
    let n = unsafe { wp_paste_source(bytes.as_mut_ptr(), bytes.len()) };
    match n {
        -1 => Err("clipboard_unavailable"),
        n if n > 0 && n as usize <= bytes.len() => {
            bytes.truncate(n as usize);
            String::from_utf8(bytes).map_err(|_| INVALID)
        }
        _ => Err(INVALID),
    }
}
