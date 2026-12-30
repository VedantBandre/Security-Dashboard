//! Small, read-only binding to the Fedora sd-journal API. No native handle
//! escapes a poll, and no field points into a journal mmap after field() returns.
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::ptr;

use super::{Failure, RecordError};

const LOCAL_ONLY: c_int = 1 << 0;
const CURRENT_USER: c_int = 1 << 3;
const MAX_FIELD_BYTES: usize = 256;
type Journal = *mut c_void;

#[link(name = "systemd")]
unsafe extern "C" {
    fn sd_journal_open(out: *mut Journal, flags: c_int) -> c_int;
    fn sd_journal_close(j: Journal);
    fn sd_journal_has_persistent_files(j: Journal) -> c_int;
    fn sd_journal_has_runtime_files(j: Journal) -> c_int;
    fn sd_journal_set_data_threshold(j: Journal, size: usize) -> c_int;
    fn sd_journal_add_match(j: Journal, data: *const c_void, size: usize) -> c_int;
    fn sd_journal_seek_realtime_usec(j: Journal, time: u64) -> c_int;
    fn sd_journal_seek_cursor(j: Journal, cursor: *const c_char) -> c_int;
    fn sd_journal_next(j: Journal) -> c_int;
    fn sd_journal_test_cursor(j: Journal, cursor: *const c_char) -> c_int;
    fn sd_journal_get_cursor(j: Journal, cursor: *mut *mut c_char) -> c_int;
    fn sd_journal_get_realtime_usec(j: Journal, time: *mut u64) -> c_int;
    fn sd_journal_get_data(
        j: Journal,
        field: *const c_char,
        data: *mut *const c_void,
        size: *mut usize,
    ) -> c_int;
}

fn check(code: c_int) -> Result<c_int, Failure> {
    if code == -libc::EACCES || code == -libc::EPERM {
        Err(Failure::Denied)
    } else if code < 0 {
        Err(Failure::Unavailable)
    } else {
        Ok(code)
    }
}

// sd_journal_open silently omits inaccessible files. Check permission on
// just the current user's active files, without reading any journal data.
fn check_access(uid: &str) -> Result<(), Failure> {
    let machine = std::fs::read_to_string("/etc/machine-id").map_err(|_| Failure::Unavailable)?;
    let machine = machine.trim();
    if machine.len() != 32 || !machine.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Failure::Unavailable);
    }
    for root in ["/var/log/journal", "/run/log/journal"] {
        let path = CString::new(format!("{root}/{machine}/user-{uid}.journal"))
            .map_err(|_| Failure::Unavailable)?;
        // SAFETY: path is a NUL-terminated string valid for this call.
        if unsafe { libc::access(path.as_ptr(), libc::R_OK) } < 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::PermissionDenied
        {
            return Err(Failure::Denied);
        }
    }
    Ok(())
}

pub(super) struct Reader(Journal);

impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: Reader owns one successfully opened, unshared journal.
        unsafe { sd_journal_close(self.0) };
    }
}

impl Reader {
    pub(super) fn open(unit: &str) -> Result<(Self, String), Failure> {
        // SAFETY: these getters have no arguments or preconditions.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        if uid == 0 || uid != euid {
            return Err(Failure::Denied);
        }
        let uid = uid.to_string();
        check_access(&uid)?;
        let mut raw = ptr::null_mut();
        // SAFETY: raw is a writable out parameter. On success the library
        // initializes it and Reader owns it, including on all later errors.
        check(unsafe { sd_journal_open(&mut raw, LOCAL_ONLY | CURRENT_USER) })?;
        let reader = Self(raw);
        // SAFETY: raw remains open for all these calls. Each expression lives
        // until add_match has copied its exact byte slice. The three filters
        // have different field names, so libsystemd intersects them.
        unsafe {
            if check(sd_journal_has_persistent_files(raw))? == 0
                && check(sd_journal_has_runtime_files(raw))? == 0
            {
                return Err(Failure::Unavailable);
            }
            check(sd_journal_set_data_threshold(raw, MAX_FIELD_BYTES + 1))?;
            for expression in [
                format!("_UID={uid}"),
                format!("_SYSTEMD_USER_UNIT={unit}"),
                "SD_EVENT=auth-v1".into(),
            ] {
                check(sd_journal_add_match(
                    raw,
                    expression.as_ptr().cast(),
                    expression.len(),
                ))?;
            }
        }
        Ok((reader, uid))
    }

    pub(super) fn position(
        &mut self,
        since_us: u64,
        cursor: Option<&str>,
    ) -> Result<bool, Failure> {
        if let Some(cursor) = cursor {
            let cursor = CString::new(cursor).map_err(|_| Failure::Unavailable)?;
            // SAFETY: the live journal and cursor are valid across both calls.
            unsafe {
                check(sd_journal_seek_cursor(self.0, cursor.as_ptr()))?;
                if self.next()? && check(sd_journal_test_cursor(self.0, cursor.as_ptr()))? > 0 {
                    return Ok(false);
                }
            }
        }
        // SAFETY: self owns the live journal.
        check(unsafe { sd_journal_seek_realtime_usec(self.0, since_us) })?;
        Ok(cursor.is_some())
    }

    pub(super) fn next(&mut self) -> Result<bool, Failure> {
        // SAFETY: self owns the live journal.
        Ok(check(unsafe { sd_journal_next(self.0) })? > 0)
    }

    pub(super) fn timestamp_us(&mut self) -> Result<u64, Failure> {
        let mut time = 0;
        // SAFETY: time is writable and self owns the live journal.
        check(unsafe { sd_journal_get_realtime_usec(self.0, &mut time) })?;
        Ok(time)
    }

    pub(super) fn cursor(&mut self) -> Result<String, Failure> {
        let mut cursor = ptr::null_mut();
        // SAFETY: on success libsystemd returns a malloc-allocated C string.
        // Copy before freeing, even on invalid UTF-8.
        unsafe {
            check(sd_journal_get_cursor(self.0, &mut cursor))?;
            let result = CStr::from_ptr(cursor)
                .to_str()
                .map(str::to_owned)
                .map_err(|_| Failure::Unavailable);
            libc::free(cursor.cast());
            result
        }
    }

    pub(super) fn field(&mut self, name: &CStr) -> Result<String, RecordError> {
        let mut data = ptr::null();
        let mut size = 0;
        // SAFETY: the field name is a C string and both out parameters are
        // writable. The data slice is used before the next journal operation.
        let result = unsafe { sd_journal_get_data(self.0, name.as_ptr(), &mut data, &mut size) };
        if result == -libc::EACCES || result == -libc::EPERM {
            return Err(RecordError::Denied);
        }
        if result < 0 || data.is_null() || size > MAX_FIELD_BYTES {
            return Err(RecordError::Invalid);
        }
        // SAFETY: libsystemd returned a non-null mapping of size bytes.
        let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size) };
        let value = bytes
            .strip_prefix(name.to_bytes())
            .and_then(|tail| tail.strip_prefix(b"="))
            .ok_or(RecordError::Invalid)?;
        std::str::from_utf8(value)
            .map(str::to_owned)
            .map_err(|_| RecordError::Invalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_errors_are_distinct_from_an_empty_or_unavailable_source() {
        assert_eq!(check(-libc::EPERM), Err(Failure::Denied));
        assert_eq!(check(-libc::EACCES), Err(Failure::Denied));
        assert_eq!(check(-libc::ENODEV), Err(Failure::Unavailable));
        assert_eq!(check(0), Ok(0));
    }
}
