//! The calls `std` does not offer: open and read a link RELATIVE TO AN OPEN
//! DIRECTORY, and list that directory through the same handle.
//!
//! A walk by path asks the system to resolve the whole path again for every
//! file, so a directory swapped for a link half way sends the rest of the walk
//! somewhere else. A handle keeps pointing at the directory that was opened.
//!
//! Declared here rather than taken from the `libc` crate, because core does not
//! take a new dependency (invariant 1); `std` links the C library already. The
//! constants are those of Linux on x86_64 and aarch64, and of macOS. They differ
//! between architectures, so any other target does not get this module at all.
//! This is the only unsafe code in core.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};

#[cfg(target_os = "linux")]
mod flags {
    use std::ffi::c_int;
    pub const NONBLOCK: c_int = 0o4000;
    pub const NOCTTY: c_int = 0o400;
    pub const CLOEXEC: c_int = 0o2_000_000;
    #[cfg(target_arch = "x86_64")]
    pub const NOFOLLOW: c_int = 0o400_000;
    #[cfg(target_arch = "x86_64")]
    pub const DIRECTORY: c_int = 0o200_000;
    #[cfg(target_arch = "aarch64")]
    pub const NOFOLLOW: c_int = 0o100_000;
    #[cfg(target_arch = "aarch64")]
    pub const DIRECTORY: c_int = 0o40_000;
    pub const ELOOP: i32 = 40;
    /// ENXIO: a socket, or a device with nothing behind it.
    pub const NO_CONTENT: [i32; 1] = [6];
}

#[cfg(target_os = "macos")]
mod flags {
    use std::ffi::c_int;
    pub const NONBLOCK: c_int = 0x4;
    pub const NOCTTY: c_int = 0x2_0000;
    pub const CLOEXEC: c_int = 0x100_0000;
    pub const NOFOLLOW: c_int = 0x100;
    pub const DIRECTORY: c_int = 0x10_0000;
    pub const ELOOP: i32 = 62;
    /// ENXIO as on Linux, and EOPNOTSUPP, which is what a socket is there.
    pub const NO_CONTENT: [i32; 2] = [6, 102];
}

/// For opening the skill's own folder: anything else is an error at once, and a
/// pipe does not hold the open.
pub const OPEN_ROOT: c_int = flags::DIRECTORY | flags::NONBLOCK;

/// Never through a link, never waiting for the other end of a pipe, never taking
/// a terminal.
const OPEN_ENTRY: c_int = flags::NOFOLLOW | flags::NONBLOCK | flags::NOCTTY | flags::CLOEXEC;

/// `struct dirent` of a 64-bit Linux, glibc and musl alike.
#[cfg(target_os = "linux")]
#[repr(C)]
struct Dirent {
    ino: u64,
    off: i64,
    reclen: u16,
    kind: u8,
    name: [c_char; 1],
}

/// `struct dirent` of macOS with 64-bit inodes.
#[cfg(target_os = "macos")]
#[repr(C)]
struct Dirent {
    ino: u64,
    seekoff: u64,
    reclen: u16,
    namlen: u16,
    kind: u8,
    name: [c_char; 1],
}

const DT_FIFO: u8 = 1;
const DT_CHR: u8 = 2;
const DT_BLK: u8 = 6;
const DT_SOCK: u8 = 12;

extern "C" {
    fn openat(dir: c_int, name: *const c_char, flags: c_int, ...) -> c_int;
    fn readlinkat(dir: c_int, name: *const c_char, buf: *mut c_char, size: usize) -> isize;
    #[cfg_attr(
        all(target_os = "macos", target_arch = "x86_64"),
        link_name = "fdopendir$INODE64"
    )]
    fn fdopendir(fd: c_int) -> *mut c_void;
    #[cfg_attr(
        all(target_os = "macos", target_arch = "x86_64"),
        link_name = "readdir$INODE64"
    )]
    fn readdir(stream: *mut c_void) -> *const Dirent;
    fn closedir(stream: *mut c_void) -> c_int;
    #[cfg_attr(target_os = "linux", link_name = "__errno_location")]
    #[cfg_attr(target_os = "macos", link_name = "__error")]
    fn errno() -> *mut c_int;
}

/// Open `name` in `dir`. `None` when it is a symbolic link, which is not opened.
pub fn open_at(dir: &File, name: &CStr) -> io::Result<Option<File>> {
    loop {
        // SAFETY: `name` is a terminated string that outlives the call, and the
        // descriptor belongs to `dir`, which is borrowed for the call.
        let fd = unsafe { openat(dir.as_raw_fd(), name.as_ptr(), OPEN_ENTRY) };
        if fd >= 0 {
            // SAFETY: the call returned a new descriptor that nothing else owns.
            return Ok(Some(unsafe { File::from_raw_fd(fd) }));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(flags::ELOOP) {
            return Ok(None);
        }
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Whether an open failed because the name is a socket or a device.
pub fn has_no_content(error: &io::Error) -> bool {
    error
        .raw_os_error()
        .is_some_and(|n| flags::NO_CONTENT.contains(&n))
}

/// The target of the symbolic link `name` in `dir`, whole.
pub fn read_link_at(dir: &File, name: &CStr) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 256];
    loop {
        // SAFETY: the buffer is writable for the length that is passed, and the
        // rest is as in `open_at`.
        let n = unsafe {
            readlinkat(
                dir.as_raw_fd(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        let Ok(n) = usize::try_from(n) else {
            return Err(io::Error::last_os_error());
        };
        // A target that fills the buffer may have been cut to it.
        if n < buf.len() {
            buf.truncate(n);
            return Ok(buf);
        }
        buf.resize(buf.len() * 2, 0);
    }
}

/// A name in a directory, and whether the listing already says it is a device, a
/// pipe or a socket, so that it is refused without being opened.
pub struct Listed {
    pub name: CString,
    pub special: bool,
}

struct Stream(*mut c_void);

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: the stream came from `fdopendir` and is closed once, here.
        unsafe { closedir(self.0) };
    }
}

/// The names in `dir`, without `.` and `..`, in whatever order the file system
/// has them. Stops as soon as there are more than `most`, so a directory of ten
/// million names is not held in memory to be refused.
pub fn list(dir: &File, most: usize) -> io::Result<Vec<Listed>> {
    let fd = dir.try_clone()?.into_raw_fd();
    // SAFETY: `fd` is a descriptor of our own; on success the stream owns it.
    let stream = unsafe { fdopendir(fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: on failure the descriptor is still ours to close.
        drop(unsafe { File::from_raw_fd(fd) });
        return Err(error);
    }
    let stream = Stream(stream);
    let mut out = Vec::new();
    while out.len() <= most {
        // SAFETY: `readdir` tells its end from an error only by `errno`, which is
        // this thread's own. The entry it returns is valid until the next call on
        // the stream, and its name is terminated.
        let (name, kind) = unsafe {
            *errno() = 0;
            let entry = readdir(stream.0);
            if entry.is_null() {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(0) {
                    return Ok(out);
                }
                return Err(error);
            }
            let name = CStr::from_ptr(std::ptr::addr_of!((*entry).name).cast());
            (name.to_owned(), (*entry).kind)
        };
        if name.as_bytes() == b"." || name.as_bytes() == b".." {
            continue;
        }
        out.push(Listed {
            name,
            special: matches!(kind, DT_FIFO | DT_CHR | DT_BLK | DT_SOCK),
        });
    }
    Ok(out)
}
