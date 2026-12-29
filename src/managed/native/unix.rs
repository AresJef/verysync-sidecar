//! Unix private resources. Unsafe calls are limited to this native boundary.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::ptr;

#[cfg(target_os = "macos")]
#[path = "macos_acl.rs"]
mod macos_acl;

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn notify_is_valid_token(token: libc::c_int) -> bool;
    // Darwin exports this reentrant function, but libc 0.2.191 does not declare it.
    fn ptsname_r(fd: libc::c_int, buffer: *mut libc::c_char, length: libc::size_t) -> libc::c_int;
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[allow(unsafe_code)]
fn private_pty() -> io::Result<(File, File)> {
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;

    // SAFETY: Native flags open one new private PTY master. CLOEXEC is atomic
    // with allocation; there is no openpty-to-fcntl inheritance interval.
    let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful native open returned one uniquely owned descriptor.
    let master = unsafe { File::from_raw_fd(fd) };
    // SAFETY: Both functions operate only on this live private master.
    if unsafe { libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 } {
        return Err(io::Error::last_os_error());
    }
    let mut name = [0u8; 1024];
    #[cfg(target_os = "linux")]
    use libc::ptsname_r;
    // SAFETY: The writable buffer has the exact supplied capacity. The native
    // call writes bytes into it and we check termination before using the path.
    let result = unsafe { ptsname_r(fd, name.as_mut_ptr().cast(), name.len()) };
    if result != 0 {
        #[cfg(target_os = "macos")]
        return Err(io::Error::last_os_error()); // Darwin returns -1 and sets errno.
        #[cfg(target_os = "linux")]
        return Err(io::Error::from_raw_os_error(result)); // glibc/musl return errno.
    }
    let path = CStr::from_bytes_until_nul(&name).map_err(io::Error::other)?;
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(Path::new(OsStr::from_bytes(path.to_bytes())))?;
    Ok((master, slave))
}

// A broken output pipe can kill the macOS monitor with SIGPIPE before it
// stops its worker on hangup. Only stdin owns the controlling terminal.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(in crate::managed) fn output_pty() -> io::Result<(File, File)> {
    use std::os::fd::AsRawFd;

    let (master, slave) = private_pty()?;
    let fd = slave.as_raw_fd();
    let mut settings = std::mem::MaybeUninit::uninit();
    // SAFETY: The slave stays open and tcgetattr initializes the supplied
    // termios on success. Only then do we modify and apply that local copy.
    unsafe {
        if libc::tcgetattr(fd, settings.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut settings = settings.assume_init();
        libc::cfmakeraw(&mut settings);
        if libc::tcsetattr(fd, libc::TCSANOW, &settings) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((master, slave))
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
#[allow(unsafe_code)]
fn descriptor_flags(file: &File) -> libc::c_int {
    use std::os::fd::AsRawFd;
    // SAFETY: Only read flags on the retained live descriptor.
    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) }
}
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod pty_tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    #[allow(unsafe_code)]
    fn output_has_no_foreground_group_or_echo() -> io::Result<()> {
        use std::io::{IsTerminal, Read, Write};
        use std::os::fd::AsRawFd;

        let (mut master, mut slave) = output_pty()?;
        assert!(slave.is_terminal());
        // SAFETY: Query only the live slave, without changing its session.
        let group = unsafe { libc::tcgetpgrp(slave.as_raw_fd()) };
        assert_eq!(group, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOTTY)
        );
        nonblocking(&master)?;
        master.write_all(b"probe\n")?;
        let mut input = [0; 6];
        slave.read_exact(&mut input)?;
        assert_eq!(&input, b"probe\n");
        assert_eq!(
            master.read(&mut input).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        Ok(())
    }

    #[test]
    fn private_pty_descriptors_are_close_on_exec() -> io::Result<()> {
        let (master, slave) = private_pty()?;
        for file in [&master, &slave] {
            let flags = descriptor_flags(file);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn private_pty() -> io::Result<(File, File)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "managed PTY ownership is not verified on this Unix platform",
    ))
}

pub(in crate::managed) struct ProcessGuard {
    master: Option<File>,
    group: libc::pid_t,
}

// Read-only test observation never signals a reaped/recycled process group.
#[cfg(test)]
pub(in crate::managed) struct TestChildObservation {
    group: libc::pid_t,
}
#[cfg(test)]
pub(in crate::managed) fn observe_test_descendant(
    group: u32,
    _pid: u32,
) -> io::Result<TestChildObservation> {
    let group = owned_group(group)?;
    Ok(TestChildObservation { group })
}
#[cfg(test)]
impl TestChildObservation {
    pub(in crate::managed) fn stopped(&self) -> io::Result<bool> {
        ProcessGuard {
            master: None,
            group: self.group,
        }
        .tree_stopped()
    }
}

fn owned_group(pid: u32) -> io::Result<libc::pid_t> {
    libc::pid_t::try_from(pid)
        .ok()
        .filter(|group| *group > 1)
        .ok_or_else(|| io::Error::other("invalid owned process group"))
}

#[test]
fn group_signals_exclude_special_pids() {
    for pid in [0, 1, u32::MAX] {
        assert!(owned_group(pid).is_err());
    }
    assert_eq!(owned_group(2).unwrap(), 2);
}

pub(in crate::managed) fn spawn(
    mut command: Command,
    helper: bool,
    lifetime: crate::managed::ManagedLifetime,
    io: crate::managed::process::ProcessIo,
) -> io::Result<(Child, ProcessGuard)> {
    command.stdin(if io.stdin_pipe {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    command.stdout(io.stdout.map_or_else(Stdio::null, Stdio::from));
    command.stderr(io.stderr.map_or_else(Stdio::null, Stdio::from));
    let (mut master, terminal) =
        if helper || lifetime == crate::managed::ManagedLifetime::CallerOwned {
            let (master, slave) = private_pty()?;
            // Helpers retain pipe stdin; their stderr supplies the private terminal.
            let terminal = if helper { 2 } else { 0 };
            if helper {
                command.stderr(Stdio::from(slave));
            } else {
                command.stdin(Stdio::from(slave));
            }
            (Some(master), Some(terminal))
        } else {
            (None, None)
        };
    configure_session(&mut command, terminal);
    let mut child = command.spawn()?;
    let group = owned_group(child.id()).inspect_err(|_| {
        // Never use an invalid group as a signal destination.
        drop(master.take());
        let _ = child.wait();
    })?;
    Ok((child, ProcessGuard { master, group }))
}

#[allow(unsafe_code)]
fn configure_session(command: &mut Command, terminal: Option<libc::c_int>) {
    // Darwin's _notify_fork_child accesses the libnotify globals before
    // pre_exec. Forking during their first initialization can strand the
    // child in _os_once_gate_corruption_abort. Complete it in the parent.
    #[cfg(target_os = "macos")]
    // SAFETY: This read-only token lookup takes an integer, registers
    // nothing and needs no valid token. Only initialization matters here.
    unsafe {
        notify_is_valid_token(-1);
    }
    // SAFETY: The closure executes only in the newly forked child. It calls
    // async-signal-safe native functions, allocates no memory, takes no locks,
    // resets child-only HUP/mask and never alters the parent's global signals.
    unsafe {
        command.pre_exec(move || {
            let session = libc::setsid();
            if session < 0 {
                return Err(io::Error::last_os_error());
            }
            if session <= 1 {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            if libc::signal(libc::SIGHUP, libc::SIG_DFL) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            let mut empty: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut empty) != 0
                || libc::sigprocmask(libc::SIG_SETMASK, &empty, ptr::null_mut()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if let Some(terminal) = terminal {
                if libc::ioctl(terminal, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

impl ProcessGuard {
    #[allow(unsafe_code)]
    pub(in crate::managed) fn stop(&mut self, child: &mut Child) -> io::Result<()> {
        self.master.take();
        // Only an exact unreaped child reserves this PID/group identity. After
        // reaping, master closure remains safe and no group signal is issued.
        if child.try_wait()?.is_none() {
            // SAFETY: The exact child is still unreaped. Signal only its own
            // separately created session/group after checking native membership.
            if unsafe { libc::getpgid(self.group) } == self.group
                // SAFETY: The unreaped leader identifies our private group.
                && unsafe { libc::kill(-self.group, libc::SIGKILL) } < 0
                && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
            {
                return Err(io::Error::last_os_error());
            }
            child.kill()?;
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(in crate::managed) fn tree_stopped(&self) -> io::Result<bool> {
        #[cfg(target_os = "macos")]
        return macos_group_stopped(self.group);

        #[cfg(not(target_os = "macos"))]
        {
            // SAFETY: Signal zero only observes the private group. A recycled ID can
            // cause conservative failure, never a signal to another process group.
            if unsafe { libc::kill(-self.group, 0) } == 0 {
                return Ok(false);
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                Ok(true)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn macos_group_stopped(group: libc::pid_t) -> io::Result<bool> {
    // Signal zero does not distinguish live members from exited kernel entries.
    // Query only this private group; zombies cannot execute or hold state files.
    // Treat incomplete/denied observations as errors, never as successful exit.
    const PROC_PGRP_ONLY: u32 = 2; // sys/proc_info.h
    let mut pids = [0_i32; 4096];
    let capacity = std::mem::size_of_val(&pids) as i32;
    // SAFETY: errno is thread-local; the initialized writable buffer is sized in
    // bytes as required by libproc. A zero result can otherwise mask an error.
    let bytes = unsafe {
        *libc::__error() = 0;
        libc::proc_listpids(
            PROC_PGRP_ONLY,
            group as u32,
            pids.as_mut_ptr().cast(),
            capacity,
        )
    };
    if bytes == 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(0) {
            Ok(true)
        } else {
            Err(error)
        };
    }
    if bytes < 0
        || bytes >= capacity
        || !(bytes as usize).is_multiple_of(std::mem::size_of::<i32>())
    {
        return Err(io::Error::other("private group observation was incomplete"));
    }
    for pid in pids
        .iter()
        .take(bytes as usize / std::mem::size_of::<i32>())
        .copied()
        .filter(|pid| *pid > 0)
    {
        // SAFETY: proc_bsdinfo is a plain C output struct; its full byte size and
        // flavor match the native SDK. Inspect fields only on a complete result.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of_val(&info) as i32;
        // SAFETY: The live output struct has exactly the supplied byte size.
        let read = unsafe {
            *libc::__error() = 0;
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if read != size {
            let error = io::Error::last_os_error();
            if read == 0 && error.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            return Err(if read == 0 && error.raw_os_error() != Some(0) {
                error
            } else {
                io::Error::other("private member observation was incomplete")
            });
        }
        if info.pbi_pgid == group as u32 && info.pbi_status != libc::SZOMB {
            return Ok(false);
        }
    }
    Ok(true)
}

#[allow(unsafe_code)]
fn effective_uid() -> libc::uid_t {
    // SAFETY: No arguments or writable memory. Reads the effective user ID.
    unsafe { libc::geteuid() }
}

fn check_directory_metadata(metadata: &Metadata) -> io::Result<()> {
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 || metadata.uid() != effective_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state must belong exclusively to the current user",
        ));
    }
    Ok(())
}

// A trailing slash makes POSIX resolve a directory symlink before lstat
// or O_NOFOLLOW sees the final component. Preserve all other native bytes.
pub(in crate::managed) fn directory_leaf(path: &Path) -> &Path {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let bytes = path.as_os_str().as_bytes();
    match bytes.iter().rposition(|&byte| byte != b'/') {
        Some(last) => Path::new(OsStr::from_bytes(&bytes[..=last])),
        None => path,
    }
}

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory_leaf(path))
}

fn check_file_acl(_file: &File, _metadata: &Metadata) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    macos_acl::check(_file, _metadata.uid())?;
    Ok(())
}

pub(in crate::managed) fn private_directory(path: &Path, metadata: &Metadata) -> io::Result<()> {
    check_directory_metadata(metadata)?;
    let opened = open_directory(path)?;
    let actual = opened.metadata()?;
    if (actual.dev(), actual.ino()) != (metadata.dev(), metadata.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private directory changed while checking its access",
        ));
    }
    check_directory_metadata(&actual)?;
    check_file_acl(&opened, &actual)?;
    Ok(())
}

#[test]
fn directory_handles_reject_links_even_with_trailing_slashes() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("private").join("");
    create_directory(&root)?;
    let metadata = retain_private_directory(&root)?.metadata()?;
    private_directory(&root, &metadata)?;
    let link = temp.path().join("link");
    std::os::unix::fs::symlink(&root, &link)?;
    let spelling = temp.path().join("link///");
    assert!(retain_private_directory(&spelling).is_err());
    assert!(private_directory(&spelling, &metadata).is_err());
    assert_eq!(
        create_directory(&spelling).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    Ok(())
}

#[test]
fn private_directory_rejects_replaced_inode() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = super::private_test_directory(temp.path());
    let previous = fs::metadata(&root)?;
    fs::rename(&root, temp.path().join("previous"))?;
    create_directory(&root)?;
    assert!(private_directory(&root, &previous).is_err());
    Ok(())
}

pub(in crate::managed) fn create_directory(path: &Path) -> io::Result<()> {
    let path = directory_leaf(path);
    fs::DirBuilder::new().mode(0o700).create(path)?;
    #[cfg(target_os = "macos")]
    {
        let opened = open_directory(path)?;
        let metadata = opened.metadata()?;
        check_directory_metadata(&metadata)?;
        check_file_acl(&opened, &metadata)?;
    }
    Ok(())
}

pub(in crate::managed) fn retain_private_directory(path: &Path) -> io::Result<File> {
    let file = open_directory(path)?;
    let metadata = file.metadata()?;
    check_directory_metadata(&metadata)?;
    check_file_acl(&file, &metadata)?;
    Ok(file)
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .mode(0o600)
        // Do not block opening a substituted FIFO before the regular-file
        // check can reject it. O_NONBLOCK has no effect on ordinary files.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    options
}

fn check_private_control(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != effective_uid()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "control file must be private and regular",
        ));
    }
    check_file_acl(file, &metadata)
}

pub(crate) fn open_private(path: &Path, read_only: bool) -> io::Result<File> {
    let mut options = options();
    options.read(true);
    if !read_only {
        options.write(true).create(true);
    }
    let file = options.open(path)?;
    check_private_control(&file)?;
    Ok(file)
}

pub(in crate::managed) fn open_existing_private_writable(path: &Path) -> io::Result<File> {
    let file = options().read(true).write(true).open(path)?;
    check_private_control(&file)?;
    Ok(file)
}

pub(in crate::managed) fn open_movable_copy_lock(path: &Path) -> io::Result<File> {
    open_existing_private_writable(path)
}

// Direct downloads may use a shared parent. Pin creation to its open
// descriptor and require a private file before accepting any payload.
pub(in crate::managed) fn create_direct_output(directory: &File, path: &Path) -> io::Result<File> {
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing output name"))?;
    let file = preparation::open_at(
        directory,
        Path::new(leaf),
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
    )?;
    check_private_control(&file)?;
    Ok(file)
}

pub(in crate::managed) fn open_download_removal(path: &Path) -> io::Result<File> {
    open_existing_private_writable(path)
}

#[allow(unsafe_code)]
pub(in crate::managed) fn remove_download_entry(
    directory: &File,
    path: &Path,
    expected: &File,
) -> io::Result<()> {
    use std::{ffi::CString, os::fd::AsRawFd, os::unix::ffi::OsStrExt};
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing download entry name"))?;
    let leaf = CString::new(leaf.as_bytes())?;
    // SAFETY: The directory descriptor and terminated leaf name remain live.
    // Only this private staging directory is referenced; no link is followed.
    let opened = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful openat returned a uniquely owned descriptor.
    let opened = unsafe { File::from_raw_fd(opened) };
    check_private_control(&opened)?;
    if observed_file_stamp(&opened)? != observed_file_stamp(expected)? {
        return Err(io::Error::other("download entry changed before removal"));
    }
    crate::managed::transfer_staging::check_staging_io()?;
    // SAFETY: Same pinned private directory and leaf, under the download's
    // exclusive registration lock. No recursive removal or target follows.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let file = options()
        .write(true)
        .read(true)
        .create_new(true)
        .open(path)?;
    check_private_control(&file)?;
    Ok(file)
}

pub(in crate::managed) fn protect_generated(path: &Path) -> io::Result<()> {
    let file = options().read(true).write(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("generated resource is not regular"));
    }
    check_file_acl(&file, &metadata)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

pub(in crate::managed) fn open_owned_lock(path: &Path) -> io::Result<File> {
    let file = options().read(true).write(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != effective_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "upstream lock is not an owned regular file",
        ));
    }
    check_file_acl(&file, &metadata)?;
    Ok(file)
}

pub(in crate::managed) fn open_snapshot_input(path: &Path) -> io::Result<File> {
    let file = options().read(true).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != effective_uid() {
        return Err(io::Error::other(
            "snapshot input must be an owned regular file",
        ));
    }
    check_file_acl(&file, &metadata)?;
    Ok(file)
}

pub(in crate::managed) fn open_observed_resource(path: &Path, directory: bool) -> io::Result<File> {
    let file = options().read(true).open(path)?;
    let metadata = file.metadata()?;
    if if directory {
        !metadata.is_dir()
    } else {
        !metadata.is_file()
    } {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected program resource type",
        ));
    }
    Ok(file)
}

pub(crate) fn observed_file_stamp(file: &File) -> io::Result<super::FileStamp> {
    let metadata = file.metadata()?;
    let mut id = [0; 16];
    id[..8].copy_from_slice(&metadata.ino().to_le_bytes());
    Ok(super::FileStamp {
        identity: super::FileIdentity {
            volume: metadata.dev(),
            file: id,
        },
        bytes: metadata.len(),
        links: metadata.nlink(),
        modified: [metadata.mtime(), metadata.mtime_nsec()],
        changed: [metadata.ctime(), metadata.ctime_nsec()],
    })
}

#[cfg(all(test, target_os = "macos"))]
mod acl_tests {
    use super::*;

    /// Only ACL metadata on a disposable object is examined here.
    fn chmod(path: &Path, flags: &[&str]) {
        let status = Command::new("/bin/chmod")
            .args(flags)
            .arg(path)
            .status()
            .expect("invoke synthetic ACL control");
        assert!(status.success());
    }

    #[test]
    fn macos_private_acl_admits_plain_and_deny_only_objects() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("private");
        create_directory(&path)?;
        private_directory(&path, &fs::symlink_metadata(&path)?)?;
        chmod(&path, &["+a", "everyone deny delete"]);
        let result = private_directory(&path, &fs::symlink_metadata(&path)?);
        chmod(&path, &["-N"]);
        result?;
        let control = path.join("control");
        let file = create_private(&control)?;
        drop(file);
        chmod(&control, &["+a", "everyone deny delete"]);
        let result = open_private(&control, true);
        chmod(&control, &["-N"]);
        result?;
        Ok(())
    }

    #[test]
    fn macos_private_acl_rejects_effective_or_inheritable_grants_before_data() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("synthetic-parent");
        create_directory(&root)?;
        let control = root.join("control");
        chmod(
            &root,
            &[
                "+a",
                "everyone allow list,read,directory_inherit,file_inherit",
            ],
        );
        let original_mode = fs::metadata(&root)?.mode();
        let original_inode = fs::metadata(&root)?.ino();
        assert_eq!(
            private_directory(&root, &fs::symlink_metadata(&root)?)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let child = root.join("backup");
        assert_eq!(
            create_directory(&child).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            create_private(&control).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::metadata(&control)?.len(), 0);
        let direct = root.join("direct");
        let rejected = crate::managed::transfer_staging::DirectOutput::create(direct.clone());
        assert_eq!(
            rejected.err().map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(fs::metadata(direct)?.len(), 0);
        assert_eq!(fs::read_dir(&child)?.count(), 0);
        assert_eq!(fs::metadata(&root)?.mode(), original_mode);
        assert_eq!(fs::metadata(&root)?.ino(), original_inode);
        assert_eq!(
            open_private(&control, true).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        Ok(())
    }
}

mod preparation {
    use super::*;
    use crate::managed::native::{preparation::leaf, Directory, FileIdentity};
    use std::{
        ffi::CString,
        os::{fd::AsRawFd, unix::ffi::OsStrExt},
        path::Component,
    };

    fn name(path: &Path) -> io::Result<CString> {
        Ok(CString::new(leaf(path)?.as_bytes())?)
    }

    #[allow(unsafe_code)]
    pub(super) fn open_at(parent: &File, path: &Path, flags: i32) -> io::Result<File> {
        let name = name(path)?;
        // SAFETY: The descriptor and terminated component are live. The variadic
        // creation mode is promoted to int on Darwin and fits mode_t on Unix.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_int,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Successful openat transfers one new descriptor to File.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY;

    impl Directory {
        pub(crate) fn identity(&self) -> io::Result<FileIdentity> {
            Ok(observed_file_stamp(&self.file)?.identity)
        }

        pub(crate) fn walk(path: &Path) -> io::Result<Self> {
            let mut parts = path.components();
            if parts.next() != Some(Component::RootDir) {
                return Err(io::Error::other("expected absolute directory"));
            }
            let mut file = open_directory(Path::new("/"))?;
            #[cfg(target_os = "macos")]
            if let Some(Component::Normal(first)) = parts.clone().next() {
                let component = Path::new(first);
                if matches!(component.to_str(), Some("var" | "tmp")) {
                    let alias = Path::new("/").join(component);
                    let metadata = fs::symlink_metadata(&alias)?;
                    if metadata.is_symlink()
                        && metadata.uid() == 0
                        && fs::read_link(alias)?.as_os_str()
                            == Path::new("private").join(component).as_os_str()
                    {
                        file = open_at(&file, Path::new("private"), DIRECTORY)?;
                    }
                }
            }
            for part in parts {
                let Component::Normal(component) = part else {
                    return Err(io::Error::other("invalid directory component"));
                };
                let component = Path::new(component);
                file = open_at(&file, component, DIRECTORY)?;
            }
            Ok(Self {
                file,
                path: path.to_owned(),
            })
        }

        pub(crate) fn open_regular_in(&self, path: &Path) -> io::Result<File> {
            let file = open_at(&self.file, path, libc::O_RDONLY | libc::O_NONBLOCK)?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::other("expected regular file"));
            }
            Ok(file)
        }
    }

    #[cfg(feature = "download")]
    impl Directory {
        pub(crate) fn check_private(&self) -> io::Result<()> {
            let metadata = self.file.metadata()?;
            check_directory_metadata(&metadata)?;
            check_file_acl(&self.file, &metadata)
        }

        #[allow(unsafe_code)]
        pub(crate) fn create_private_directory_in(&self, path: &Path) -> io::Result<Self> {
            let child = name(path)?;
            // SAFETY: Live parent descriptor and a single terminated component.
            if unsafe { libc::mkdirat(self.file.as_raw_fd(), child.as_ptr(), 0o700) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let directory = Self {
                path: self.path.join(path),
                file: open_at(&self.file, path, DIRECTORY)?,
            };
            directory.verify()?;
            Ok(directory)
        }

        pub(crate) fn create_private_file_in(&self, path: &Path) -> io::Result<File> {
            let file = open_at(
                &self.file,
                path,
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
            )?;
            check_private_control(&file)?;
            Ok(file)
        }

        pub(crate) fn checked_file(&self, path: &Path, expected: FileIdentity) -> io::Result<File> {
            let file = self.open_regular_in(path)?;
            check_private_control(&file)?;
            if observed_file_stamp(&file)?.identity != expected {
                return Err(io::Error::other("staged file changed"));
            }
            Ok(file)
        }

        #[allow(unsafe_code)]
        pub(crate) fn link_new_in(&self, source: &Path, destination: &Path) -> io::Result<()> {
            let source = name(source)?;
            let destination = name(destination)?;
            let fd = self.file.as_raw_fd();
            // SAFETY: Both names are live single components of the same pinned directory.
            if unsafe { libc::linkat(fd, source.as_ptr(), fd, destination.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        pub(crate) fn unlink_checked_in(
            &self,
            path: &Path,
            expected: FileIdentity,
        ) -> io::Result<()> {
            let file = self.checked_file(path, expected)?;
            remove_download_entry(&self.file, path, &file)
        }

        #[allow(unsafe_code)]
        pub(crate) fn remove_child(&self, path: &Path, child: Self) -> io::Result<()> {
            let current = open_at(&self.file, path, DIRECTORY)?;
            if observed_file_stamp(&current)?.identity != observed_file_stamp(&child.file)?.identity
            {
                return Err(io::Error::other("directory changed"));
            }
            let name = name(path)?;
            // SAFETY: Live pinned parent, checked child name and nonrecursive directory removal.
            if unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) }
                != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }
}

// The caller controls the parent and may select it through a symlink.
// Private children still go through retain_private_directory.
pub(in crate::managed) fn download_parent(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
}

#[allow(unsafe_code)]
pub(in crate::managed) fn link_download(
    staging: &File,
    source: &Path,
    parent: &File,
    destination: &Path,
) -> io::Result<()> {
    use std::{ffi::CString, os::fd::AsRawFd, os::unix::ffi::OsStrExt};
    fn leaf(path: &Path) -> io::Result<CString> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("missing download filename"))?;
        Ok(CString::new(name.as_bytes())?)
    }
    let source = leaf(source)?;
    let destination = leaf(destination)?;
    // SAFETY: Both anchored descriptors and both NUL-terminated single names
    // live through linkat. Zero flags neither follow nor replace a link.
    if unsafe {
        libc::linkat(
            staging.as_raw_fd(),
            source.as_ptr(),
            parent.as_raw_fd(),
            destination.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(unsafe_code)]
pub(in crate::managed) fn nonblocking(reader: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    let mut enabled: libc::c_int = 1;
    // SAFETY: Only the private read end changes mode. The descriptor and the
    // native integer required by FIONBIO remain live throughout the call.
    if unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONBIO as _, &mut enabled) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
