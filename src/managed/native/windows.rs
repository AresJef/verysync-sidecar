//! Windows private resources; all unsafe operations stay at this native boundary.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use std::process::Command;
mod launch;
pub(in crate::managed) use launch::Child;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation, IsValidSid, TokenUser,
    ACCESS_ALLOWED_ACE, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, ResumeThread};

pub(in crate::managed) struct ProcessGuard(OwnedHandle);

// Observe the held descendant process, not a duplicated Job handle. Keeping a
// Job open in a test would conceal an erroneous kill-on-last-close policy.
#[cfg(test)]
pub(in crate::managed) struct TestChildObservation(OwnedHandle);
#[cfg(test)]
#[allow(unsafe_code)]
pub(in crate::managed) fn observe_test_descendant(
    _group: u32,
    pid: u32,
) -> io::Result<TestChildObservation> {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
    // SAFETY: Read-only synchronization access to a task-owned descendant PID.
    // The returned noninheritable handle retains its identity across root exit.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Successful OpenProcess returns one uniquely owned live handle.
    Ok(TestChildObservation(unsafe {
        OwnedHandle::from_raw_handle(handle)
    }))
}
#[cfg(test)]
impl TestChildObservation {
    #[allow(unsafe_code)]
    pub(in crate::managed) fn stopped(&self) -> io::Result<bool> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        // SAFETY: Zero-time read-only observation on the retained process handle.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

pub(in crate::managed) fn spawn(
    command: Command,
    helper: bool,
    lifetime: crate::managed::ManagedLifetime,
    io: crate::managed::process::ProcessIo,
) -> io::Result<(Child, ProcessGuard)> {
    let guard = private_job(helper || lifetime == crate::managed::ManagedLifetime::CallerOwned)?;
    let (mut child, thread) = launch::create(&command, io, &guard.0)?;
    if !resume_initial_thread(&thread) {
        let error = io::Error::other("unexpected initial suspend count");
        let _ = guard.stop(&mut child);
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, guard))
}

#[allow(unsafe_code)]
fn resume_initial_thread(thread: &OwnedHandle) -> bool {
    // SAFETY: The suspended initial thread is retained after creation in our private Job.
    unsafe { ResumeThread(thread.as_raw_handle()) == 1 }
}

#[allow(unsafe_code)]
fn private_job(caller_owned: bool) -> io::Result<ProcessGuard> {
    // SAFETY: Null attributes/name create an unnamed noninheritable private Job.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Successful API returned one newly owned handle.
    let guard = ProcessGuard(unsafe { OwnedHandle::from_raw_handle(raw) });
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    if caller_owned {
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    // SAFETY: Live Job and correctly typed initialized native structure/length.
    if unsafe {
        SetInformationJobObject(
            guard.0.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(guard)
}

impl ProcessGuard {
    #[allow(unsafe_code)]
    pub(in crate::managed) fn stop(&self, _child: &mut Child) -> io::Result<()> {
        if !self.tree_stopped()? {
            // SAFETY: Only the private contained tree is terminated.
            if unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(in crate::managed) fn tree_stopped(&self) -> io::Result<bool> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: Correct native class, writable structure, byte length and live Job.
        if unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                ptr::from_mut(&mut info).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses == 0)
    }
}

struct LocalAllocation(*mut core::ffi::c_void);
impl Drop for LocalAllocation {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Only successful LocalAlloc-based API results enter this owner.
        unsafe {
            LocalFree(self.0);
        }
    }
}

#[allow(unsafe_code)]
fn owner_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: Current-process pseudo handle and a valid writable output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Successful OpenProcessToken returns one owned valid handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut length = 0;
    // SAFETY: The first query deliberately supplies no buffer to obtain its size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut length,
        );
    }
    if length == 0 || length > 65536 {
        return Err(io::Error::other("invalid token information size"));
    }
    let mut storage = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
    // SAFETY: Aligned writable storage covers the requested size; token is live.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Successful TokenUser result contains a valid SID within the buffer.
    let sid = unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = ptr::null_mut();
    // SAFETY: Valid SID and writable output; successful allocation is uniquely owned.
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(text.cast());
    let mut units = Vec::new();
    for index in 0..512 {
        // SAFETY: A successful Windows SID conversion produces a NUL-terminated
        // SID string; valid SID strings are much shorter than the bound.
        let unit = unsafe { *text.add(index) };
        if unit == 0 {
            return String::from_utf16(&units)
                .map_err(|_| io::Error::other("invalid SID encoding"));
        }
        units.push(unit);
    }
    Err(io::Error::other("SID string exceeds limit"))
}

#[allow(unsafe_code)]
fn sid(text: &str) -> io::Result<LocalAllocation> {
    let wide: Vec<_> = text.encode_utf16().chain(Some(0)).collect();
    let mut result = ptr::null_mut();
    // SAFETY: NUL-terminated input and writable output, freed through LocalFree.
    if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut result) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(result))
}

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

fn allowed_principals(caller: &str) -> impl Iterator<Item = &str> {
    std::iter::once(caller).chain((caller != SYSTEM).then_some(SYSTEM))
}

#[allow(unsafe_code)]
fn private_acl(file: &File, directory: bool) -> io::Result<()> {
    let mut owner = ptr::null_mut();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: A live opened file handle and correctly typed writable outputs.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let _allocation = LocalAllocation(descriptor);
    if descriptor.is_null() || owner.is_null() || acl.is_null() {
        return Err(io::Error::other("state owner or DACL is missing"));
    }
    let caller = owner_sid()?;
    let principals = allowed_principals(&caller)
        .map(sid)
        .collect::<io::Result<Vec<_>>>()?;
    let administrators = sid(ADMINISTRATORS)?;
    // Elevated native files can have the built-in Administrators default owner.
    // This group is already inside the machine administrator trust boundary.
    // It receives no DACL grant here.
    // SAFETY: All SIDs are live in checked native allocations.
    let trusted_owner = unsafe {
        IsValidSid(owner) != 0
            && (EqualSid(owner, administrators.0) != 0
                || principals.iter().any(|known| EqualSid(owner, known.0) != 0))
    };
    if !trusted_owner {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the state has a different owner. Use a new private directory or ask an administrator to review ownership before migrating",
        ));
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: Successful API returns a live descriptor and DACL.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid OS-returned ACL inside the owned descriptor.
    if (directory && control & SE_DACL_PROTECTED == 0)
        || usize::from(unsafe { (*acl).AceCount }) != principals.len()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state DACL is not exclusively private",
        ));
    }
    let mut seen = vec![false; principals.len()];
    for index in 0..principals.len() {
        let mut raw = ptr::null_mut();
        // SAFETY: Index is within the checked ACL count, with writable output.
        if unsafe { GetAce(acl, index as u32, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The OS returned an aligned ACE. Check its header before payload.
        let header = unsafe { &*raw.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        let flags = u32::from(header.AceFlags);
        let inheritance = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        if header.AceType != 0
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            || flags & (INHERIT_ONLY_ACE | NO_PROPAGATE_INHERIT_ACE) != 0
            || (directory && flags & inheritance != inheritance)
        {
            return Err(io::Error::other("unexpected state ACE"));
        }
        // SAFETY: Checked allowed-ACE type and size in a valid OS descriptor.
        let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
        let principal = ptr::from_ref(&ace.SidStart).cast_mut().cast();
        // SAFETY: ACE SID validated before comparison to independently owned SIDs.
        if ace.Mask != FILE_ALL_ACCESS || unsafe { IsValidSid(principal) } == 0 {
            return Err(io::Error::other("invalid state ACE"));
        }
        let Some(matched) = principals
            .iter()
            // SAFETY: Both validated SIDs remain live during comparison.
            .position(|known| unsafe { EqualSid(principal, known.0) } != 0)
        else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected state principal",
            ));
        };
        if seen[matched] {
            return Err(io::Error::other("duplicate state principal"));
        }
        seen[matched] = true;
    }
    Ok(())
}

pub(in crate::managed) fn private_directory(path: &Path, _metadata: &Metadata) -> io::Result<()> {
    retain_private_directory(path).map(drop)
}

pub(in crate::managed) fn retain_private_directory(path: &Path) -> io::Result<File> {
    let file = options()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "state directory must not be a reparse point",
        ));
    }
    private_acl(&file, true)?;
    Ok(file)
}

pub(in crate::managed) fn create_directory(path: &Path) -> io::Result<()> {
    let caller = owner_sid()?;
    let mut sddl = format!("O:{caller}D:P");
    for principal in allowed_principals(&caller) {
        use std::fmt::Write;
        write!(sddl, "(A;OICI;FA;;;{principal})").expect("writing to a String cannot fail");
    }
    create_directory_with_sddl(path, &sddl)?;
    retain_private_directory(path).map(drop)
}

#[allow(unsafe_code)]
fn create_directory_with_sddl(path: &Path, sddl: &str) -> io::Result<()> {
    let sddl: Vec<_> = sddl.encode_utf16().chain(Some(0)).collect();
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: NUL-terminated SDDL, revision 1 and writable output.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: Live descriptor and native path. Privacy applies atomically when
    // creating the directory, before any identity or credential file exists.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options
}

pub(crate) fn open_private(path: &Path, read_only: bool) -> io::Result<File> {
    let mut options = options();
    options.read(true);
    if !read_only {
        options.write(true).create(true);
    }
    let file = options.open(path)?;
    validate_control_file(file)
}

fn validate_control_file(file: File) -> io::Result<File> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(
            "control file must be regular and not a reparse point",
        ));
    }
    private_acl(&file, false)?;
    Ok(file)
}

pub(in crate::managed) fn open_existing_private_writable(path: &Path) -> io::Result<File> {
    validate_control_file(options().read(true).write(true).open(path)?)
}

pub(in crate::managed) fn open_movable_copy_lock(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    validate_control_file(
        options()
            .read(true)
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(path)?,
    )
}

/// A conflicting handle alone does not establish ownership. Probe the same
/// exclusive lock as the writer without requesting deletion or changing data.
pub(in crate::managed) fn download_registration_busy(path: &Path, error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32)
        && open_existing_private_writable(path).is_ok_and(|file| {
            matches!(
                crate::internal::fs_safe::LockedFile::exclusive(file),
                Err(std::fs::TryLockError::WouldBlock)
            )
        })
}

pub(in crate::managed) fn open_download_removal(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    open_for_removal(path, FILE_SHARE_READ | FILE_SHARE_DELETE)
}

fn open_for_removal(path: &Path, sharing: u32) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};
    // Deny concurrent writers. An existing reader that excluded deletion
    // causes this open to fail, so its file is preserved.
    let file = options()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(sharing)
        .open(path)?;
    validate_control_file(file)
}

#[allow(unsafe_code)]
pub(in crate::managed) fn remove_download_entry(
    _directory: &File,
    _path: &Path,
    expected: &File,
) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfoEx, SetFileInformationByHandle, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX,
    };
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: The verified removal handle and buffer remain live. Windows
    // removes the opened link on close, leaving any published link in place.
    if unsafe {
        SetFileInformationByHandle(
            expected.as_raw_handle(),
            FileDispositionInfoEx,
            (&disposition as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } == 0
    {
        use windows_sys::Win32::{
            Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED},
            Storage::FileSystem::{FileDispositionInfo, FILE_DISPOSITION_INFO},
        };
        let error = io::Error::last_os_error();
        if !matches!(
            error.raw_os_error().map(|code| code as u32),
            Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED)
        ) {
            return Err(error);
        }
        let legacy = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: Only the unsupported disposition class changes. The same
        // checked DELETE handle remains open through this call.
        if unsafe {
            SetFileInformationByHandle(
                expected.as_raw_handle(),
                FileDispositionInfo,
                ptr::from_ref(&legacy).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn create_private(path: &Path) -> io::Result<File> {
    let file = options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?;
    validate_control_file(file)
}

pub(in crate::managed) fn protect_generated(path: &Path) -> io::Result<()> {
    open_private(path, true).map(drop)
}

pub(in crate::managed) fn open_owned_lock(path: &Path) -> io::Result<File> {
    // This is an observation of an existing upstream resource, not admission
    // that may create the library's own private control files.
    let file = options().read(true).write(true).open(path)?;
    validate_control_file(file)
}

pub(in crate::managed) fn open_snapshot_input(path: &Path) -> io::Result<File> {
    open_private(path, true)
}

pub(in crate::managed) fn open_observed_resource(path: &Path, directory: bool) -> io::Result<File> {
    observe_resource(path, directory, FILE_SHARE_READ)
}

pub(in crate::managed) fn download_output(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    observe_resource(
        path,
        false,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    )
}

fn observe_resource(path: &Path, directory: bool, sharing: u32) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(sharing)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected program resource type",
        ));
    }
    Ok(file)
}

pub(crate) fn observed_file_stamp(file: &File) -> io::Result<super::FileStamp> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileBasicInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx, FILE_BASIC_INFO,
        FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS, FILE_STANDARD_INFO,
    };
    #[allow(unsafe_code)]
    fn read<T: Default>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
        let mut record = T::default();
        // SAFETY: The file handle remains open. The requested class and output
        // struct match at the call sites, and the pointer is writable for sizeof(T).
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                (&mut record as *mut T).cast(),
                size_of::<T>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(record)
    }
    let id: FILE_ID_INFO = read(file, FileIdInfo)?;
    let standard: FILE_STANDARD_INFO = read(file, FileStandardInfo)?;
    let basic: FILE_BASIC_INFO = read(file, FileBasicInfo)?;
    let bytes = standard.EndOfFile.try_into().map_err(io::Error::other)?;
    Ok(super::FileStamp {
        identity: super::FileIdentity {
            volume: id.VolumeSerialNumber,
            file: id.FileId.Identifier,
        },
        bytes,
        links: u64::from(standard.NumberOfLinks),
        modified: [basic.LastWriteTime, 0],
        changed: [basic.ChangeTime, 0],
    })
}

#[cfg(test)]
#[allow(unsafe_code)]
fn query_membership(guard: &ProcessGuard, child: &Child) -> (bool, u64, i32, i32) {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{JobObjects::IsProcessInJob, Threading::GetProcessTimes},
    };
    let job = guard.0.as_raw_handle();
    let mut child_member = 0;
    let mut host_member = 0;
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: The private Job, child, initial thread and host handles are
    // live, and each native query has separate writable output.
    let measured = unsafe {
        IsProcessInJob(child.as_raw_handle(), job, &mut child_member) != 0
            && IsProcessInJob(GetCurrentProcess(), job, &mut host_member) != 0
            && GetProcessTimes(
                child.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            ) != 0
    };
    let born = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    (measured, born, child_member, host_member)
}
#[cfg(test)]
#[allow(unsafe_code)]
fn wait_for_close(child: &Child) -> bool {
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject};
    // SAFETY: Wait only on the exact still-unresumed process with a bound.
    unsafe { WaitForSingleObject(child.as_raw_handle(), 10_000) == WAIT_OBJECT_0 }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_private_directories_and_controls_reopen_for_the_actual_caller() -> io::Result<()> {
        let caller = owner_sid()?;
        if std::env::var_os("VSS_WINDOWS_REQUIRE_SYSTEM").is_some() {
            assert_eq!(caller, SYSTEM);
        }
        let fixture = tempfile::tempdir()?;
        let path = fixture.path().join("state");
        create_directory(&path)?;
        drop(retain_private_directory(&path)?);
        let control = path.join("private-test-control");
        let content = b"synthetic file";
        std::io::Write::write_all(&mut create_private(&control)?, content)?;
        let mut reopened = open_private(&control, true)?;
        let mut observed = Vec::new();
        std::io::Read::read_to_end(&mut reopened, &mut observed)?;
        assert_eq!(observed, content);
        let leased_state = fixture.path().join("leased-state");
        use crate::managed::state::StateLease;
        let acquire = || StateLease::acquire(&leased_state).map_err(io::Error::other);
        drop(acquire()?);
        drop(acquire()?);
        let extra = fixture.path().join("extra-grant");
        let grants: String = allowed_principals(&caller)
            .map(|sid| format!("(A;OICI;FA;;;{sid})"))
            .collect();
        create_directory_with_sddl(&extra, &format!("O:{caller}D:P{grants}(A;OICI;FR;;;WD)"))?;
        assert_eq!(
            retain_private_directory(&extra).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        println!(
            "Windows native ACL evidence: caller_is_system={}, expected_principals={}, private state, lease and controls reopened, extra ACL rejected",
            caller == SYSTEM,
            allowed_principals(&caller).count()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires a disposable Windows service-owned ACL fixture"]
    fn windows_rejects_the_foreign_owner_before_mutating_directory_or_file() -> io::Result<()> {
        let root = std::env::var_os("VSS_WINDOWS_FOREIGN_FIXTURE")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| io::Error::other("an isolated foreign-owner fixture is required"))?;
        let directory = root.join("foreign-state");
        let error = retain_private_directory(&directory).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("the state has a different owner"));
        let file = root.join("foreign-control.bin");
        let error = open_private(&file, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error
            .to_string()
            .contains("the state has a different owner"));
        assert_eq!(std::fs::read(file)?, b"synthetic foreign control");
        assert_eq!(
            std::fs::read(directory.join("sample.bin"))?,
            b"synthetic foreign state"
        );
        println!("Windows owner evidence: opened foreign-owned state and control were refused before writing; both canaries are unchanged.");
        Ok(())
    }

    #[test]
    fn windows_job_contains_child_before_the_first_resume() -> io::Result<()> {
        let guard = private_job(true)?;
        let mut command = Command::new(std::env::current_exe()?);
        command.arg("--list").env_clear().envs(std::env::vars_os());
        let io = crate::managed::process::ProcessIo {
            stdin_pipe: false,
            stdout: None,
            stderr: None,
        };
        let (mut child, thread) = launch::create(&command, io, &guard.0)?;
        let (measured, born, child_member, host_member) = query_membership(&guard, &child);
        let pid = child.id();
        assert!(child.try_wait()?.is_none());
        drop(guard);
        let closed = wait_for_close(&child);
        if !closed {
            child.kill()?;
            child.wait()?;
        }
        drop(thread);
        assert!(measured && born != 0 && child_member != 0 && host_member == 0 && closed);
        println!("Windows native Job evidence: exact_pid={pid}, creation_filetime={born}, child_member_before_resume=true, unrelated_host_member=false, reaped_on_last_job_handle_close=true");
        Ok(())
    }
}

#[cfg(feature = "download")]
pub(super) struct PinnedHandle {
    path: std::path::PathBuf,
    identity: super::FileIdentity,
    file: std::sync::Arc<std::sync::Mutex<Option<File>>>,
}

#[cfg(feature = "download")]
mod preparation {
    use super::*;
    use crate::managed::native::{preparation::leaf, Directory, FileIdentity};
    use std::path::{Component, PathBuf, Prefix, PrefixComponent};
    use std::sync::{Arc, Mutex, Weak};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_TRAVERSE,
    };

    fn volume_root(prefix: PrefixComponent<'_>) -> PathBuf {
        let mut current = PathBuf::from(prefix.as_os_str());
        current.push(Component::RootDir);
        current
    }

    fn open_stage_for_removal(path: &Path) -> io::Result<File> {
        // The source must not move between validation and publication.
        retry_sharing_violation(|| open_for_removal(path, FILE_SHARE_READ))
    }

    fn retry_sharing_violation(open: impl Fn() -> io::Result<File>) -> io::Result<File> {
        let mut attempt = 0;
        loop {
            match open() {
                Ok(file) => return Ok(file),
                Err(error) => {
                    let Some(delay) = crate::internal::fs_safe::sharing_delay(&error, attempt)
                    else {
                        return Err(error);
                    };
                    attempt += 1;
                    std::thread::sleep(delay);
                }
            }
        }
    }

    fn pin(path: &Path, access: u32) -> io::Result<File> {
        pin_with_share(path, access, FILE_SHARE_READ)
    }

    fn pin_with_share(path: &Path, access: u32, sharing: u32) -> io::Result<File> {
        let file = options()
            .share_mode(sharing)
            .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE | access)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let attributes = file.metadata()?.file_attributes();
        if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
            != FILE_ATTRIBUTE_DIRECTORY
        {
            return Err(io::Error::other(
                "expected directory without reparse points",
            ));
        }
        Ok(file)
    }

    fn pinned(file: &Option<File>) -> io::Result<&File> {
        file.as_ref()
            .ok_or_else(|| io::Error::other("directory pin unavailable"))
    }

    fn verify_identity(file: &File, expected: FileIdentity) -> io::Result<()> {
        if observed_file_stamp(file)?.identity != expected {
            return Err(io::Error::other("directory changed"));
        }
        Ok(())
    }

    // Overlap handles in both directions so delete sharing is never granted.
    // A failed restoration invalidates the directory for every subsequent operation.
    struct RestorePin<'a> {
        slot: &'a mut Option<File>,
        path: &'a Path,
        identity: FileIdentity,
        error: &'a mut Option<io::Error>,
    }

    impl Drop for RestorePin<'_> {
        fn drop(&mut self) {
            let strict = retry_sharing_violation(|| pin(self.path, 0)).and_then(|file| {
                verify_identity(&file, self.identity)?;
                Ok(file)
            });
            match strict {
                Ok(file) => *self.slot = Some(file),
                Err(error) => {
                    *self.slot = None;
                    *self.error = Some(error);
                }
            }
        }
    }

    impl PinnedHandle {
        fn open(path: &Path) -> io::Result<Self> {
            // Independent walks of the same path must not install a second strict
            // pin during publication. Only live walks own the shared handle.
            type Entry = (PathBuf, Weak<Mutex<Option<File>>>);
            static PINS: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
            let mut pins = PINS
                .lock()
                .map_err(|_| io::Error::other("directory pin registry poisoned"))?;
            pins.retain(|(_, slot)| slot.strong_count() != 0);
            let existing = pins
                .iter()
                .find(|(key, _)| key.as_os_str() == path.as_os_str())
                .and_then(|(_, slot)| slot.upgrade());
            let (file, identity) = if let Some(shared) = existing {
                drop(pins);
                let guard = shared
                    .lock()
                    .map_err(|_| io::Error::other("directory pin poisoned"))?;
                let identity = observed_file_stamp(pinned(&guard)?)?.identity;
                // Reopen every component to reject reparse points and changed paths.
                verify_identity(&pin(path, 0)?, identity)?;
                drop(guard);
                (shared, identity)
            } else {
                // Reserve the slot before opening so other walks wait only on this path.
                let file = Arc::new(Mutex::new(None));
                let mut guard = file
                    .lock()
                    .map_err(|_| io::Error::other("directory pin poisoned"))?;
                pins.push((path.to_owned(), Arc::downgrade(&file)));
                drop(pins);
                let strict = pin(path, 0)?;
                let identity = observed_file_stamp(&strict)?.identity;
                *guard = Some(strict);
                drop(guard);
                (file, identity)
            };
            Ok(Self {
                path: path.to_owned(),
                identity,
                file,
            })
        }
    }

    impl Directory {
        fn lock_pin(&self) -> io::Result<std::sync::MutexGuard<'_, Option<File>>> {
            // A failed restoration of an ancestor invalidates this walk too.
            for ancestor in &self._ancestors {
                let slot = ancestor
                    .file
                    .lock()
                    .map_err(|_| io::Error::other("ancestor directory pin unavailable"))?;
                pinned(&slot)?;
            }
            let guard = self
                .file
                .file
                .lock()
                .map_err(|_| io::Error::other("directory pin poisoned"))?;
            pinned(&guard)?;
            Ok(guard)
        }

        pub(crate) fn identity(&self) -> io::Result<FileIdentity> {
            let guard = self.lock_pin()?;
            Ok(observed_file_stamp(pinned(&guard)?)?.identity)
        }

        fn private_identity(&self, file: &File) -> io::Result<FileIdentity> {
            let identity = observed_file_stamp(file)?.identity;
            verify_identity(&retain_private_directory(&self.path)?, identity)?;
            Ok(identity)
        }

        pub(crate) fn walk(path: &Path) -> io::Result<Self> {
            let mut parts = path.components();
            let Some(Component::Prefix(prefix)) = parts.next() else {
                return Err(io::Error::other("missing volume"));
            };
            if !matches!(
                prefix.kind(),
                Prefix::Disk(_)
                    | Prefix::VerbatimDisk(_)
                    | Prefix::UNC(..)
                    | Prefix::VerbatimUNC(..)
            ) || parts.next() != Some(Component::RootDir)
            {
                return Err(io::Error::other("expected absolute volume path"));
            }
            let mut current = volume_root(prefix);
            let mut file = PinnedHandle::open(&current)?;
            let mut ancestors = Vec::new();
            for component in parts {
                let Component::Normal(name) = component else {
                    return Err(io::Error::other("invalid directory component"));
                };
                ancestors.push(file);
                current.push(leaf(Path::new(name))?);
                file = PinnedHandle::open(&current)?;
            }
            Ok(Self {
                file,
                path: current,
                _ancestors: ancestors,
            })
        }
        pub(crate) fn check_private(&self) -> io::Result<()> {
            let guard = self.lock_pin()?;
            self.private_identity(pinned(&guard)?).map(drop)
        }
        pub(crate) fn create_private_directory_in(&self, path: &Path) -> io::Result<Self> {
            let path = self.path.join(leaf(path)?);
            {
                // Release the guard before the child walk checks this ancestor.
                let _guard = self.lock_pin()?;
                create_directory(&path)?;
            }
            let directory = Self::walk(&path)?;
            directory.check_private()?;
            Ok(directory)
        }
        pub(crate) fn open_regular_in(&self, path: &Path) -> io::Result<File> {
            let _guard = self.lock_pin()?;
            open_observed_resource(&self.path.join(leaf(path)?), false)
        }
        pub(crate) fn create_private_file_in(&self, path: &Path) -> io::Result<File> {
            let guard = self.lock_pin()?;
            self.private_identity(pinned(&guard)?)?;
            create_private(&self.path.join(leaf(path)?))
        }
        // Publish by the verified handle in one no-replace operation. Creating
        // a second link first would require reopening the newly visible file
        // for DELETE while other readers may already deny delete sharing.
        #[cfg(test)]
        fn rename_new_in(
            &self,
            source: &Path,
            destination: &Path,
            expected: FileIdentity,
        ) -> io::Result<()> {
            self.rename_new_in_with_peers(source, destination, expected, &[])
        }

        #[allow(unsafe_code)]
        pub(crate) fn rename_new_in_with_peers(
            &self,
            source: &Path,
            destination: &Path,
            expected: FileIdentity,
            peers: &[&Directory],
        ) -> io::Result<()> {
            use windows_sys::Win32::Storage::FileSystem::{
                FileRenameInfo, SetFileInformationByHandle, FILE_RENAME_INFO,
            };
            let guard = self.lock_pin()?;
            let identity = self.private_identity(pinned(&guard)?)?;
            let path = self.path.join(leaf(source)?);
            let destination = self.path.join(leaf(destination)?);
            let file = open_stage_for_removal(&path)?;
            let stamp = observed_file_stamp(&file)?;
            if stamp.identity != expected || stamp.links != 1 {
                return Err(io::Error::other(
                    "staged file changed or has multiple links",
                ));
            }
            let name: Vec<u16> = destination.as_os_str().encode_wide().collect();
            if name.len() > 32767 || name.contains(&0) {
                return Err(io::Error::from(io::ErrorKind::InvalidInput));
            }
            let bytes = size_of_val(name.as_slice());
            let size = size_of::<FILE_RENAME_INFO>() + bytes;
            // Zeroed, naturally aligned storage leaves ReplaceIfExists false
            // and RootDirectory null for the absolute destination.
            let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
            let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
            self.with_publication_pins(guard, identity, peers, || {
                // SAFETY: The allocation covers the header and UTF-16 tail, including
                // a spare NUL. Both the buffer and verified handle outlive the call.
                let renamed = unsafe {
                    (*info).FileNameLength = bytes as u32;
                    ptr::copy_nonoverlapping(
                        name.as_ptr(),
                        ptr::addr_of_mut!((*info).FileName).cast(),
                        name.len(),
                    );
                    SetFileInformationByHandle(
                        file.as_raw_handle(),
                        FileRenameInfo,
                        info.cast(),
                        size as u32,
                    )
                };
                if renamed == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })?;
            drop(file);
            let published = retry_sharing_violation(|| open_private(&destination, true))?;
            if observed_file_stamp(&published)?.identity != expected {
                return Err(io::Error::other("published file changed"));
            }
            Ok(())
        }

        pub(in crate::managed) fn replace_cache_index(
            &self,
            generation: &Directory,
            stage: crate::internal::fs_safe::PrivateStage,
            destination: &Path,
        ) -> io::Result<()> {
            // The pinned generation keeps this private parent non-empty.
            generation.verify()?;
            let guard = self.lock_pin()?;
            let identity = self.private_identity(pinned(&guard)?)?;
            self.with_publication_pins(guard, identity, &[generation], || {
                stage.replace(destination)
            })
        }

        fn with_publication_pins<'a>(
            &'a self,
            guard: std::sync::MutexGuard<'a, Option<File>>,
            identity: FileIdentity,
            peers: &[&'a Directory],
            publish: impl FnOnce() -> io::Result<()>,
        ) -> io::Result<()> {
            // Only pins on the verified, non-empty target can conflict with
            // Windows opening the rename destination. Keep every other pin strict.
            let mut pins = vec![(&self.file, guard, None)];
            for peer in peers {
                for handle in std::iter::once(&peer.file).chain(&peer._ancestors) {
                    if handle.identity != identity
                        || pins
                            .iter()
                            .any(|(other, _, _)| Arc::ptr_eq(&other.file, &handle.file))
                    {
                        continue;
                    }
                    // Never wait on a peer that could be waiting on this directory.
                    let slot = handle
                        .file
                        .try_lock()
                        .map_err(|_| io::Error::other("peer directory pin unavailable"))?;
                    verify_identity(pinned(&slot)?, identity)?;
                    pins.push((handle, slot, None));
                }
            }
            // Prepare all replacements before changing any slot. Even a failed
            // open or identity check therefore leaves all strict pins in place.
            let shared = pins
                .iter()
                .map(|(handle, _, _)| {
                    let file = pin_with_share(&handle.path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE)?;
                    verify_identity(&file, identity)?;
                    Ok(file)
                })
                .collect::<io::Result<Vec<_>>>()?;
            let mut restore = Vec::with_capacity(pins.len());
            for ((handle, slot, error), file) in pins.iter_mut().zip(shared) {
                **slot = Some(file);
                restore.push(RestorePin {
                    slot,
                    path: &handle.path,
                    identity,
                    error,
                });
            }
            let result = publish();
            drop(restore);
            if let Some(error) = pins.iter_mut().find_map(|(_, _, error)| error.take()) {
                return Err(error);
            }
            result
        }

        pub(crate) fn unlink_checked_in(
            &self,
            path: &Path,
            expected: FileIdentity,
        ) -> io::Result<()> {
            let guard = self.lock_pin()?;
            let file = open_stage_for_removal(&self.path.join(leaf(path)?))?;
            if observed_file_stamp(&file)?.identity != expected {
                return Err(io::Error::other("staged file changed"));
            }
            remove_download_entry(pinned(&guard)?, path, &file)
        }
        pub(crate) fn remove_child(&self, path: &Path, child: Self) -> io::Result<()> {
            let expected = child.identity()?;
            let guard = self.lock_pin()?;
            drop(child);
            let file = pin(&self.path.join(leaf(path)?), DELETE)?;
            if observed_file_stamp(&file)?.identity != expected {
                return Err(io::Error::other("directory changed"));
            }
            remove_download_entry(pinned(&guard)?, path, &file)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{fs, io::Write};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_WRITE_DATA};

        fn assert_strict(path: &Path) {
            for access in [FILE_WRITE_DATA, DELETE] {
                let error = options()
                    .access_mode(access)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                    .open(path)
                    .unwrap_err();
                assert_eq!(error.raw_os_error(), Some(32), "{path:?} {access}: {error}");
            }
        }

        fn stage(directory: &Directory, name: &Path, bytes: &[u8]) -> io::Result<FileIdentity> {
            let mut file = directory.create_private_file_in(name)?;
            file.write_all(bytes)?;
            Ok(observed_file_stamp(&file)?.identity)
        }

        #[test]
        fn volume_roots_keep_their_prefix() {
            for root in [r"C:\", r"\\?\C:\", r"\\server\share\"] {
                let Some(Component::Prefix(prefix)) = Path::new(root).components().next() else {
                    panic!("missing prefix for {root}");
                };
                assert_eq!(volume_root(prefix).as_os_str(), root);
            }
        }

        #[test]
        fn cache_index_publication_with_independent_walk() -> io::Result<()> {
            use crate::internal::fs_safe::PrivateStage;

            let temp = tempfile::tempdir()?;
            let root = temp.path().join("cache");
            create_directory(&root)?;
            let parent = Directory::walk(&root)?;
            let generation = parent.create_private_directory_in(Path::new("generation"))?;
            let index = root.join("index.json");
            stage(&parent, Path::new("index.json"), b"old")?;
            let peer = Directory::walk(&root)?;
            let held = parent.open_regular_in(Path::new("index.json"))?;
            let blocked = PrivateStage::write(&index, b"blocked")?;
            assert!(parent
                .replace_cache_index(&generation, blocked, &index)
                .is_err());
            assert_eq!(fs::read(&index)?, b"old");
            assert_strict(&root);
            drop(held);

            let next = PrivateStage::write(&index, b"new")?;
            let result = parent.replace_cache_index(&generation, next, &index);
            assert_strict(&root);
            drop(peer);
            if result.is_err() {
                assert_eq!(fs::read(&index)?, b"old");
            }
            result?;
            assert_eq!(fs::read(&index)?, b"new");
            drop(generation);
            assert_strict(&root);
            Ok(())
        }

        // The WOW64 workflow selects the Windows preparation module.
        #[tokio::test]
        async fn concurrent_slots_publish_and_cancel_independently() {
            crate::managed::cache::selection_tests::concurrent_slots_publish_and_cancel_independently().await;
        }

        #[tokio::test]
        async fn cache_commit_restores_pins_and_rolls_back() {
            crate::managed::download::verified_transfer_tests::check_cache_rollback(assert_strict)
                .await;
        }

        #[tokio::test]
        async fn retain_archive_beside_executable() -> io::Result<()> {
            let temp = tempfile::tempdir()?;
            let root = crate::managed::native::private_test_directory(temp.path());
            let parent = Directory::walk(&root)?;
            crate::managed::download::verified_transfer_tests::prepare_same_directory(
                &root,
                |input| {
                    let root = input.parent().unwrap();
                    assert_strict(root);
                    assert_strict(&root.join("dest"));
                },
            )
            .await;
            // Exercise the same target with a second leaf pin and repeated peers.
            let child = Directory::walk(&root.join("dest"))?;
            let peer = Directory::walk(&child.path)?;
            let source = Path::new("stage");
            let destination = Path::new("published");
            let id = stage(&child, source, b"archive")?;
            assert_strict(&child.path);
            child.rename_new_in_with_peers(
                source,
                destination,
                id,
                &[&parent, &child, &peer, &peer],
            )?;
            assert_strict(&child.path);
            drop(peer);
            assert_strict(&child.path);
            child.unlink_checked_in(destination, id)?;
            Ok(())
        }

        #[test]
        fn retain_archive_in_pinned_parent() -> io::Result<()> {
            let temp = tempfile::tempdir()?;
            let root = crate::managed::native::private_test_directory(temp.path());
            let parent = Directory::walk(&root)?;
            let name = Path::new("child");
            let child = parent.create_private_directory_in(name)?;
            let source = Path::new("stage");
            let destination = Path::new("published");
            let id = stage(&parent, source, b"archive")?;
            assert_strict(&parent.path);
            assert_strict(&child.path);
            parent.rename_new_in_with_peers(source, destination, id, &[&child])?;
            assert_strict(&parent.path);
            assert_strict(&child.path);
            assert_eq!(fs::read(root.join(destination))?, b"archive");
            parent.unlink_checked_in(destination, id)?;
            parent.remove_child(name, child)?;
            assert_strict(&parent.path);
            assert_eq!(fs::read_dir(root)?.count(), 0);
            Ok(())
        }

        #[test]
        fn strict_components_survive_publication_and_reject_junctions() -> io::Result<()> {
            let temp = tempfile::tempdir()?;
            let root = temp.path();
            let outside = root.join("outside");
            fs::create_dir(&outside)?;
            let canary = outside.join("keep");
            fs::write(&canary, b"intact")?;
            let parent_path = root.join("parent");
            fs::create_dir(&parent_path)?;
            let parent = Directory::walk(&parent_path)?;
            assert_strict(root);
            assert_strict(&parent_path);
            let name = Path::new("child");
            let child = parent.create_private_directory_in(name)?;
            assert_strict(&child.path);
            let source = Path::new("stage");
            let destination = Path::new("published");
            let original = stage(&child, source, b"original")?;
            child.rename_new_in(source, destination, original)?;
            assert_strict(&child.path);
            let other = stage(&child, source, b"other")?;
            assert!(child.rename_new_in(source, destination, other).is_err());
            assert_strict(&child.path);
            assert_eq!(fs::read(child.path.join(destination))?, b"original");
            assert_eq!(
                observed_file_stamp(&child.open_regular_in(destination)?)?.identity,
                original
            );
            child.unlink_checked_in(source, other)?;
            child.unlink_checked_in(destination, original)?;
            parent.remove_child(name, child)?;
            assert_eq!(fs::read_dir(&parent_path)?.count(), 0);
            drop(parent);

            let junction = parent_path.join("redirect");
            assert!(Command::new("cmd.exe")
                .current_dir(root)
                .args(["/D", "/C", "mklink", "/J", "parent\\redirect", "outside"])
                .status()?
                .success());
            assert_eq!(fs::read(junction.join("keep"))?, b"intact");
            assert!(Directory::walk(&junction).is_err());
            fs::remove_dir(junction)?;
            assert_eq!(fs::read_dir(outside)?.count(), 1);
            assert_eq!(fs::read(canary)?, b"intact");
            Ok(())
        }
    }
}

// Follow the caller's directory alias. Never pin its ancestors or prevent
// unrelated downloads from opening, writing or renaming their own entries.
pub(in crate::managed) fn download_parent(path: &Path) -> io::Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    if !file.metadata()?.is_dir() {
        return Err(io::Error::other("expected a download parent directory"));
    }
    Ok(file)
}

pub(in crate::managed) fn link_download(
    _staging: &File,
    source: &Path,
    _parent: &File,
    destination: &Path,
) -> io::Result<()> {
    // The private directory and checked non-reparse source are held without
    // delete sharing by the caller. CreateHardLink never replaces an entry.
    std::fs::hard_link(source, destination)
}
