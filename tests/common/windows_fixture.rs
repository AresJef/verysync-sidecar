//! Windows-only process-tree ownership for the integration-test fixture.
//!
//! A child starts suspended, joins a private noninheritable job, then resumes.
//! This closes the race where the engine creates descendants before assignment.
#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::Child;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetHandleInformation, LocalFree, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetAce, GetSecurityDescriptorControl, IsValidSid, ACCESS_ALLOWED_ACE, ACL,
    DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenThread, ResumeThread, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    THREAD_SUSPEND_RESUME,
};

pub(super) fn pipe_ready(pipe: &impl AsRawHandle) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    let mut available = 0;
    // SAFETY: one live, exclusively read child pipe. Query only the byte
    // count. No data buffer or other output pointer is supplied.
    let ok = unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        let error = io::Error::last_os_error();
        // ChildStdout/ChildStderr convert this terminal read to EOF.
        if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
            return Ok(true);
        }
        return Err(error);
    }
    Ok(available != 0)
}

pub(super) fn file_identity(file: &std::fs::File) -> io::Result<(u64, u128)> {
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ID_INFO,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed File retains its handle for the complete query.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 && info.nNumberOfLinks != 1)
    {
        return Err(io::Error::other(
            "unexpected fixture reparse point or hard link",
        ));
    }
    // Match Python's full-width stat identity without a legacy fallback.
    let mut id = FILE_ID_INFO::default();
    // SAFETY: The borrowed file keeps this handle live. FileIdInfo writes
    // exactly one FILE_ID_INFO into the aligned, writable output buffer.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((
        id.VolumeSerialNumber,
        u128::from_le_bytes(id.FileId.Identifier),
    ))
}

const MAX_JOB_MEMBERS: usize = 256;

pub(crate) struct Job(OwnedHandle);

#[derive(serde::Serialize)]
pub(crate) struct JobSnapshot {
    pub(crate) limit_flags: u32,
    pub(crate) handle_inheritable: bool,
    pub(crate) root_in_job: bool,
    pub(crate) active_processes: u32,
    pub(crate) process_ids: Vec<u32>,
}

struct LocalAllocation(*mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: Only successful Windows LocalAlloc-based API results enter
        // this unique owner; every borrowed ACL/SID is used before this drop.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn sid(value: &str) -> io::Result<LocalAllocation> {
    let value: Vec<_> = value.encode_utf16().chain(Some(0)).collect();
    let mut result = ptr::null_mut();
    // SAFETY: NUL-terminated input and writable output. This API allocates an
    // independent SID, released with LocalFree by the returned owner.
    if unsafe { ConvertStringSidToSidW(value.as_ptr(), &mut result) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(result))
}

pub(super) fn private_acl(path: &Path, require_protected: bool, owner: &str) -> io::Result<bool> {
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: NUL-terminated native path; output pointers are valid. Only the
    // DACL is requested. Its lifetime is bounded by the returned descriptor.
    let result = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let _descriptor = LocalAllocation(descriptor);
    if descriptor.is_null() || acl.is_null() {
        return Ok(false);
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: A successful API result owns a valid descriptor for this call.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if require_protected && control & SE_DACL_PROTECTED == 0 {
        return Ok(false);
    }
    // SAFETY: The DACL is a valid OS-returned ACL within the live descriptor.
    if unsafe { (*acl).AceCount } != 2 {
        return Ok(false);
    }
    let owner = sid(owner)?;
    let system = sid("S-1-5-18")?;
    let mut seen_owner = false;
    let mut seen_system = false;
    for index in 0..2 {
        let mut raw = ptr::null_mut();
        // SAFETY: Index is within the checked AceCount; output pointer is valid.
        if unsafe { GetAce(acl, index, &mut raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetAce returns a valid, DWORD-aligned ACE in the descriptor.
        // Check its type/size before reading the allowed-ACE payload.
        let header = unsafe { &*raw.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
        if header.AceType != 0 || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
            return Ok(false);
        }
        // SAFETY: Checked ACCESS_ALLOWED_ACE type/size above. The SID starts at
        // SidStart and continues within the valid variable-length OS ACE.
        let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
        if ace.Mask != 0x001f_01ff {
            return Ok(false);
        } // FILE_ALL_ACCESS
        let principal = ptr::from_ref(&ace.SidStart).cast_mut().cast();
        // SAFETY: The OS ACE contains the SID; validate before EqualSid, whose
        // other arguments come from successful ConvertStringSidToSidW calls.
        if unsafe { IsValidSid(principal) } == 0 {
            return Ok(false);
        }
        if unsafe { EqualSid(principal, owner.0) } != 0 {
            seen_owner = true;
        } else if unsafe { EqualSid(principal, system.0) } != 0 {
            seen_system = true;
        } else {
            return Ok(false);
        }
    }
    Ok(seen_owner && seen_system)
}

impl Job {
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub(crate) fn new() -> io::Result<Self> {
        Self::new_with_kill_on_close(true)
    }

    pub(crate) fn new_with_kill_on_close(kill_on_close: bool) -> io::Result<Self> {
        // SAFETY: Null security attributes/name create a fresh unnamed,
        // noninheritable handle. Check it before transferring unique ownership.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateJobObjectW returned a newly owned valid handle.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = if kill_on_close {
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        } else {
            0
        };
        // SAFETY: The handle lives through the call; the pointer and byte count
        // describe the initialized structure required by this information class.
        let result = unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub(crate) fn snapshot(&self, child: &Child) -> io::Result<JobSnapshot> {
        let mut handle_flags = 0;
        let mut in_job = 0;
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: All handles are live; typed outputs and byte sizes match
        // their native information classes. No handle is duplicated here.
        if unsafe { GetHandleInformation(self.0.as_raw_handle(), &mut handle_flags) } == 0
            || unsafe { IsProcessInJob(child.as_raw_handle(), self.0.as_raw_handle(), &mut in_job) }
                == 0
            || unsafe {
                QueryInformationJobObject(
                    self.0.as_raw_handle(),
                    JobObjectExtendedLimitInformation,
                    ptr::from_mut(&mut limits).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    ptr::null_mut(),
                )
            } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(JobSnapshot {
            limit_flags: limits.BasicLimitInformation.LimitFlags,
            handle_inheritable: handle_flags & HANDLE_FLAG_INHERIT != 0,
            root_in_job: in_job != 0,
            active_processes: self.active_processes()?,
            process_ids: self.process_ids()?,
        })
    }

    fn process_ids(&self) -> io::Result<Vec<u32>> {
        // A usize-backed buffer supplies native pointer alignment and room
        // for the two u32 counts plus at most 256 process IDs on both targets.
        let mut storage = vec![0usize; MAX_JOB_MEMBERS + 2];
        if unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicProcessIdList,
                storage.as_mut_ptr().cast(),
                (storage.len() * size_of::<usize>()) as u32,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Successful OS fill with sufficient aligned storage. Check
        // both counts before borrowing its flexible array member.
        let list = unsafe { &*storage.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
        let count = list.NumberOfProcessIdsInList as usize;
        if count > MAX_JOB_MEMBERS || list.NumberOfAssignedProcesses as usize > count {
            return Err(io::Error::other("private Job process bound exceeded"));
        }
        let ids = unsafe {
            std::slice::from_raw_parts(ptr::addr_of!(list.ProcessIdList).cast::<usize>(), count)
        };
        ids.iter()
            .map(|&pid| {
                u32::try_from(pid).map_err(|_| io::Error::other("Job returned invalid process ID"))
            })
            .collect()
    }

    pub(crate) fn assign_and_resume(&self, child: &Child) -> io::Result<()> {
        // SAFETY: Both handles remain live. The caller created this child with
        // CREATE_SUSPENDED and retains its kill/wait guard on every error path.
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Query while the exact child is still suspended: neither a fast
        // startup failure nor a new descendant can race this membership check.
        let snapshot = self.snapshot(child)?;
        if snapshot.handle_inheritable || !snapshot.root_in_job {
            return Err(io::Error::other(
                "private Job handle/membership contract failed before resume",
            ));
        }
        resume_initial_thread(child.id())
    }

    pub(crate) fn active_processes(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: Correct writable initialized structure, size, information
        // class and live job handle. The optional return-length pointer is null.
        let result = unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                ptr::from_mut(&mut info).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                ptr::null_mut(),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }

    pub(crate) fn wait_empty(&self, timeout: Duration) -> io::Result<()> {
        let deadline = Instant::now() + timeout;
        while self.active_processes()? != 0 {
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "private Windows fixture job still has live processes",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    // Retain the process objects, not just their numeric IDs. Job accounting
    // can reach zero before Windows signals the last process handle.
    fn retain_members(&self, handles: &mut BTreeMap<u32, OwnedHandle>) -> io::Result<bool> {
        let ids = self.process_ids()?;
        for &pid in &ids {
            if handles.contains_key(&pid) {
                continue;
            }
            if handles.len() >= MAX_JOB_MEMBERS {
                return Err(io::Error::other(
                    "private Job rundown exceeded process bound",
                ));
            }
            // SAFETY: Request only wait access to an enumerated Job member.
            // No individual process is ever terminated using a PID.
            let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
            if raw.is_null() {
                let error = io::Error::last_os_error();
                // A process can disappear between enumeration and OpenProcess.
                // Accept a nonexistent PID only after confirming its removal.
                if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32)
                    && !self.process_ids()?.contains(&pid)
                {
                    continue;
                }
                return Err(error);
            }
            // SAFETY: Each successful OpenProcess returns a new owned handle.
            handles.insert(pid, unsafe { OwnedHandle::from_raw_handle(raw) });
        }
        Ok(ids.is_empty())
    }

    pub(crate) fn terminate_and_wait(&self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut handles = BTreeMap::new();
        // Repeat enumeration until a pass finds no new members. A failed
        // inventory must still attempt to stop the entire private Job.
        let inventory = loop {
            let before = handles.len();
            if let Err(error) = self.retain_members(&mut handles) {
                break Err(error);
            }
            if handles.len() == before {
                break Ok(());
            }
            if Instant::now() >= deadline {
                break Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Job membership did not stabilize",
                ));
            }
        };
        // SAFETY: Termination targets only this owned, noninheritable Job.
        if unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        inventory?;

        loop {
            // Pick up descendants created between the last scan and termination.
            let empty = self.retain_members(&mut handles)?;
            if empty && self.active_processes()? == 0 {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "terminated Job still has members",
                ));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
        for (pid, handle) in handles {
            let remaining = deadline.saturating_duration_since(Instant::now());
            // SAFETY: The owned process handle remains valid for this bounded
            // wait. All members share the original five-second deadline.
            match unsafe {
                WaitForSingleObject(handle.as_raw_handle(), remaining.as_millis() as u32)
            } {
                WAIT_OBJECT_0 => {}
                WAIT_TIMEOUT => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("Windows Job process {pid} did not finish rundown"),
                    ))
                }
                _ => return Err(io::Error::last_os_error()),
            }
        }
        Ok(())
    }
}

fn resume_initial_thread(pid: u32) -> io::Result<()> {
    // SAFETY: Toolhelp snapshot flags require no pointer arguments.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful snapshot handle has exactly one owner here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..THREADENTRY32::default()
    };
    // SAFETY: A live snapshot and correctly sized writable entry.
    let mut present = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
    while present != 0 {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: Request only resume rights on this exact suspended child's
            // thread. The child cannot exit or create threads before resuming.
            let raw = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: OpenThread returned a newly owned valid handle.
            let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
            // SAFETY: Live thread handle with THREAD_SUSPEND_RESUME rights.
            let previous = unsafe { ResumeThread(thread.as_raw_handle()) };
            if previous == u32::MAX {
                return Err(io::Error::last_os_error());
            }
            if previous != 1 {
                return Err(io::Error::other(
                    "unexpected fixture initial-thread suspend count",
                ));
            }
            return Ok(());
        }
        // SAFETY: Same valid snapshot and initialized writable entry.
        present = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        return Err(error);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "fixture initial thread not found",
    ))
}
