//! Windows Job Object enforcing `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so no
//! browser, broker, or artifact-receiver processes ever outlive their supervisor.

use std::io;

#[cfg(windows)]
pub struct JobObject {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
// SAFETY: A Win32 Job Object HANDLE is safe to transfer across threads.
unsafe impl Send for JobObject {}
#[cfg(windows)]
// SAFETY: Kernel object handles are safe to share across threads for Win32 calls.
unsafe impl Sync for JobObject {}

#[cfg(windows)]
impl JobObject {
    pub fn create_kill_on_close() -> io::Result<Self> {
        use std::ptr;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        // SAFETY: Creating an anonymous Job Object with default security attributes.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = Self { handle };

        // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a plain Win32 C FFI integer struct; all-zeros is valid.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `info` is validly initialized and sized to `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
        let ok = unsafe {
            SetInformationJobObject(
                job.handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    pub fn assign_pid(&self, pid: u32) -> io::Result<()> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        // SAFETY: Opening process handle with minimum required rights for Job assignment.
        let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Both `self.handle` and `proc_handle` are valid Win32 handles.
        let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        let err = if ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: `proc_handle` is owned by this function and must be closed unconditionally.
        unsafe {
            CloseHandle(proc_handle);
        }
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn assign_child(&self, child: &std::process::Child) -> io::Result<()> {
        self.assign_pid(child.id())
    }
}

#[cfg(windows)]
impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is owned by `JobObject`; closing it terminates all assigned processes.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
pub struct JobObject;

#[cfg(not(windows))]
impl JobObject {
    pub fn create_kill_on_close() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "JobObject is Windows-only",
        ))
    }

    pub fn assign_pid(&self, _pid: u32) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "JobObject is Windows-only",
        ))
    }

    pub fn assign_child(&self, _child: &std::process::Child) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "JobObject is Windows-only",
        ))
    }
}
