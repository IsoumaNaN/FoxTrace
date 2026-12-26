//! Windows Job Object enforcing `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so that
//! `foxtrace-backend.exe` and its entire child process tree never survive app exit.

use std::io;

#[cfg(windows)]
pub struct JobObject {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
// SAFETY: A Win32 Job Object kernel HANDLE can safely be sent across threads.
unsafe impl Send for JobObject {}

#[cfg(windows)]
// SAFETY: Win32 Job Object API calls on a kernel HANDLE are thread-safe.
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

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C struct where
        // all-zero bytes represent a valid initialized structure.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `job.handle` is a valid Job Object handle and `info` has exact size
        // `size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()`.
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

        // SAFETY: Opening process handle with minimum access rights required by
        // `AssignProcessToJobObject`.
        let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: Both `self.handle` and `proc_handle` are valid kernel handles.
        let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        let err = if ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };

        // SAFETY: `proc_handle` is exclusively owned here and closed unconditionally.
        unsafe {
            CloseHandle(proc_handle);
        }

        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

#[cfg(windows)]
impl Drop for JobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` is owned by `JobObject`; closing it triggers
            // `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and terminates all assigned processes.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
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
            "JobObject is only supported on Windows",
        ))
    }

    pub fn assign_pid(&self, _pid: u32) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "JobObject is only supported on Windows",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::JobObject;

    #[cfg(windows)]
    #[test]
    fn creates_and_drops_kill_on_close_job_object() {
        let job = JobObject::create_kill_on_close();
        assert!(job.is_ok(), "JobObject creation failed: {:?}", job.err());
    }
}
