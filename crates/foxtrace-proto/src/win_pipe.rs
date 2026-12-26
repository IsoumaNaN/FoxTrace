//! Hardened Windows Named Pipe helpers with current-user-SID-only DACL.

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::time::{Duration, Instant};

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_PIPE_BUSY, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const PIPE_PREFIX: &str = r"\\.\pipe\";
    const MAX_PIPE_SUFFIX_LEN: usize = 200;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 handle opened by this module.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(HLOCAL);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by a Win32 API requiring `LocalFree`.
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    pub fn validate_pipe_name(pipe_name: &str) -> io::Result<()> {
        let Some(suffix) = pipe_name.strip_prefix(PIPE_PREFIX) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                r"pipe_name must start with \\.\pipe\",
            ));
        };
        if suffix.is_empty() || suffix.len() > MAX_PIPE_SUFFIX_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pipe_name suffix must be 1..=200 characters",
            ));
        }
        if suffix.contains('\0')
            || suffix.contains('\\')
            || suffix.contains('/')
            || suffix.contains("..")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "pipe_name contains forbidden path characters",
            ));
        }
        Ok(())
    }

    /// Resolve the current Windows user's SID string (e.g. `S-1-5-21-...`).
    pub fn current_user_sid_string() -> io::Result<String> {
        let mut token_handle: HANDLE = ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a pseudo-handle; OpenProcessToken writes
        // a real handle into `token_handle` on success.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let _token_guard = HandleGuard(token_handle);

        let mut needed: u32 = 0;
        // SAFETY: First call queries required buffer size.
        unsafe {
            GetTokenInformation(token_handle, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::last_os_error());
        }

        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is sized to `needed` bytes as returned by GetTokenInformation.
        let ok = unsafe {
            GetTokenInformation(
                token_handle,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "GetTokenInformation returned truncated TOKEN_USER buffer",
            ));
        }

        // SAFETY: TokenUser buffer starts with TOKEN_USER struct read via read_unaligned.
        let token_user = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
        if token_user.User.Sid.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TOKEN_USER contained null SID pointer",
            ));
        }
        let mut sid_wide: *mut u16 = ptr::null_mut();
        // SAFETY: `token_user.User.Sid` points into live `buf`; ConvertSidToStringSidW
        // allocates a NUL-terminated UTF-16 string freed via LocalFree.
        let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wide) };
        if ok == 0 || sid_wide.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sid_guard = LocalMemGuard(sid_wide.cast());

        let mut len = 0usize;
        // SAFETY: `sid_wide` is NUL-terminated per ConvertSidToStringSidW contract.
        while unsafe { *sid_wide.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: Slice covers exactly the non-NUL UTF-16 code units.
        let slice = unsafe { std::slice::from_raw_parts(sid_wide, len) };
        Ok(String::from_utf16_lossy(slice))
    }

    /// Build a protected SDDL string permitting Generic All ONLY to the current user SID.
    pub fn current_user_only_sddl() -> io::Result<String> {
        let sid = current_user_sid_string()?;
        Ok(format!("D:P(A;;GA;;;{sid})"))
    }

    /// Query the kernel DACL SDDL string currently applied to a live `NamedPipeServer`.
    pub fn query_pipe_dacl_sddl(server: &NamedPipeServer) -> io::Result<String> {
        let handle = server.as_raw_handle();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `handle` is a live kernel pipe handle owned by `server`; `sd` is allocated
        // by GetSecurityInfo and freed unconditionally by `_sd_guard`.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 || sd.is_null() {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let _sd_guard = LocalMemGuard(sd.cast());

        let mut sddl_wide: *mut u16 = ptr::null_mut();
        // SAFETY: `sd` is a valid security descriptor; `sddl_wide` is freed via LocalFree.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_wide,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sddl_wide.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sddl_guard = LocalMemGuard(sddl_wide.cast());

        let mut len = 0usize;
        // SAFETY: `sddl_wide` is NUL-terminated per Win32 API contract.
        while unsafe { *sddl_wide.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: Slice covers exactly the non-NUL UTF-16 code units.
        let slice = unsafe { std::slice::from_raw_parts(sddl_wide, len) };
        Ok(String::from_utf16_lossy(slice))
    }

    /// Create a local-only, user-SID-restricted Named Pipe server instance.
    pub fn create_restricted_pipe_server(
        pipe_name: &str,
        first_instance: bool,
    ) -> io::Result<NamedPipeServer> {
        validate_pipe_name(pipe_name)?;

        let sddl = current_user_only_sddl()?;
        let sddl_wide: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

        // SAFETY: `sddl_wide` is NUL-terminated UTF-16; returned descriptor is owned
        // and released by `_sd_guard` via LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _sd_guard = LocalMemGuard(sd.cast());

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(256 * 1024)
            .out_buffer_size(64 * 1024);

        // SAFETY: `sa` points to valid `sd` for the duration of `create_with_security_attributes_raw`.
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            )
        }
    }

    pub fn open_pipe_client(pipe_name: &str) -> io::Result<NamedPipeClient> {
        validate_pipe_name(pipe_name)?;
        ClientOptions::new().open(pipe_name)
    }

    /// Open a Named Pipe client, retrying briefly on `ERROR_PIPE_BUSY` while a
    /// server rotates to its next pipe instance.
    pub async fn open_pipe_client_with_retry(
        pipe_name: &str,
        timeout: Duration,
    ) -> io::Result<NamedPipeClient> {
        validate_pipe_name(pipe_name)?;
        let deadline = Instant::now() + timeout;
        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(client) => return Ok(client),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{
    create_restricted_pipe_server, current_user_only_sddl, current_user_sid_string,
    open_pipe_client, open_pipe_client_with_retry, query_pipe_dacl_sddl, validate_pipe_name,
};
