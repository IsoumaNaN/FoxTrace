use thiserror::Error;

pub const LOCAL_IPC_MAGIC: u32 = 0x4654_5243; // "FTRC"
pub const LOCAL_IPC_VERSION: u16 = 1;
pub const LOCAL_IPC_TOKEN_SIZE: usize = 32;
pub const LOCAL_IPC_HELLO_SIZE: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcHelloError {
    #[error("invalid IPC magic 0x{0:08x}")]
    InvalidMagic(u32),
    #[error("unsupported IPC version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid IPC hello size {0}")]
    InvalidSize(u16),
    #[error("session_id mismatch: got {got}, expected {expected}")]
    SessionMismatch { got: u64, expected: u64 },
    #[error("authentication token mismatch")]
    InvalidToken,
}

/// 64-byte authenticated handshake required at the start of every FoxTrace Named Pipe stream.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalIpcHello {
    pub magic: u32,
    pub version: u16,
    pub size: u16,
    pub session_id: u64,
    pub token: [u8; LOCAL_IPC_TOKEN_SIZE],
    pub reserved: [u8; 16],
}

const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(std::mem::size_of::<LocalIpcHello>() == LOCAL_IPC_HELLO_SIZE);
const _: () = assert!(std::mem::align_of::<LocalIpcHello>() == 8);
const _: () = assert!(std::mem::offset_of!(LocalIpcHello, magic) == 0);
const _: () = assert!(std::mem::offset_of!(LocalIpcHello, version) == 4);
const _: () = assert!(std::mem::offset_of!(LocalIpcHello, size) == 6);
const _: () = assert!(std::mem::offset_of!(LocalIpcHello, session_id) == 8);
const _: () = assert!(std::mem::offset_of!(LocalIpcHello, token) == 16);
const _: () = assert!(std::mem::offset_of!(LocalIpcHello, reserved) == 48);

impl LocalIpcHello {
    #[must_use]
    pub const fn new(session_id: u64, token: [u8; LOCAL_IPC_TOKEN_SIZE]) -> Self {
        Self {
            magic: LOCAL_IPC_MAGIC,
            version: LOCAL_IPC_VERSION,
            size: LOCAL_IPC_HELLO_SIZE as u16,
            session_id,
            token,
            reserved: [0u8; 16],
        }
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; LOCAL_IPC_HELLO_SIZE] {
        let mut buf = [0u8; LOCAL_IPC_HELLO_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.size.to_le_bytes());
        buf[8..16].copy_from_slice(&self.session_id.to_le_bytes());
        buf[16..48].copy_from_slice(&self.token);
        buf[48..64].copy_from_slice(&self.reserved);
        buf
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; LOCAL_IPC_HELLO_SIZE]) -> Self {
        let mut token = [0u8; LOCAL_IPC_TOKEN_SIZE];
        token.copy_from_slice(&bytes[16..48]);
        let mut reserved = [0u8; 16];
        reserved.copy_from_slice(&bytes[48..64]);
        Self {
            magic: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            version: u16::from_le_bytes([bytes[4], bytes[5]]),
            size: u16::from_le_bytes([bytes[6], bytes[7]]),
            session_id: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            token,
            reserved,
        }
    }

    pub fn verify(
        &self,
        expected_session_id: u64,
        expected_token: &[u8; LOCAL_IPC_TOKEN_SIZE],
    ) -> Result<(), IpcHelloError> {
        if self.magic != LOCAL_IPC_MAGIC {
            return Err(IpcHelloError::InvalidMagic(self.magic));
        }
        if self.version != LOCAL_IPC_VERSION {
            return Err(IpcHelloError::UnsupportedVersion(self.version));
        }
        if usize::from(self.size) != LOCAL_IPC_HELLO_SIZE {
            return Err(IpcHelloError::InvalidSize(self.size));
        }
        if self.session_id != expected_session_id {
            return Err(IpcHelloError::SessionMismatch {
                got: self.session_id,
                expected: expected_session_id,
            });
        }
        if !crate::token::constant_time_eq(&self.token, expected_token) {
            return Err(IpcHelloError::InvalidToken);
        }
        Ok(())
    }
}
