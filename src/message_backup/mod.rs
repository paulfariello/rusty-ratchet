//! Signal message backups, as used by link and sync: the keys that protect a backup archive,
//! and the archive's encryption.

mod cipher;
mod key;

pub use cipher::{authenticate, seal, ArchiveError, Authenticated, Decryptor};
pub use key::{BackupId, BackupKey, MessageBackupKey};
