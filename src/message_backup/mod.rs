//! Signal message backups: the keys that protect a backup archive, as used by link and sync.

mod key;

pub use key::{BackupId, BackupKey, MessageBackupKey};
