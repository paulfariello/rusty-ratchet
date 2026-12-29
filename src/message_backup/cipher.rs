//! The encrypted archive of a message backup:
//! `IV (16) || AES-256-CBC-PKCS7(plaintext) || HMAC-SHA256(hmac_key, IV || ciphertext) (32)`.

use std::fmt;
use std::io::{self, Read, Seek, Write};

use aes::cipher::common::array::Array;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyIvInit};
use aes::Aes256;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::key::MessageBackupKey;

const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;
const BLOCK_LEN: usize = 16;
const KEY_LEN: usize = 32;
const CHUNK: usize = 64 * 1024;
// Archives with forward-secrecy metadata start with this; link and sync never writes them.
const FORWARD_SECRECY_MAGIC: &[u8; 8] = b"SBACKUP\x01";

type HmacSha256 = Hmac<Sha256>;

// The feature's `zeroize` flags are what wipe the keyed states; this fails the build without them.
const _: () = {
    fn wiped<T: zeroize::ZeroizeOnDrop>() {}
    let _ = wiped::<Aes256>;
    let _ = wiped::<cbc::Decryptor<Aes256>>;
    let _ = wiped::<cbc::Encryptor<Aes256>>;
    // The HMAC's keyed inner and outer SHA-256 states.
    let _ = wiped::<<Sha256 as sha2::digest::block_api::CoreProxy>::Core>;
};

/// Why an archive was refused.
///
/// [`Decryptor`] reports these through [`io::Error`]; `ArchiveError::from` gets them back.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArchiveError {
    /// The file cannot hold an IV, whole cipher blocks and a MAC.
    InvalidLength(u64),
    /// The file carries forward-secrecy metadata (`SBACKUP\x01`), which link and sync never writes.
    UnsupportedFormat,
    /// The MAC does not match: a corrupted or foreign file, or one changed while being read.
    BadMac,
    /// The plaintext does not end with valid PKCS7 padding.
    BadPadding,
    Io(io::Error),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength(len) => write!(f, "invalid backup archive length {len}"),
            Self::UnsupportedFormat => f.write_str("unsupported backup archive format"),
            Self::BadMac => f.write_str("backup archive authentication failed"),
            Self::BadPadding => f.write_str("invalid backup archive padding"),
            Self::Io(err) => write!(f, "backup archive I/O error: {err}"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for ArchiveError {
    fn from(err: io::Error) -> Self {
        if err.get_ref().is_some_and(|inner| inner.is::<Self>()) {
            let inner = err.into_inner().expect("checked above");
            return *inner.downcast::<Self>().expect("checked above");
        }
        Self::Io(err)
    }
}

impl ArchiveError {
    fn into_io(self) -> io::Error {
        match self {
            Self::Io(err) => err,
            err => io::Error::new(io::ErrorKind::InvalidData, err),
        }
    }

    fn replay(&self) -> io::Error {
        match self {
            Self::InvalidLength(len) => Self::InvalidLength(*len).into_io(),
            Self::UnsupportedFormat => Self::UnsupportedFormat.into_io(),
            Self::BadMac => Self::BadMac.into_io(),
            Self::BadPadding => Self::BadPadding.into_io(),
            Self::Io(err) => io::Error::new(err.kind(), err.to_string()),
        }
    }
}

struct Keys {
    hmac: Zeroizing<[u8; KEY_LEN]>,
    aes: Zeroizing<[u8; KEY_LEN]>,
}

impl Keys {
    fn of(key: &MessageBackupKey) -> Self {
        let mut keys = Self {
            hmac: Zeroizing::new([0; KEY_LEN]),
            aes: Zeroizing::new([0; KEY_LEN]),
        };
        keys.hmac.copy_from_slice(key.hmac_key());
        keys.aes.copy_from_slice(key.aes_key());
        keys
    }
}

fn new_mac(hmac_key: &[u8; KEY_LEN]) -> HmacSha256 {
    HmacSha256::new_from_slice(hmac_key).expect("HMAC accepts any key length")
}

/// An archive whose MAC was checked, owning the reader it was checked on.
///
/// Only [`authenticate`] builds one, and only a [`Decryptor`] consumes it, so decryption reads
/// the very handle that was authenticated.
pub struct Authenticated<R> {
    reader: R,
    keys: Keys,
    mac: [u8; MAC_LEN],
    ciphertext_len: u64,
}

impl<R> Authenticated<R> {
    /// The length of the archive's ciphertext, IV and MAC excluded: the plaintext is shorter by
    /// 1 to 16 bytes of padding. An importer can bound what it inflates from it.
    pub fn ciphertext_len(&self) -> u64 {
        self.ciphertext_len
    }
}

impl<R> fmt::Debug for Authenticated<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Authenticated(..)")
    }
}

/// Checks the archive's MAC in constant time over the whole of `reader`, before anything is
/// decrypted, then rewinds it.
pub fn authenticate<R: Read + Seek>(
    key: &MessageBackupKey,
    mut reader: R,
) -> Result<Authenticated<R>, ArchiveError> {
    let len = reader.seek(io::SeekFrom::End(0))?;
    reader.rewind()?;

    if len >= FORWARD_SECRECY_MAGIC.len() as u64 {
        let mut start = [0u8; FORWARD_SECRECY_MAGIC.len()];
        reader.read_exact(&mut start)?;
        if &start == FORWARD_SECRECY_MAGIC {
            return Err(ArchiveError::UnsupportedFormat);
        }
        reader.rewind()?;
    }

    let overhead = (IV_LEN + MAC_LEN) as u64;
    let ciphertext_len = len
        .checked_sub(overhead)
        .filter(|ciphertext| *ciphertext >= BLOCK_LEN as u64)
        .filter(|ciphertext| ciphertext % BLOCK_LEN as u64 == 0)
        .ok_or(ArchiveError::InvalidLength(len))?;

    let keys = Keys::of(key);
    let mut mac = new_mac(&keys.hmac);
    let mut buffer = vec![0u8; CHUNK];
    let mut left = len - MAC_LEN as u64;
    while left > 0 {
        let n = (CHUNK as u64).min(left) as usize;
        reader.read_exact(&mut buffer[..n])?;
        mac.update(&buffer[..n]);
        left -= n as u64;
    }
    let mut expected = [0u8; MAC_LEN];
    reader.read_exact(&mut expected)?;
    let actual: [u8; MAC_LEN] = mac.finalize().into_bytes().into();
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(ArchiveError::BadMac);
    }

    reader.rewind()?;
    Ok(Authenticated {
        reader,
        keys,
        mac: expected,
        ciphertext_len,
    })
}

enum State {
    AwaitingIv(Aes256),
    Reading(cbc::Decryptor<Aes256>),
    Done,
    Failed(ArchiveError),
}

/// Reads the plaintext of an [`Authenticated`] archive, one chunk at a time.
///
/// It computes the MAC again as it goes and checks it against the first pass at the end of the
/// stream, so a file changed since it was authenticated fails there; the last chunk, and its
/// padding, are only released after that check.
///
/// Bytes released before the end of the stream (`Ok(0)`) or a successful [`Decryptor::finish`]
/// are not covered by the second pass. Any error, however late, means the whole archive must be
/// refused: a consumer must abort the import, not keep what it read so far.
///
/// Dropping a `Decryptor` before the end of the stream skips the second pass silently: nothing
/// is reported, and the bytes released so far rest on the MAC [`authenticate`] checked, not on
/// the handle having stayed unchanged since. A consumer that stops reading early must call
/// [`Decryptor::finish`] before using anything it read.
pub struct Decryptor<R> {
    reader: R,
    expected_mac: [u8; MAC_LEN],
    mac: Option<HmacSha256>,
    ciphertext_left: u64,
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
    state: State,
}

impl<R> fmt::Debug for Decryptor<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Decryptor(..)")
    }
}

impl<R: Read> Decryptor<R> {
    pub fn new(authenticated: Authenticated<R>) -> Self {
        let Authenticated {
            reader,
            keys,
            mac,
            ciphertext_len,
        } = authenticated;
        Self {
            reader,
            expected_mac: mac,
            mac: Some(new_mac(&keys.hmac)),
            ciphertext_left: ciphertext_len,
            buffer: Zeroizing::new(Vec::new()),
            start: 0,
            end: 0,
            state: State::AwaitingIv(Aes256::new((&*keys.aes).into())),
        }
    }

    /// Reads and discards the rest of the plaintext, then reports the end-of-stream checks:
    /// `Ok` only once the second pass's MAC matched and the padding was valid.
    pub fn finish(mut self) -> Result<(), ArchiveError> {
        io::copy(&mut self, &mut io::sink())?;
        Ok(())
    }

    fn fill(&mut self) -> Result<(), ArchiveError> {
        let mac = self.mac.as_mut().expect("taken only at the end");
        if matches!(self.state, State::AwaitingIv(_)) {
            let mut iv = [0u8; IV_LEN];
            self.reader.read_exact(&mut iv)?;
            mac.update(&iv);
            let State::AwaitingIv(aes) = std::mem::replace(&mut self.state, State::Done) else {
                unreachable!("checked above");
            };
            self.state = State::Reading(cbc::Decryptor::inner_iv_init(aes, (&iv).into()));
            self.buffer.resize(CHUNK, 0);
        }
        let State::Reading(cipher) = &mut self.state else {
            unreachable!("fill runs while reading only");
        };

        let n = (CHUNK as u64).min(self.ciphertext_left) as usize;
        let chunk = &mut self.buffer[..n];
        self.reader.read_exact(chunk)?;
        mac.update(chunk);
        self.ciphertext_left -= n as u64;
        let (blocks, rest) = Array::slice_as_chunks_mut(chunk);
        debug_assert!(
            rest.is_empty(),
            "lengths were checked against the block size"
        );
        cipher.decrypt_blocks(blocks);

        let mut end = n;
        if self.ciphertext_left == 0 {
            let mac = self.mac.take().expect("taken only here");
            let actual: [u8; MAC_LEN] = mac.finalize().into_bytes().into();
            if !bool::from(actual.ct_eq(&self.expected_mac)) {
                return Err(ArchiveError::BadMac);
            }
            end -= pkcs7_padding_len(&chunk[n - BLOCK_LEN..]).ok_or(ArchiveError::BadPadding)?;
            self.state = State::Done;
        }
        self.start = 0;
        self.end = end;
        Ok(())
    }
}

fn pkcs7_padding_len(last_block: &[u8]) -> Option<usize> {
    let pad = *last_block.last()? as usize;
    if pad == 0 || pad > BLOCK_LEN {
        return None;
    }
    last_block[BLOCK_LEN - pad..]
        .iter()
        .all(|byte| *byte as usize == pad)
        .then_some(pad)
}

impl<R: Read> Read for Decryptor<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.start == self.end {
            match &self.state {
                State::Failed(err) => return Err(err.replay()),
                State::Done => return Ok(0),
                State::AwaitingIv(_) | State::Reading(_) => {
                    if let Err(err) = self.fill() {
                        let replay = err.replay();
                        self.state = State::Failed(err);
                        self.buffer.zeroize();
                        return Err(replay);
                    }
                }
            }
        }
        let n = out.len().min(self.end - self.start);
        out[..n].copy_from_slice(&self.buffer[self.start..self.start + n]);
        self.start += n;
        Ok(n)
    }
}

/// Encrypts `plaintext` into `out` as an archive [`authenticate`] accepts, streaming.
///
/// `iv` must be fresh and random for every archive, drawn from a CSPRNG: the archive is
/// AES-CBC, so two archives under the same key and IV reveal whether their plaintexts share a
/// prefix of whole blocks, and a predictable IV lets whoever chooses part of the plaintext test
/// guesses about the rest. The IV is a parameter so that archives can be reproduced in tests.
pub fn seal<R: Read, W: Write>(
    key: &MessageBackupKey,
    iv: &[u8; IV_LEN],
    mut plaintext: R,
    mut out: W,
) -> io::Result<()> {
    let keys = Keys::of(key);
    let mut mac = new_mac(&keys.hmac);
    let mut cipher = cbc::Encryptor::<Aes256>::new((&*keys.aes).into(), iv.into());
    out.write_all(iv)?;
    mac.update(iv);

    let mut buffer = Zeroizing::new(vec![0u8; CHUNK]);
    let mut filled = 0;
    loop {
        let n = match plaintext.read(&mut buffer[filled..]) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        filled += n;
        let finished = n == 0;
        if finished {
            let pad = BLOCK_LEN - filled % BLOCK_LEN;
            buffer[filled..filled + pad].fill(pad as u8);
            filled += pad;
        }
        let whole = filled - filled % BLOCK_LEN;
        if finished || filled == CHUNK {
            let (blocks, _) = Array::slice_as_chunks_mut(&mut buffer[..whole]);
            cipher.encrypt_blocks(blocks);
            out.write_all(&buffer[..whole])?;
            mac.update(&buffer[..whole]);
            buffer.copy_within(whole..filled, 0);
            filled -= whole;
        }
        if finished {
            break;
        }
    }
    out.write_all(&mac.finalize().into_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::{Cursor, SeekFrom};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aes::cipher::{BlockModeEncrypt, KeyIvInit};
    use aes::Aes256;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{Aci, BackupKey};

    fn key() -> MessageBackupKey {
        let backup_key = BackupKey::from_bytes([0x42; 32]);
        let id = backup_key.backup_id(&Aci::from_uuid_bytes([0x17; 16]));
        MessageBackupKey::derive(&backup_key, &id)
    }

    fn other_key() -> MessageBackupKey {
        let backup_key = BackupKey::from_bytes([0x43; 32]);
        let id = backup_key.backup_id(&Aci::from_uuid_bytes([0x17; 16]));
        MessageBackupKey::derive(&backup_key, &id)
    }

    const IV: [u8; IV_LEN] = [0x5a; IV_LEN];

    fn sealed(plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        seal(&key(), &IV, plaintext, &mut out).unwrap();
        out
    }

    fn open(key: &MessageBackupKey, file: Vec<u8>) -> Result<Vec<u8>, ArchiveError> {
        let authenticated = authenticate(key, Cursor::new(file))?;
        let mut plaintext = Vec::new();
        Decryptor::new(authenticated).read_to_end(&mut plaintext)?;
        Ok(plaintext)
    }

    fn mac(key: &MessageBackupKey, covered: &[u8]) -> [u8; MAC_LEN] {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.hmac_key()).unwrap();
        mac.update(covered);
        mac.finalize().into_bytes().into()
    }

    /// An archive whose ciphertext is `plaintext` encrypted without any padding, with a valid MAC.
    fn raw_archive(plaintext: &[u8]) -> Vec<u8> {
        let key = key();
        let mut ciphertext = plaintext.to_vec();
        let mut encryptor = cbc::Encryptor::<Aes256>::new(key.aes_key().into(), (&IV).into());
        for block in ciphertext.chunks_exact_mut(16) {
            encryptor.encrypt_block(block.try_into().unwrap());
        }
        let mut file = IV.to_vec();
        file.extend_from_slice(&ciphertext);
        let mac = mac(&key, &file);
        file.extend_from_slice(&mac);
        file
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
    }

    #[test]
    fn seal_then_open_round_trips() {
        for len in [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5] {
            let plaintext = pattern(len);
            assert_eq!(
                open(&key(), sealed(&plaintext)).unwrap(),
                plaintext,
                "{len}"
            );
        }
    }

    #[test]
    fn sealed_layout_is_iv_ciphertext_and_mac_over_both() {
        for len in [0, 5, 16, 100] {
            let file = sealed(&pattern(len));
            assert_eq!(file.len(), IV_LEN + (len / 16 + 1) * 16 + MAC_LEN);
            assert_eq!(file[..IV_LEN], IV);
            let (covered, tag) = file.split_at(file.len() - MAC_LEN);
            assert_eq!(tag, mac(&key(), covered));
        }
    }

    #[test]
    fn authenticated_reports_the_ciphertext_length() {
        for len in [0, 5, 16, 100, CHUNK + 1] {
            let file = sealed(&pattern(len));
            let authenticated = authenticate(&key(), Cursor::new(file.clone())).unwrap();
            assert_eq!(
                authenticated.ciphertext_len(),
                (file.len() - IV_LEN - MAC_LEN) as u64,
                "{len}"
            );
        }
    }

    #[test]
    fn seal_matches_one_shot_cbc_with_pkcs7() {
        let plaintext = pattern(CHUNK + 40);
        let file = sealed(&plaintext);
        let expected = crate::cipher::aes_cbc_encrypt(key().aes_key(), &IV, &plaintext);
        assert_eq!(file[IV_LEN..file.len() - MAC_LEN], expected);
    }

    #[test]
    fn files_too_short_for_iv_block_and_mac_are_refused() {
        for len in [0, 1, 7, 8, 16, 47, 48, 63] {
            assert!(
                matches!(
                    authenticate(&key(), Cursor::new(vec![0u8; len])),
                    Err(ArchiveError::InvalidLength(l)) if l == len as u64
                ),
                "{len}"
            );
        }
    }

    #[test]
    fn a_truncated_mac_is_refused() {
        let mut file = sealed(&pattern(40));
        file.pop();
        assert!(matches!(
            open(&key(), file.clone()),
            Err(ArchiveError::InvalidLength(_))
        ));
        file.truncate(file.len() - 15);
        assert!(matches!(open(&key(), file), Err(ArchiveError::BadMac)));
    }

    #[test]
    fn a_flipped_bit_anywhere_fails_authentication() {
        let file = sealed(&pattern(100));
        let regions = [
            ("iv", 0),
            ("iv end", IV_LEN - 1),
            ("first block", IV_LEN),
            ("last block", file.len() - MAC_LEN - 1),
            ("mac", file.len() - MAC_LEN),
            ("mac end", file.len() - 1),
        ];
        for (region, at) in regions {
            for bit in [0, 7] {
                let mut tampered = file.clone();
                tampered[at] ^= 1 << bit;
                assert!(
                    matches!(
                        authenticate(&key(), Cursor::new(tampered)),
                        Err(ArchiveError::BadMac)
                    ),
                    "{region} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn another_key_fails_authentication() {
        assert!(matches!(
            open(&other_key(), sealed(b"hello")),
            Err(ArchiveError::BadMac)
        ));
    }

    #[test]
    fn bad_padding_after_a_valid_mac_is_refused() {
        let mut zero = pattern(32);
        zero[31] = 0;
        let mut too_long = pattern(32);
        too_long[31] = 17;
        let mut inconsistent = pattern(32);
        inconsistent[29] = 2;
        inconsistent[30] = 4;
        inconsistent[31] = 3;
        for plaintext in [zero, too_long, inconsistent] {
            let file = raw_archive(&plaintext);
            assert!(matches!(open(&key(), file), Err(ArchiveError::BadPadding)));
        }
    }

    #[test]
    fn a_full_padding_block_is_accepted() {
        let mut plaintext = pattern(32);
        plaintext[16..].fill(16);
        assert_eq!(open(&key(), raw_archive(&plaintext)).unwrap(), pattern(16));
    }

    #[test]
    fn the_forward_secrecy_magic_is_unsupported() {
        let mut file = b"SBACKUP\x01".to_vec();
        assert!(matches!(
            authenticate(&key(), Cursor::new(file.clone())),
            Err(ArchiveError::UnsupportedFormat)
        ));
        file.extend_from_slice(&sealed(b"hello"));
        assert!(matches!(
            authenticate(&key(), Cursor::new(file)),
            Err(ArchiveError::UnsupportedFormat)
        ));
        let mut close = sealed(b"hello");
        close[..8].copy_from_slice(b"SBACKUP\x02");
        assert!(matches!(
            authenticate(&key(), Cursor::new(close)),
            Err(ArchiveError::BadMac)
        ));
    }

    #[test]
    fn a_ciphertext_length_not_a_multiple_of_the_block_is_refused() {
        let mut file = IV.to_vec();
        file.extend_from_slice(&pattern(33));
        let tag = mac(&key(), &file);
        file.extend_from_slice(&tag);
        assert!(matches!(
            authenticate(&key(), Cursor::new(file)),
            Err(ArchiveError::InvalidLength(81))
        ));
    }

    #[test]
    fn authentication_reads_from_the_start_whatever_the_position() {
        let plaintext = pattern(40);
        let mut cursor = Cursor::new(sealed(&plaintext));
        cursor.seek(SeekFrom::End(-3)).unwrap();
        let mut decrypted = Vec::new();
        Decryptor::new(authenticate(&key(), cursor).unwrap())
            .read_to_end(&mut decrypted)
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn errors_come_back_through_io_errors() {
        let io = io::Error::new(io::ErrorKind::InvalidData, ArchiveError::BadPadding);
        assert!(matches!(ArchiveError::from(io), ArchiveError::BadPadding));
        let io = io::Error::new(io::ErrorKind::UnexpectedEof, "short");
        assert!(
            matches!(ArchiveError::from(io), ArchiveError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
    }

    #[test]
    fn a_failed_decryptor_keeps_failing() {
        let mut plaintext = pattern(32);
        plaintext[31] = 0;
        let mut decryptor =
            Decryptor::new(authenticate(&key(), Cursor::new(raw_archive(&plaintext))).unwrap());
        let mut buf = [0u8; 64];
        let mut failures = 0;
        for _ in 0..4 {
            match decryptor.read(&mut buf) {
                Err(err) => {
                    assert!(matches!(ArchiveError::from(err), ArchiveError::BadPadding));
                    failures += 1;
                }
                Ok(n) => assert!(n > 0, "a failed stream must not look finished"),
            }
        }
        assert!(failures >= 3);
    }

    #[test]
    fn finish_reports_the_end_of_stream_checks() {
        let plaintext = pattern(3 * CHUNK + 7);
        let mut decryptor =
            Decryptor::new(authenticate(&key(), Cursor::new(sealed(&plaintext))).unwrap());
        let mut start = vec![0u8; CHUNK / 2];
        decryptor.read_exact(&mut start).unwrap();
        assert_eq!(start, plaintext[..CHUNK / 2]);
        decryptor.finish().unwrap();

        let decryptor =
            Decryptor::new(authenticate(&key(), Cursor::new(sealed(&plaintext))).unwrap());
        decryptor.finish().unwrap();

        let mut bad = pattern(32);
        bad[31] = 0;
        let decryptor =
            Decryptor::new(authenticate(&key(), Cursor::new(raw_archive(&bad))).unwrap());
        assert!(matches!(decryptor.finish(), Err(ArchiveError::BadPadding)));
    }

    #[test]
    fn finish_fails_on_a_file_changed_after_authentication() {
        let archive = sealed(&pattern(2 * CHUNK));
        let file = TempFile::new();
        file.write(&archive);
        let authenticated = authenticate(&key(), File::open(&file.0).unwrap()).unwrap();
        file.patch(
            SeekFrom::Start(IV_LEN as u64 + 1),
            &[archive[IV_LEN + 1] ^ 1],
        );
        let mut decryptor = Decryptor::new(authenticated);
        let mut first = [0u8; 100];
        decryptor.read_exact(&mut first).unwrap();
        assert!(matches!(decryptor.finish(), Err(ArchiveError::BadMac)));
    }

    /// Hands out at most one byte per read, as a slow pipe or a short-reading file system may.
    struct OneByte<R>(R);

    impl<R: Read> Read for OneByte<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(1);
            self.0.read(&mut buf[..len])
        }
    }

    impl<R: Seek> Seek for OneByte<R> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }

    #[test]
    fn one_byte_reads_authenticate_and_decrypt() {
        for len in [0, 15, 16, 1000, CHUNK + 33] {
            let plaintext = pattern(len);
            let reader = OneByte(Cursor::new(sealed(&plaintext)));
            let mut decryptor = Decryptor::new(authenticate(&key(), reader).unwrap());
            let mut decrypted = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                match decryptor.read(&mut byte).unwrap() {
                    0 => break,
                    n => decrypted.extend_from_slice(&byte[..n]),
                }
            }
            assert_eq!(decrypted, plaintext, "{len}");
        }

        let mut tampered = sealed(&pattern(40));
        tampered[IV_LEN] ^= 1;
        assert!(matches!(
            authenticate(&key(), OneByte(Cursor::new(tampered))),
            Err(ArchiveError::BadMac)
        ));
        let mut magic = sealed(&pattern(40));
        magic[..8].copy_from_slice(b"SBACKUP\x01");
        assert!(matches!(
            authenticate(&key(), OneByte(Cursor::new(magic))),
            Err(ArchiveError::UnsupportedFormat)
        ));
    }

    #[test]
    fn debug_does_not_print_key_material() {
        let authenticated = authenticate(&key(), Cursor::new(sealed(b"hi"))).unwrap();
        assert_eq!(format!("{authenticated:?}"), "Authenticated(..)");
        let decryptor = Decryptor::new(authenticated);
        assert_eq!(format!("{decryptor:?}"), "Decryptor(..)");
    }

    struct TempFile(PathBuf);

    impl TempFile {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            Self(std::env::temp_dir().join(format!(
                "rusty-ratchet-archive-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }

        fn write(&self, bytes: &[u8]) {
            std::fs::write(&self.0, bytes).unwrap();
        }

        fn patch(&self, at: SeekFrom, bytes: &[u8]) {
            let mut file = OpenOptions::new().write(true).open(&self.0).unwrap();
            file.seek(at).unwrap();
            file.write_all(bytes).unwrap();
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn decrypt_after(file: &TempFile, change: impl FnOnce()) -> Result<Vec<u8>, ArchiveError> {
        let authenticated = authenticate(&key(), File::open(&file.0).unwrap()).unwrap();
        change();
        let mut plaintext = Vec::new();
        Decryptor::new(authenticated).read_to_end(&mut plaintext)?;
        Ok(plaintext)
    }

    #[test]
    fn a_file_changed_after_authentication_fails_decryption() {
        let plaintext = pattern(3 * CHUNK + 100);
        let file = TempFile::new();
        let archive = sealed(&plaintext);
        file.write(&archive);
        assert_eq!(decrypt_after(&file, || ()).unwrap(), plaintext);

        let last_block = archive.len() - MAC_LEN - 16;
        for at in [0, IV_LEN + 5, IV_LEN + CHUNK + 3, last_block] {
            file.write(&archive);
            let mut byte = [archive[at]];
            byte[0] ^= 0x80;
            let result = decrypt_after(&file, || file.patch(SeekFrom::Start(at as u64), &byte));
            assert!(matches!(result, Err(ArchiveError::BadMac)), "{at}");
        }

        file.write(&archive);
        let mut bigger = archive.clone();
        bigger.splice(IV_LEN..IV_LEN, [0u8; 16]);
        let result = decrypt_after(&file, || file.write(&bigger));
        assert!(matches!(result, Err(ArchiveError::BadMac)));

        file.write(&archive);
        let result = decrypt_after(&file, || file.write(&archive[..CHUNK]));
        assert!(
            matches!(result, Err(ArchiveError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
    }

    /// Varint-delimited frames of made-up content, generated on the fly.
    struct Frames {
        left: u64,
        next: u64,
        pending: Vec<u8>,
        at: usize,
        digest: Sha256,
    }

    impl Frames {
        fn new(len: u64) -> Self {
            Self {
                left: len,
                next: 0,
                pending: Vec::new(),
                at: 0,
                digest: Sha256::new(),
            }
        }

        fn refill(&mut self) {
            self.next += 1;
            let body_len = 20 + (self.next * 7919 % 900) as usize;
            let mut frame = Vec::with_capacity(body_len + 2);
            let mut len = body_len;
            while len >= 0x80 {
                frame.push(len as u8 | 0x80);
                len >>= 7;
            }
            frame.push(len as u8);
            frame.extend((0..body_len).map(|i| (self.next as usize + i) as u8));
            self.pending = frame;
            self.at = 0;
        }
    }

    impl Read for Frames {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.left == 0 {
                return Ok(0);
            }
            if self.at == self.pending.len() {
                self.refill();
            }
            let n = buf
                .len()
                .min(self.pending.len() - self.at)
                .min(self.left as usize);
            buf[..n].copy_from_slice(&self.pending[self.at..self.at + n]);
            self.digest.update(&buf[..n]);
            self.at += n;
            self.left -= n as u64;
            Ok(n)
        }
    }

    struct LargestRead<R> {
        inner: R,
        largest: usize,
    }

    impl<R: Read> Read for LargestRead<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.largest = self.largest.max(buf.len());
            self.inner.read(buf)
        }
    }

    impl<R: Seek> Seek for LargestRead<R> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    struct Hashing(Sha256, u64);

    impl Write for Hashing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.update(buf);
            self.1 += buf.len() as u64;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_large_archive_streams_in_bounded_memory() {
        const LEN: u64 = 64 << 20;
        let file = TempFile::new();
        let mut frames = Frames::new(LEN);
        {
            let mut out = io::BufWriter::new(File::create(&file.0).unwrap());
            seal(&key(), &IV, &mut frames, &mut out).unwrap();
            out.flush().unwrap();
        }
        let expected = frames.digest.finalize();

        let reader = LargestRead {
            inner: File::open(&file.0).unwrap(),
            largest: 0,
        };
        let mut decryptor = Decryptor::new(authenticate(&key(), reader).unwrap());
        let mut hashing = Hashing(Sha256::new(), 0);
        io::copy(&mut decryptor, &mut hashing).unwrap();
        assert_eq!(hashing.1, LEN);
        assert_eq!(hashing.0.finalize(), expected);
        assert!(decryptor.reader.largest <= CHUNK);
        assert!(decryptor.buffer.capacity() <= CHUNK);
    }
}
