use anyhow::{Result, ensure};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::PathBuf,
};
fn ensure_directory(path: &Path, forbidden: u32, message: &'static str) -> Result<()> {
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)?;
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_dir() && meta.mode() & forbidden == 0, message);
    Ok(())
}
pub fn base_dir() -> Result<PathBuf> {
    let path = crate::native::home()?.join("Library/Application Support/YG VPN");
    ensure_directory(&path, 0o022, "应用数据目录无效")?;
    Ok(path.canonicalize()?)
}

use crate::library::Library;
use anyhow::{Context, anyhow, bail};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
#[cfg(not(test))]
use security_framework::passwords::{get_generic_password, set_generic_password};
use std::{
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

const SERVICE: &str = "com.winjay.personalvpn.gpui.vault";
const ACCOUNT: &str = "v1";
const MAGIC: &[u8] = b"YGVP01";
const MAX_ARCHIVE: usize = 16 * 1024 * 1024;
type Secret = Zeroizing<Vec<u8>>;

fn fill(bytes: &mut [u8]) -> Result<()> {
    SystemRandom::new()
        .fill(bytes)
        .ok()
        .context("无法生成安全随机数")
}
fn key(raw: &[u8]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, raw)
        .map(LessSafeKey::new)
        .ok()
        .context("钥匙串密钥无效")
}
fn write_to(path: &Path, secret: &[u8], lib: &Library) -> Result<()> {
    let mut data = Zeroizing::new(serde_json::to_vec(lib)?);
    ensure!(data.len() <= MAX_ARCHIVE, "节点库超过 16 MiB");
    let mut nonce = [0; 12];
    fill(&mut nonce)?;
    key(secret)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(MAGIC),
            &mut *data,
        )
        .ok()
        .context("节点库加密失败")?;
    let mut f = tempfile::NamedTempFile::new_in(path.parent().context("找不到数据目录")?)?;
    f.write_all(MAGIC)?;
    f.write_all(&nonce)?;
    f.write_all(&data)?;
    f.as_file().sync_all()?;
    f.persist(path).context("无法原子保存节点库")?;
    Ok(())
}
fn read_from(path: &Path, secret: &[u8]) -> Result<Library> {
    let input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = input.metadata()?;
    let max = (MAX_ARCHIVE + MAGIC.len() + 28) as u64;
    ensure!(
        meta.is_file() && meta.len() <= max && meta.mode() & 0o077 == 0,
        "节点库类型、大小或权限异常"
    );
    let mut data = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    input.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "节点库超过 16 MiB");
    ensure!(
        data.starts_with(MAGIC) && data.len() >= MAGIC.len() + 28,
        "无法识别节点库版本"
    );
    let nonce = Nonce::try_assume_unique_for_key(&data[MAGIC.len()..MAGIC.len() + 12])
        .ok()
        .context("节点库不可读")?;
    let plaintext = key(secret)?
        .open_in_place(nonce, Aad::from(MAGIC), &mut data[MAGIC.len() + 12..])
        .ok()
        .context("节点库校验失败，已保护原文件")?;
    serde_json::from_slice(plaintext)
        .ok()
        .context("无法读取此版本的节点库")
}

pub struct Vault {
    file: PathBuf,
    _lock: fs::File,
    secret: Option<Secret>,
    shutdown_traffic: Vec<crate::sources::traffic::Delta>,
}
impl Vault {
    fn lock(dir: &Path) -> Result<Self> {
        ensure_directory(dir, 0o077, "配置目录权限异常")?;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(dir.join("client.lock"))?;
        ensure!(lock.metadata()?.is_file(), "节点库锁文件类型异常");
        lock.try_lock()
            .map_err(|_| anyhow!("另一份新版 YG VPN 正在运行"))?;
        Ok(Self {
            file: dir.join("library.sealed"),
            _lock: lock,
            secret: None,
            shutdown_traffic: Vec::new(),
        })
    }

    fn archive_exists(&self) -> Result<bool> {
        match fs::symlink_metadata(&self.file) {
            Ok(m) => {
                ensure!(m.is_file() && m.mode() & 0o077 == 0, "节点库类型或权限异常");
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    pub fn open() -> Result<(Self, Library)> {
        Self::open_in(&base_dir()?.join("GPUI"))
    }
    fn open_in(dir: &Path) -> Result<(Self, Library)> {
        let mut vault = Self::lock(dir)?;
        let library = if vault.archive_exists()? {
            let s = Zeroizing::new(
                get_generic_password(SERVICE, ACCOUNT)
                    .context("钥匙串未解锁或缺少密钥，未改动原节点库")?,
            );
            let l = read_from(&vault.file, &s)?;
            vault.secret = Some(s);
            l
        } else {
            Library::default()
        };
        Ok((vault, library))
    }
    // A platform shutdown can interrupt a preference save or an in-flight POST.
    // Append only bytes captured since the last handoff, to the latest on-disk
    // version and to any remaining writes, never to a stale UI snapshot.
    pub(crate) fn checkpoint_shutdown(
        &mut self,
        bytes: Vec<crate::sources::traffic::Delta>,
    ) -> Result<()> {
        let key = self.secret.as_deref().context("尚未解锁节点库")?;
        let latest = read_from(&self.file, key)?;
        self.shutdown_traffic = bytes;
        self.save(&latest)
    }
    pub fn save(&mut self, library: &Library) -> Result<()> {
        let exists = self.archive_exists()?;
        if self.secret.is_none() {
            self.secret = Some(match get_generic_password(SERVICE, ACCOUNT) {
                Ok(key) => Zeroizing::new(key),
                Err(e) if e.code() == -25300 && !exists => {
                    let mut s = Zeroizing::new(vec![0; 32]);
                    fill(&mut s)?;
                    set_generic_password(SERVICE, ACCOUNT, &s).context("钥匙串拒绝保存密钥")?;
                    s
                }
                Err(_) => bail!("无法读取钥匙串，改动尚未保存"),
            })
        }
        let key = self.secret.as_deref().unwrap();
        if self.shutdown_traffic.is_empty() {
            return write_to(&self.file, key, library);
        }
        let mut latest = library.clone();
        for delta in &self.shutdown_traffic {
            delta.clone().enqueue(&mut latest);
        }
        write_to(&self.file, key, &latest)
    }
}
#[cfg(test)]
use tests::{get_generic_password, set_generic_password};

#[cfg(test)]
mod tests {
    use super::*;
    use security_framework::base::Error;
    use std::cell::RefCell;
    thread_local! {
        static STORED: RefCell<Result<Vec<u8>,i32>> = const { RefCell::new(Err(-25300)) };
    }

    pub(super) fn get_generic_password(_: &str, _: &str) -> Result<Vec<u8>, Error> {
        STORED.with(|value| value.borrow().clone().map_err(Error::from_code))
    }
    pub(super) fn set_generic_password(_: &str, _: &str, key: &[u8]) -> Result<(), Error> {
        STORED.with(|value| *value.borrow_mut() = Ok(key.to_vec()));
        Ok(())
    }

    #[test]
    fn first_save_reopen_and_missing_key_do_not_overwrite_an_archive() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("fixture");
        STORED.with(|slot| *slot.borrow_mut() = Err(-25300));
        let (mut vault, mut lib) = Vault::open_in(&folder).unwrap();
        assert!(!vault.file.exists() && vault.secret.is_none());
        lib.import(crate::profile::parse("node.test:8123", "fixture").unwrap())
            .unwrap();
        vault.save(&lib).unwrap();
        let path = vault.file.clone();
        let archive = fs::read(&path).unwrap();
        drop(vault);
        let (reopened, current) = Vault::open_in(&folder).unwrap();
        assert!(lib.same_active(&current));
        drop(reopened);
        for failure in [Err(-25300), Err(-25308), Ok(vec![1; 32])] {
            STORED.with(|slot| *slot.borrow_mut() = failure);
            assert!(Vault::open_in(&folder).is_err());
            assert!(fs::read(&path).unwrap() == archive);
        }
        STORED.with(|slot| *slot.borrow_mut() = Err(-25308));
        let (mut locked, new) = Vault::open_in(&dir.path().join("other")).unwrap();
        assert!(locked.save(&new).is_err() && !locked.file.exists());
        STORED.with(|slot| *slot.borrow_mut() = Ok(vec![2; 32]));
        locked.save(&new).unwrap();
        assert!(read_from(&locked.file, &[2; 32]).is_ok());
    }

    #[test]
    fn every_truncated_header_and_dangling_store_is_rejected() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("store");
        let file = Vault::lock(&dir).unwrap().file;
        write_to(&file, &[17; 32], &Library::default()).unwrap();
        let data = fs::read(&file).unwrap();
        for len in 0..data.len() {
            fs::write(&file, &data[..len]).unwrap();
            assert!(read_from(&file, &[17; 32]).is_err());
        }
        fs::remove_file(&file).unwrap();
        symlink(d.path().join("absent"), &file).unwrap();
        assert!(
            Vault::open_in(&dir).is_err(),
            "a dangling vault was treated as a new user"
        );
        let mut vault = Vault::lock(&dir).unwrap();
        vault.secret = Some(Zeroizing::new(vec![17; 32]));
        assert!(vault.save(&Library::default()).is_err());
        assert!(fs::symlink_metadata(&file).unwrap().is_symlink());
        assert!(!d.path().join("absent").exists());
        vault.file = dir.join("client.lock/not-a-directory");
        assert!(vault.archive_exists().is_err());
    }
    #[test]
    fn redirected_or_non_regular_storage_is_rejected() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("redirect");
        symlink(dir.path(), &link).unwrap();
        assert!(Vault::lock(&link).is_err());
        assert!(read_from(&link, &[0; 32]).is_err());
        let path = dir.path().join("db");
        let file = fs::OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(&path)
            .unwrap();
        file.set_len(16 * 1024 * 1024 + 65).unwrap();
        assert!(read_from(&path, &[0; 32]).is_err());
    }
    #[test]
    fn an_invalid_lock_file_must_never_hang_startup() {
        use std::{process::Command, sync::mpsc, thread, time::Duration};
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("vault");
        let pipe = dir.join("client.lock");
        drop(Vault::lock(&dir).unwrap());
        fs::remove_file(&pipe).unwrap();
        assert!(
            Command::new("/usr/bin/mkfifo")
                .arg(&pipe)
                .status()
                .unwrap()
                .success()
        );
        let (tx, rx) = mpsc::channel();
        let path = dir.clone();
        let worker = thread::spawn(move || tx.send(Vault::lock(&path).is_err()).unwrap());
        let result = rx.recv_timeout(Duration::from_secs(1));
        // Supply a reader only for cleanup if a blocking open regresses.
        let _reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&pipe)
            .unwrap();
        worker.join().unwrap();
        assert_eq!(result, Ok(true));
        assert!(Vault::lock(&dir).is_err());
        assert!(read_from(&pipe, &[0; 32]).is_err());
    }

    #[test]
    fn exclusive_lock_and_failed_save_preserve_the_previous_archive() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("library");
        let mut vault = Vault::lock(&path).unwrap();
        assert!(Vault::lock(&path).is_err());
        let mut lib = Library::default();
        lib.import(crate::profile::parse("store.test:8080", "fixture").unwrap())
            .unwrap();
        vault.secret = Some(Zeroizing::new(vec![7; 32]));
        vault.save(&lib).unwrap();
        let original = fs::read(&vault.file).unwrap();
        for size in [0, 1, 16, 31, 33, 64] {
            vault.secret = Some(Zeroizing::new(vec![1; size]));
            assert!(vault.save(&Library::default()).is_err());
            assert!(original == fs::read(&vault.file).unwrap());
        }
        assert_eq!(
            read_from(&vault.file, &[7; 32]).unwrap().selected,
            lib.selected
        );
        drop(vault);
        let again = Vault::lock(&path).unwrap();
        assert!(original == fs::read(&again.file).unwrap());
    }
    #[test]
    fn private_authenticated_vault_rejects_corruption_and_wrong_keys() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("db");
        let mut lib = Library::default();
        lib.import(crate::profile::parse("example.test:1080:fixture:sensitive-data", "a").unwrap())
            .unwrap();
        write_to(&file, &[42u8; 32], &lib).unwrap();
        let mut raw = fs::read(&file).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert!(!String::from_utf8_lossy(&raw).contains("sensitive-data"));
        assert!(read_from(&file, &[16u8; 32]).is_err());
        assert_eq!(
            read_from(&file, &[42u8; 32]).unwrap().selected,
            lib.selected
        );
        raw[18] ^= 1;
        fs::write(&file, raw).unwrap();
        assert!(read_from(&file, &[42u8; 32]).is_err());
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(36))]
        #[test]
        fn any_file_region_detects_bit_flips(
            key in proptest::array::uniform32(0u8..=255),
            offset in 0usize..65536,
            bit in 0u8..8,
        ) {
            let d = tempfile::tempdir().unwrap();
            let file = d.path().join("sealed");
            let lib = Library::default();
            write_to(&file, &key, &lib).unwrap();
            let first = fs::read(&file).unwrap();
            write_to(&file, &key, &lib).unwrap();
            let mut raw = fs::read(&file).unwrap();
            proptest::prop_assert!(first != raw);
            let i = offset % raw.len();
            raw[i] ^= 1 << bit;
            fs::write(&file, raw).unwrap();
            proptest::prop_assert!(read_from(&file, &key).is_err());
        }
    }
}
