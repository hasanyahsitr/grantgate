//! Secret storage abstraction (OS keychain primary, `0600` restricted file fallback).

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rand::rngs::OsRng;
use rand::RngCore;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{SecretStoreMode, StorageConfig};

const KEYRING_SERVICE: &str = "io.grantgate";

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("invalid secret key name '{0}'")]
    InvalidKeyName(String),
    #[error("secret storage IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("OS keychain error: {0}")]
    Keyring(String),
    #[error("invalid secret encoding: {0}")]
    InvalidEncoding(String),
}

/// Zeroized-on-drop wrapper that refuses to expose its value via `Debug` or `Display`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub trait SecretStore: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<SecretString>, SecretError>;
    fn set_secret(&self, key: &str, value: &SecretString) -> Result<(), SecretError>;
    fn delete_secret(&self, key: &str) -> Result<(), SecretError>;
    fn key_ref(&self, key: &str) -> Result<String, SecretError>;
}

fn validate_key_name(key: &str) -> Result<(), SecretError> {
    if key.is_empty() || key.contains("..") {
        return Err(SecretError::InvalidKeyName(key.to_string()));
    }
    let valid = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(SecretError::InvalidKeyName(key.to_string()));
    }
    Ok(())
}

/// Restricted filesystem secret store (`0700` dir, `0600` files on Unix).
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    pub fn new(dir: impl AsRef<Path>) -> Result<Self, SecretError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { dir })
    }

    fn path_for(&self, key: &str) -> Result<PathBuf, SecretError> {
        validate_key_name(key)?;
        Ok(self.dir.join(format!("{key}.secret")))
    }
}

impl SecretStore for FileSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<SecretString>, SecretError> {
        let path = self.path_for(key)?;
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)?;
        Ok(Some(SecretString::new(raw)))
    }

    fn set_secret(&self, key: &str, value: &SecretString) -> Result<(), SecretError> {
        let path = self.path_for(key)?;
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(value.expose().as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretError> {
        let path = self.path_for(key)?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    fn key_ref(&self, key: &str) -> Result<String, SecretError> {
        validate_key_name(key)?;
        Ok(format!("file:{key}"))
    }
}

/// OS keychain secret store with optional restricted-file fallback for headless environments.
pub struct KeychainSecretStore {
    fallback: Option<FileSecretStore>,
}

impl KeychainSecretStore {
    pub fn new(fallback: Option<FileSecretStore>) -> Self {
        Self { fallback }
    }

    fn entry(key: &str) -> Result<keyring::Entry, SecretError> {
        validate_key_name(key)?;
        keyring::Entry::new(KEYRING_SERVICE, key).map_err(|e| SecretError::Keyring(e.to_string()))
    }
}

impl SecretStore for KeychainSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<SecretString>, SecretError> {
        let entry = Self::entry(key)?;
        #[cfg(windows)]
        let result = match entry.get_secret() {
            Ok(bytes) => Ok(String::from_utf8(bytes)
                .map_err(|_| SecretError::InvalidEncoding("expected UTF-8".into()))?),
            Err(err) => Err(err),
        };
        #[cfg(not(windows))]
        let result = entry.get_password();
        match result {
            Ok(secret) => Ok(Some(SecretString::new(secret))),
            Err(keyring::Error::NoEntry) => {
                if let Some(fallback) = &self.fallback {
                    fallback.get_secret(key)
                } else {
                    Ok(None)
                }
            }
            Err(err) => {
                if let Some(fallback) = &self.fallback {
                    fallback.get_secret(key)
                } else {
                    Err(SecretError::Keyring(err.to_string()))
                }
            }
        }
    }

    fn set_secret(&self, key: &str, value: &SecretString) -> Result<(), SecretError> {
        let entry = Self::entry(key)?;
        // Store PEM bytes directly. UTF-16 password encoding can exceed WinCred's limit.
        #[cfg(windows)]
        let result = entry.set_secret(value.expose().as_bytes());
        #[cfg(not(windows))]
        let result = entry.set_password(value.expose());
        match result {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Some(fallback) = &self.fallback {
                    fallback.set_secret(key, value)
                } else {
                    Err(SecretError::Keyring(err.to_string()))
                }
            }
        }
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretError> {
        let entry = Self::entry(key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(err) if self.fallback.is_none() => {
                return Err(SecretError::Keyring(err.to_string()));
            }
            Err(_) => {}
        }
        if let Some(fallback) = &self.fallback {
            fallback.delete_secret(key)?;
        }
        Ok(())
    }

    fn key_ref(&self, key: &str) -> Result<String, SecretError> {
        validate_key_name(key)?;
        Ok(format!("keychain:{KEYRING_SERVICE}:{key}"))
    }
}

pub fn build_secret_store(storage: &StorageConfig) -> Result<Arc<dyn SecretStore>, SecretError> {
    let file_store = FileSecretStore::new(&storage.secret_file_dir)?;
    match storage.secret_store_mode {
        SecretStoreMode::File => Ok(Arc::new(file_store)),
        #[cfg(windows)]
        SecretStoreMode::Keychain => Ok(Arc::new(KeychainSecretStore::new(None))),
        #[cfg(not(windows))]
        SecretStoreMode::Keychain => Ok(Arc::new(KeychainSecretStore::new(Some(file_store)))),
    }
}

/// Retrieves an existing 32-byte HMAC key or creates and persists a fresh random one.
pub fn get_or_create_hmac_key(
    store: &dyn SecretStore,
    key_name: &str,
) -> Result<Zeroizing<[u8; 32]>, SecretError> {
    if let Some(existing) = store.get_secret(key_name)? {
        let bytes = hex::decode(existing.expose().trim())
            .map_err(|e| SecretError::InvalidEncoding(e.to_string()))?;
        if bytes.len() != 32 {
            return Err(SecretError::InvalidEncoding(format!(
                "expected 32-byte hex key for '{key_name}', got {} bytes",
                bytes.len()
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        return Ok(key);
    }

    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *key);
    let encoded = SecretString::new(hex::encode(key.as_slice()));
    store.set_secret(key_name, &encoded)?;
    Ok(key)
}

#[test]
#[ignore = "requires an unlocked native credential store on a disposable runner"]
fn native_roundtrip_separate_entries() {
    let key = format!("ci-{}", uuid::Uuid::new_v4());
    let store = KeychainSecretStore::new(None);
    let value = SecretString::new("grantgate-disposable-test-value".into());
    store.set_secret(&key, &value).unwrap();
    let read = KeychainSecretStore::new(None).get_secret(&key);
    store.delete_secret(&key).unwrap();
    assert_eq!(read.unwrap().unwrap().expose(), value.expose());
    assert!(store.get_secret(&key).unwrap().is_none());
}
