use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use url::Url;

type Result<T> = std::result::Result<T, String>;

pub struct Storage {
    pub drive: PathBuf,
    config: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct Account {
    password: String,
    recovery: String,
}

type Accounts = BTreeMap<String, Account>;

impl Storage {
    pub fn new() -> Result<Self> {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or("Set HOME to your home directory before opening PenguinDrive.")?;
        let config = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        Ok(Self {
            drive: home.join("PenguinDrive"),
            config,
        })
    }

    pub fn signup(&self, email: &str, password: &str) -> Result<String> {
        let email = normalize_email(email)?;
        self.update_accounts(|accounts| {
            if accounts.contains_key(&email) {
                return Err("An account already exists for this email.".into());
            }
            let (account, recovery) = Account::new(password)?;
            accounts.insert(email, account);
            Ok(recovery)
        })
    }

    pub fn login(&self, email: &str, password: &str) -> Result<String> {
        let email = normalize_email(email)?;
        if self
            .read_accounts()?
            .get(&email)
            .is_some_and(|account| matches_secret(password, &account.password))
        {
            return Ok(email);
        }
        Err("The email or password is incorrect.".into())
    }

    pub fn reset(&self, email: &str, recovery: &str, password: &str) -> Result<String> {
        let email = normalize_email(email)?;
        self.update_accounts(|accounts| {
            let account = accounts
                .get_mut(&email)
                .filter(|account| {
                    matches_secret(&recovery.trim().to_ascii_uppercase(), &account.recovery)
                })
                .ok_or("The email or recovery code is incorrect.")?;
            let (replacement, new_recovery) = Account::new(password)?;
            *account = replacement;
            Ok(new_recovery)
        })
    }

    pub fn pin_to_files(&self) -> Result<()> {
        fs::create_dir_all(&self.drive).map_err(|error| detail("Create PenguinDrive", error))?;
        let uri = Url::from_file_path(&self.drive).map_err(|_| "Invalid drive path.")?;
        for version in ["gtk-3.0", "gtk-4.0"] {
            let directory = self.config.join(version);
            fs::create_dir_all(&directory)
                .map_err(|error| detail("Create bookmark directory", error))?;
            let _lock = lock(&directory.join(".penguin-drive.lock"))?;
            let bookmarks = directory.join("bookmarks");
            let (mut contents, permissions) = match fs::read(&bookmarks) {
                Ok(contents) => {
                    let permissions = fs::metadata(&bookmarks)
                        .map_err(|error| detail("Read bookmark permissions", error))?
                        .permissions();
                    (contents, permissions)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    (Vec::new(), fs::Permissions::from_mode(0o600))
                }
                Err(error) => return Err(detail("Read Files bookmarks", error)),
            };

            let bookmark = format!("{uri} Penguin Cloud");
            let mut lines: Vec<&[u8]> = contents.split(|byte| *byte == b'\n').collect();
            let existing = lines.iter_mut().find(|line| {
                line.split(|byte| byte.is_ascii_whitespace())
                    .next()
                    .is_some_and(|location| {
                        location.strip_suffix(b"/").unwrap_or(location) == uri.as_str().as_bytes()
                    })
            });
            if let Some(line) = existing {
                if *line == bookmark.as_bytes() {
                    continue;
                }
                *line = bookmark.as_bytes();
                contents = lines.join(&b'\n');
            } else {
                if !contents.is_empty() && !contents.ends_with(b"\n") {
                    contents.push(b'\n');
                }
                contents.extend_from_slice(bookmark.as_bytes());
                contents.push(b'\n');
            }
            write_atomic(&bookmarks, &contents, Some(permissions))?;
        }
        Ok(())
    }

    fn account_file(&self) -> PathBuf {
        self.config.join("penguin-drive/accounts.json")
    }

    fn read_accounts(&self) -> Result<Accounts> {
        match fs::read(self.account_file()) {
            Ok(data) => {
                serde_json::from_slice(&data).map_err(|error| detail("Read account data", error))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Accounts::new()),
            Err(error) => Err(detail("Open account data", error)),
        }
    }

    fn update_accounts<T>(&self, update: impl FnOnce(&mut Accounts) -> Result<T>) -> Result<T> {
        let file = self.account_file();
        let directory = file.parent().expect("account file has a parent");
        fs::create_dir_all(directory)
            .map_err(|error| detail("Create account data directory", error))?;
        let _lock = lock(&directory.join("accounts.lock"))?;
        let mut accounts = self.read_accounts()?;
        let result = update(&mut accounts)?;
        let data = serde_json::to_vec_pretty(&accounts)
            .map_err(|error| detail("Encode account data", error))?;
        write_atomic(&file, &data, None)?;
        Ok(result)
    }
}

impl Account {
    fn new(password: &str) -> Result<(Self, String)> {
        if !(12..=1024).contains(&password.chars().count()) {
            return Err("Use a password between 12 and 1,024 characters.".into());
        }
        let mut random = [0_u8; 16];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|error| detail("Generate recovery code", error))?;
        let groups: Vec<String> = random
            .as_chunks::<4>()
            .0
            .iter()
            .map(|group| format!("{:08X}", u32::from_be_bytes(*group)))
            .collect();
        let recovery = groups.join("-");
        Ok((
            Self {
                password: hash(password)?,
                recovery: hash(&recovery)?,
            },
            recovery,
        ))
    }
}

fn normalize_email(email: &str) -> Result<String> {
    let email = email.trim();
    let valid = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && domain.split('.').count() >= 2
            && domain.split('.').all(|label| !label.is_empty())
            && !domain.contains('@')
            && !email
                .chars()
                .any(|character| character.is_whitespace() || character.is_control())
            && email.len() <= 254
    });
    if valid {
        Ok(email.to_lowercase())
    } else {
        Err("Enter a valid email address.".into())
    }
}

fn hash(secret: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(secret.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| detail("Protect account credentials", error))
}

fn matches_secret(secret: &str, encoded: &str) -> bool {
    secret.len() <= 4096
        && PasswordHash::new(encoded).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(secret.as_bytes(), &hash)
                .is_ok()
        })
}

fn lock(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|error| detail("Open data lock", error))?;
    file.lock().map_err(|error| detail("Lock data", error))?;
    Ok(file)
}

fn write_atomic(path: &Path, data: &[u8], permissions: Option<fs::Permissions>) -> Result<()> {
    let mut temporary = NamedTempFile::new_in(path.parent().expect("data file has a parent"))
        .map_err(|error| detail("Create temporary data file", error))?;
    temporary
        .write_all(data)
        .map_err(|error| detail("Write data", error))?;
    if let Some(permissions) = permissions {
        temporary
            .as_file()
            .set_permissions(permissions)
            .map_err(|error| detail("Set data file permissions", error))?;
    }
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| detail("Sync data", error))?;
    temporary
        .persist(path)
        .map_err(|error| detail("Save data", error))?;
    Ok(())
}

fn detail(action: &str, error: impl std::fmt::Display) -> String {
    format!("{action}: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated_storage() -> (tempfile::TempDir, Storage) {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage {
            config: directory.path().join("config"),
            drive: directory.path().join("home with spaces/PenguinDrive"),
        };
        (directory, storage)
    }

    #[test]
    fn password_reset_replaces_credentials_and_rotates_the_code() {
        let (_directory, storage) = isolated_storage();
        let email = "pilot@example.test";
        let original = "first long password";
        let replacement = "second long password";
        let code = storage.signup(" Pilot@Example.Test ", original).unwrap();
        assert_eq!(storage.login(email, original).unwrap(), email);
        assert!(storage.signup(email, replacement).is_err());
        assert!(storage.login(email, replacement).is_err());
        assert!(storage.reset(email, "incorrect code", replacement).is_err());

        let new_code = storage.reset(email, &code, replacement).unwrap();
        assert_ne!(new_code, code);
        assert!(storage.reset(email, &code, original).is_err());
        assert!(storage.login(email, original).is_err());
        assert_eq!(storage.login(email, replacement).unwrap(), email);

        let file = storage.account_file();
        let contents = fs::read_to_string(&file).unwrap();
        assert!(!contents.contains(replacement));
        assert!(!contents.contains(&new_code));
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn pin_preserves_bookmarks_and_is_idempotent() {
        let (_directory, storage) = isolated_storage();
        let gtk3 = storage.config.join("gtk-3.0");
        fs::create_dir_all(&gtk3).unwrap();
        fs::write(
            gtk3.join("bookmarks"),
            b"file:///tmp/another Existing folder",
        )
        .unwrap();

        let gtk4 = storage.config.join("gtk-4.0");
        fs::create_dir_all(&gtk4).unwrap();
        let uri = Url::from_file_path(&storage.drive).unwrap();
        fs::write(gtk4.join("bookmarks"), format!("{uri} PenguinDrive\n")).unwrap();

        storage.pin_to_files().unwrap();
        storage.pin_to_files().unwrap();

        let gtk3_contents = fs::read_to_string(gtk3.join("bookmarks")).unwrap();
        let gtk4_contents = fs::read_to_string(storage.config.join("gtk-4.0/bookmarks")).unwrap();
        assert!(storage.drive.is_dir());
        assert_eq!(gtk4_contents.lines().count(), 1);
        assert!(gtk4_contents.contains("/home%20with%20spaces/PenguinDrive Penguin Cloud"));
        assert_eq!(
            gtk3_contents,
            format!("file:///tmp/another Existing folder\n{gtk4_contents}")
        );
    }
}
