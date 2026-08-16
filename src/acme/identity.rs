//! The edge's persistent X25519 identity key.
//!
//! Created on first run. The private key stays on local disk with `0600`
//! permissions and is never uploaded; only the public key is registered with the
//! control plane. Other edges seal secrets to that public key, so a surviving
//! edge can re-seal for a replacement without any key ever being transmitted.

use crate::acme::hpke;
use std::fs;
use std::io;
use std::io::Write;
use std::path::Path;
use zeroize::Zeroize;

pub struct Identity {
    pub edge_id: String,
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

/// Load the identity from `path`, creating and persisting it if absent.
pub fn load_or_create(edge_id: &str, path: &Path) -> io::Result<Identity> {
    if path.exists() {
        // A symlink here would let anything with write access to the parent
        // directory redirect the key read; require a regular file.
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "identity key path is not a regular file",
            ));
        }
        set_owner_only(path)?;
        let private_key = fs::read(path)?;
        if private_key.len() != hpke::KEY_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad identity key length",
            ));
        }
        let public_key = derive_public(&private_key);
        return Ok(Identity {
            edge_id: edge_id.to_string(),
            private_key,
            public_key,
        });
    }

    let (private_key, public_key) = hpke::gen_keypair();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    write_private_key(path, &private_key)?;
    Ok(Identity {
        edge_id: edge_id.to_string(),
        private_key,
        public_key,
    })
}

fn write_private_key(path: &Path, private_key: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(private_key)?;
    file.sync_all()?;
    set_owner_only(path)?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Recover the X25519 public key (`sk * basepoint`) from a private scalar.
fn derive_public(private_key: &[u8]) -> Vec<u8> {
    use x25519_dalek::{PublicKey, StaticSecret};
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&private_key[..32]);
    PublicKey::from(&StaticSecret::from(bytes))
        .as_bytes()
        .to_vec()
}

#[cfg(unix)]
fn set_owner_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)
}

#[cfg(not(unix))]
fn set_owner_only(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn scratch(label: &str) -> std::path::PathBuf {
        let n = N.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("naru-{label}-{}-{n}.key", std::process::id()));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn creates_then_reloads_the_same_key() {
        let path = scratch("identity");
        let first = load_or_create("edge-1", &path).unwrap();
        assert_eq!(first.public_key.len(), hpke::KEY_LEN);

        let second = load_or_create("edge-1", &path).unwrap();
        assert_eq!(first.private_key, second.private_key);
        assert_eq!(first.public_key, second.public_key);
        assert_eq!(derive_public(&first.private_key), first.public_key);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "the identity key must not be group/world readable"
            );
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn the_identity_key_opens_what_was_sealed_to_it() {
        let path = scratch("identity-hpke");
        let id = load_or_create("edge-1", &path).unwrap();
        let sealed = hpke::seal(&id.public_key, b"i", b"a", b"cert-key").unwrap();
        assert_eq!(
            hpke::open(&id.private_key, b"i", b"a", &sealed).unwrap(),
            b"cert-key"
        );
        let _ = fs::remove_file(&path);
    }
}
