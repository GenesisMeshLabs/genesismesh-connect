//! Interoperate with an independently installed AirShield's current-user credential.
//! No credential is created, repaired, returned over IPC, or read at app startup.
use zeroize::Zeroizing;

const UNAVAILABLE: &str =
    "Local AirShield monitoring requires Windows on the computer running AirShield.";

#[cfg(not(windows))]
pub fn read_current_user_token() -> Result<Zeroizing<String>, &'static str> {
    Err(UNAVAILABLE)
}

#[cfg(windows)]
pub fn read_current_user_token() -> Result<Zeroizing<String>, &'static str> {
    let directory = std::env::var_os("LOCALAPPDATA").ok_or(UNAVAILABLE)?;
    let path = std::path::PathBuf::from(directory)
        .join("AirShield")
        .join("api-token.dpapi");
    read_token_file(&path)
}

#[cfg(windows)]
fn read_token_file(path: &std::path::Path) -> Result<Zeroizing<String>, &'static str> {
    use std::io::Read;
    const MISSING: &str =
        "Start AirShield with its authenticated Windows launcher first, then read it here.";
    const DAMAGED: &str = "The saved AirShield credential could not be opened. Review it in AirShield; Connect has not replaced it.";
    let metadata = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            MISSING
        } else {
            DAMAGED
        }
    })?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || !(1..=4096).contains(&metadata.len())
    {
        return Err(DAMAGED);
    }
    let mut encrypted = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| DAMAGED)?
        .take(4097)
        .read_to_end(&mut encrypted)
        .map_err(|_| DAMAGED)?;
    if encrypted.is_empty() || encrypted.len() > 4096 {
        return Err(DAMAGED);
    }
    let plain = unseal(&encrypted).map_err(|_| DAMAGED)?;
    if plain.len() != 64
        || !plain
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    {
        return Err(DAMAGED);
    }
    // The 64 ASCII bytes are a protocol credential, not a path or command.
    Ok(Zeroizing::new(
        String::from_utf8(plain.to_vec()).map_err(|_| DAMAGED)?,
    ))
}

#[cfg(windows)]
fn unseal(encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
        },
    };
    use zeroize::Zeroize;
    // Public interoperability parameter of AirShield's existing DPAPI format.
    let entropy = b"AirShield API token v1";
    let input = CRYPT_INTEGER_BLOB {
        cbData: encrypted.len() as u32,
        pbData: encrypted.as_ptr().cast_mut(),
    };
    let purpose = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr().cast_mut(),
    };
    struct Output(CRYPT_INTEGER_BLOB);
    impl Drop for Output {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
                // SAFETY: DPAPI owns this writable allocation until LocalFree.
                unsafe {
                    std::slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                    LocalFree(self.0.pbData.cast());
                }
            }
        }
    }
    let mut output = Output(CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    });
    // SAFETY: input and public entropy live through the call; optional args are null.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            &purpose,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    };
    if ok == 0 || output.0.pbData.is_null() || output.0.cbData > 4096 {
        return Err(());
    }
    // SAFETY: successful output remains valid until its guard is dropped.
    Ok(Zeroizing::new(
        unsafe { std::slice::from_raw_parts(output.0.pbData, output.0.cbData as usize) }.to_vec(),
    ))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData},
    };
    fn protect(value: &[u8], entropy: &[u8]) -> Vec<u8> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: value.len() as u32,
            pbData: value.as_ptr().cast_mut(),
        };
        let purpose = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        unsafe {
            assert_ne!(
                CryptProtectData(
                    &input,
                    std::ptr::null(),
                    &purpose,
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output
                ),
                0
            );
            let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(output.pbData.cast());
            bytes
        }
    }
    #[test]
    fn current_user_format_is_read_without_rewriting_or_creating() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("token.dpapi");
        assert!(read_token_file(&path).is_err());
        assert!(!path.exists());
        let expected = "a".repeat(64);
        let encrypted = protect(expected.as_bytes(), b"AirShield API token v1");
        std::fs::write(&path, &encrypted).unwrap();
        assert_eq!(read_token_file(&path).unwrap().as_str(), expected);
        assert_eq!(std::fs::read(&path).unwrap(), encrypted);
    }
    #[test]
    fn wrong_purpose_invalid_plaintext_and_oversized_files_are_preserved_and_refused() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("token.dpapi");
        for bytes in [
            protect(&[b'a'; 64], b"another purpose"),
            protect(b"not-a-token", b"AirShield API token v1"),
            vec![42; 4097],
            vec![1, 2, 3],
        ] {
            std::fs::write(&path, &bytes).unwrap();
            assert!(read_token_file(&path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }
}
