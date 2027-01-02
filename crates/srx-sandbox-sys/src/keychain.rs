//! Audited OS keychain leaf for `srx-sandbox` (`--features keychain`).
//!
//! For raw cloud API keys, `srx-proxy` is the sole binary authorized to call [`OsKeychainStore`]
//! in production, so they never pass through `srxd` and macOS ACL prompts stay bound to one
//! binary. `srx-agent` also calls it, only for its own `/undo` checkpoint encryption keys.

use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Maximum byte length accepted for a `keychain://<service>/<account>` URI.
pub const MAX_KEYCHAIN_REF_BYTES: usize = 256;
/// Maximum byte length accepted for a stored secret value (`16 KiB`).
pub const MAX_KEYCHAIN_SECRET_BYTES: usize = 16 * 1024;

/// Errors returned by [`KeychainRef::parse`] and [`KeychainStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeychainError {
    #[error("invalid keychain reference: {0}")]
    InvalidRef(String),
    #[error("invalid keychain secret: {0}")]
    InvalidSecret(&'static str),
    #[error("keychain entry not found")]
    NotFound,
    #[error("keychain is locked or access was canceled")]
    LockedOrCanceled,
    #[error("keychain platform error: {0}")]
    Platform(String),
    #[error("keychain backend unavailable: {0}")]
    Unsupported(&'static str),
}

/// Validated opaque `keychain://<service>/<account>` reference (never contains raw secret text).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeychainRef {
    service: String,
    account: String,
}

impl KeychainRef {
    /// Parses a strict `keychain://<service>/<account>` URI.
    pub fn parse(raw: &str) -> Result<Self, KeychainError> {
        if raw.is_empty() || raw.len() > MAX_KEYCHAIN_REF_BYTES {
            return Err(KeychainError::InvalidRef(
                "length must be 1..=256 bytes".to_owned(),
            ));
        }
        if raw
            .chars()
            .any(|c| c.is_whitespace() || crate::is_bidi_or_invisible(c) || c.is_control())
        {
            return Err(KeychainError::InvalidRef(
                "must not contain whitespace, control, or BiDi characters".to_owned(),
            ));
        }
        let rest = raw.strip_prefix("keychain://").ok_or_else(|| {
            KeychainError::InvalidRef("expected keychain://<service>/<account> scheme".to_owned())
        })?;
        let (service, account) = rest.split_once('/').ok_or_else(|| {
            KeychainError::InvalidRef("expected exactly <service>/<account>".to_owned())
        })?;
        if account.contains('/') {
            return Err(KeychainError::InvalidRef(
                "account segment must not contain '/'".to_owned(),
            ));
        }
        validate_segment("service", service)?;
        validate_segment("account", account)?;
        Ok(Self {
            service: service.to_owned(),
            account: account.to_owned(),
        })
    }

    /// Returns the keychain service segment.
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Returns the keychain account segment.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Formats the canonical `keychain://<service>/<account>` URI.
    pub fn to_uri(&self) -> String {
        format!("keychain://{}/{}", self.service, self.account)
    }
}

fn validate_segment(label: &str, seg: &str) -> Result<(), KeychainError> {
    if seg.is_empty() {
        return Err(KeychainError::InvalidRef(format!("{label} is empty")));
    }
    if seg.contains("..") {
        return Err(KeychainError::InvalidRef(format!(
            "{label} must not contain '..'"
        )));
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
    {
        return Err(KeychainError::InvalidRef(format!(
            "{label} contains disallowed characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_secret(secret: &str) -> Result<(), KeychainError> {
    if secret.is_empty() {
        return Err(KeychainError::InvalidSecret("secret must not be empty"));
    }
    if secret.len() > MAX_KEYCHAIN_SECRET_BYTES {
        return Err(KeychainError::InvalidSecret(
            "secret exceeds maximum size (16 KiB)",
        ));
    }
    if secret.contains('\0') {
        return Err(KeychainError::InvalidSecret(
            "secret must not contain NUL bytes",
        ));
    }
    Ok(())
}

/// Abstract secret storage trait returning zeroized UTF-8 strings.
pub trait KeychainStore: Send + Sync {
    fn write_secret(&self, reference: &KeychainRef, secret: &str) -> Result<(), KeychainError>;
    fn read_secret(&self, reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError>;
    fn delete_secret(&self, reference: &KeychainRef) -> Result<(), KeychainError>;
}

/// In-memory [`KeychainStore`] used by unit tests and offline fixtures.
#[derive(Default)]
pub struct InMemoryKeychainStore {
    entries: Mutex<BTreeMap<String, Zeroizing<String>>>,
}

impl InMemoryKeychainStore {
    /// Creates an empty in-memory keychain store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeychainStore for InMemoryKeychainStore {
    fn write_secret(&self, reference: &KeychainRef, secret: &str) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(reference.to_uri(), Zeroizing::new(secret.to_owned()));
        Ok(())
    }

    fn read_secret(&self, reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(&reference.to_uri())
            .cloned()
            .ok_or(KeychainError::NotFound)
    }

    fn delete_secret(&self, reference: &KeychainRef) -> Result<(), KeychainError> {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .remove(&reference.to_uri())
            .map(|_| ())
            .ok_or(KeychainError::NotFound)
    }
}

/// Native OS keychain store (`Security.framework` on macOS, Secret Service via `secret-tool` on Linux, Credential Manager on Windows).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsKeychainStore;

impl OsKeychainStore {
    /// Creates a handle to the platform OS keychain store.
    pub const fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{KeychainError, KeychainRef, validate_secret};
    use std::ffi::c_void;
    use std::ptr;
    use zeroize::Zeroizing;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const ERR_SEC_USER_CANCELED: i32 = -128;
    const ERR_SEC_AUTH_FAILED: i32 = -25293;
    const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
    const ERR_AUTH_CANCELED: i32 = -60006;
    const ERR_AUTH_INTERACTION_NOT_ALLOWED: i32 = -60007;

    #[link(name = "CoreFoundation", kind = "framework")]
    #[allow(unsafe_code)]
    // SAFETY: CoreFoundation framework symbols match Apple macOS C ABI signatures and are called only with validated non-null pointers and bounded lengths.
    unsafe extern "C" {
        static kCFBooleanTrue: *const c_void;
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;

        fn CFStringCreateWithBytes(
            alloc: *const c_void,
            bytes: *const u8,
            num_bytes: isize,
            encoding: u32,
            is_external_representation: u8,
        ) -> *const c_void;
        fn CFDataCreate(alloc: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
        fn CFDictionaryCreate(
            alloc: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
        fn CFDataGetLength(data: *const c_void) -> isize;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "Security", kind = "framework")]
    #[allow(unsafe_code)]
    // SAFETY: Security framework symbols match Apple macOS C ABI signatures and are called only with owned CF dictionaries and valid out-pointers.
    unsafe extern "C" {
        static kSecClass: *const c_void;
        static kSecClassGenericPassword: *const c_void;
        static kSecAttrService: *const c_void;
        static kSecAttrAccount: *const c_void;
        static kSecValueData: *const c_void;
        static kSecReturnData: *const c_void;
        static kSecUseAuthenticationUI: *const c_void;
        static kSecUseAuthenticationUIFail: *const c_void;

        fn SecItemAdd(attributes: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemUpdate(query: *const c_void, attributes_to_update: *const c_void) -> i32;
        fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemDelete(query: *const c_void) -> i32;
    }

    struct CfOwned(*const c_void);

    impl CfOwned {
        fn new(ptr: *const c_void) -> Result<Self, KeychainError> {
            if ptr.is_null() {
                return Err(KeychainError::Platform(
                    "CoreFoundation allocation returned null".to_owned(),
                ));
            }
            Ok(Self(ptr))
        }

        fn as_ptr(&self) -> *const c_void {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `CfOwned` owns one retained CoreFoundation reference created via a
                // `Create`/`Copy` function or `SecItemCopyMatching` out-pointer.
                #[allow(unsafe_code)]
                unsafe {
                    CFRelease(self.0);
                }
            }
        }
    }

    fn cf_string(s: &str) -> Result<CfOwned, KeychainError> {
        let len = isize::try_from(s.len())
            .map_err(|_| KeychainError::Platform("string length overflow".to_owned()))?;
        // SAFETY: `s.as_ptr()` is valid for `len` UTF-8 bytes during the call; CoreFoundation
        // copies bytes internally into the returned owned CFString.
        #[allow(unsafe_code)]
        let raw = unsafe {
            CFStringCreateWithBytes(ptr::null(), s.as_ptr(), len, K_CF_STRING_ENCODING_UTF8, 0)
        };
        CfOwned::new(raw)
    }

    fn cf_data(bytes: &[u8]) -> Result<CfOwned, KeychainError> {
        let len = isize::try_from(bytes.len())
            .map_err(|_| KeychainError::Platform("data length overflow".to_owned()))?;
        // SAFETY: `bytes.as_ptr()` is valid for `len` bytes during the call; `CFDataCreate`
        // copies the bytes into the returned owned CFData.
        #[allow(unsafe_code)]
        let raw = unsafe { CFDataCreate(ptr::null(), bytes.as_ptr(), len) };
        CfOwned::new(raw)
    }

    fn cf_dict(keys: &[*const c_void], values: &[*const c_void]) -> Result<CfOwned, KeychainError> {
        let count = isize::try_from(keys.len())
            .map_err(|_| KeychainError::Platform("dictionary length overflow".to_owned()))?;
        // SAFETY: `keys` and `values` hold valid CoreFoundation pointers of equal length `count`,
        // and the callback statics are immutable CoreFoundation symbols passed by address.
        #[allow(unsafe_code)]
        let raw = unsafe {
            CFDictionaryCreate(
                ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                count,
                (&raw const kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                (&raw const kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
            )
        };
        CfOwned::new(raw)
    }

    pub(super) fn map_status(status: i32) -> Result<(), KeychainError> {
        match status {
            ERR_SEC_SUCCESS => Ok(()),
            ERR_SEC_ITEM_NOT_FOUND => Err(KeychainError::NotFound),
            ERR_SEC_USER_CANCELED
            | ERR_SEC_AUTH_FAILED
            | ERR_SEC_INTERACTION_NOT_ALLOWED
            | ERR_AUTH_CANCELED
            | ERR_AUTH_INTERACTION_NOT_ALLOWED => Err(KeychainError::LockedOrCanceled),
            other => Err(KeychainError::Platform(format!("OSStatus {other}"))),
        }
    }

    pub fn write_secret(reference: &KeychainRef, secret: &str) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        let service = cf_string(reference.service())?;
        let account = cf_string(reference.account())?;
        let data = cf_data(secret.as_bytes())?;
        // SAFETY: Reading immutable pointer constants exported by Security.framework.
        #[allow(unsafe_code)]
        let (k_class, v_class, k_service, k_account, k_value, k_auth_ui, v_auth_fail) = unsafe {
            (
                kSecClass,
                kSecClassGenericPassword,
                kSecAttrService,
                kSecAttrAccount,
                kSecValueData,
                kSecUseAuthenticationUI,
                kSecUseAuthenticationUIFail,
            )
        };
        let query = cf_dict(
            &[k_class, k_service, k_account, k_auth_ui],
            &[v_class, service.as_ptr(), account.as_ptr(), v_auth_fail],
        )?;
        let update = cf_dict(&[k_value], &[data.as_ptr()])?;
        // SAFETY: Both arguments are valid CFDictionary references with Security attribute keys.
        #[allow(unsafe_code)]
        let status = unsafe { SecItemUpdate(query.as_ptr(), update.as_ptr()) };
        if status == ERR_SEC_ITEM_NOT_FOUND {
            let add_attrs = cf_dict(
                &[k_class, k_service, k_account, k_value, k_auth_ui],
                &[
                    v_class,
                    service.as_ptr(),
                    account.as_ptr(),
                    data.as_ptr(),
                    v_auth_fail,
                ],
            )?;
            // SAFETY: `add_attrs` is a valid CFDictionary; null result discards item ref.
            #[allow(unsafe_code)]
            let add_status = unsafe { SecItemAdd(add_attrs.as_ptr(), ptr::null_mut()) };
            return map_status(add_status);
        }
        map_status(status)
    }

    pub fn read_secret(reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
        let service = cf_string(reference.service())?;
        let account = cf_string(reference.account())?;
        // SAFETY: Reading immutable pointer constants exported by CoreFoundation and Security.
        #[allow(unsafe_code)]
        let (k_class, v_class, k_service, k_account, k_return_data, v_true, k_auth_ui, v_auth_fail) = unsafe {
            (
                kSecClass,
                kSecClassGenericPassword,
                kSecAttrService,
                kSecAttrAccount,
                kSecReturnData,
                kCFBooleanTrue,
                kSecUseAuthenticationUI,
                kSecUseAuthenticationUIFail,
            )
        };
        let query = cf_dict(
            &[k_class, k_service, k_account, k_return_data, k_auth_ui],
            &[
                v_class,
                service.as_ptr(),
                account.as_ptr(),
                v_true,
                v_auth_fail,
            ],
        )?;
        let mut out: *const c_void = ptr::null();
        // SAFETY: `query` is a valid CFDictionary and `out` is a writable out-pointer receiving
        // a +1 retained CFData when `SecItemCopyMatching` returns `ERR_SEC_SUCCESS`.
        #[allow(unsafe_code)]
        let status = unsafe { SecItemCopyMatching(query.as_ptr(), &mut out) };
        map_status(status)?;
        let owned = CfOwned::new(out)?;
        // SAFETY: `kSecReturnData = kCFBooleanTrue` guarantees `owned` is a valid CFData object.
        #[allow(unsafe_code)]
        let (ptr_bytes, len) = unsafe {
            (
                CFDataGetBytePtr(owned.as_ptr()),
                CFDataGetLength(owned.as_ptr()),
            )
        };
        if ptr_bytes.is_null() || len < 0 {
            return Err(KeychainError::Platform(
                "invalid CFData returned".to_owned(),
            ));
        }
        let len_usize = usize::try_from(len)
            .map_err(|_| KeychainError::Platform("CFData length overflow".to_owned()))?;
        // SAFETY: `ptr_bytes` points to `len_usize` initialized bytes owned by `owned`.
        #[allow(unsafe_code)]
        let slice = unsafe { std::slice::from_raw_parts(ptr_bytes, len_usize) };
        let text = String::from_utf8(slice.to_vec())
            .map_err(|_| KeychainError::InvalidSecret("stored secret is not valid UTF-8"))?;
        Ok(Zeroizing::new(text))
    }

    pub fn delete_secret(reference: &KeychainRef) -> Result<(), KeychainError> {
        let service = cf_string(reference.service())?;
        let account = cf_string(reference.account())?;
        // SAFETY: Reading immutable pointer constants exported by Security.framework.
        #[allow(unsafe_code)]
        let (k_class, v_class, k_service, k_account, k_auth_ui, v_auth_fail) = unsafe {
            (
                kSecClass,
                kSecClassGenericPassword,
                kSecAttrService,
                kSecAttrAccount,
                kSecUseAuthenticationUI,
                kSecUseAuthenticationUIFail,
            )
        };
        let query = cf_dict(
            &[k_class, k_service, k_account, k_auth_ui],
            &[v_class, service.as_ptr(), account.as_ptr(), v_auth_fail],
        )?;
        // SAFETY: `query` is a valid CFDictionary matching generic password attributes.
        #[allow(unsafe_code)]
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        map_status(status)
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{KeychainError, KeychainRef, validate_secret};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_CANCELLED, ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use zeroize::Zeroizing;

    fn target_wide(reference: &KeychainRef) -> Zeroizing<Vec<u16>> {
        let target = format!("sharbh:{}:{}", reference.service(), reference.account());
        let mut wide: Vec<u16> = OsStr::new(&target).encode_wide().collect();
        wide.push(0);
        Zeroizing::new(wide)
    }

    fn map_last_error() -> KeychainError {
        // SAFETY: Reads thread-local Win32 error code immediately after a failed Cred* call.
        #[allow(unsafe_code)]
        let code = unsafe { GetLastError() };
        match code {
            ERROR_NOT_FOUND => KeychainError::NotFound,
            ERROR_CANCELLED => KeychainError::LockedOrCanceled,
            other => KeychainError::Platform(format!("Win32 error {other}")),
        }
    }

    pub fn write_secret(reference: &KeychainRef, secret: &str) -> Result<(), KeychainError> {
        validate_secret(secret)?;
        let mut target = target_wide(reference);
        let blob = Zeroizing::new(secret.as_bytes().to_vec());
        let blob_len = u32::try_from(blob.len())
            .map_err(|_| KeychainError::Platform("secret length overflow".to_owned()))?;
        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: ptr::null_mut(),
            LastWritten: windows_sys::Win32::Foundation::FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            },
            CredentialBlobSize: blob_len,
            CredentialBlob: blob.as_ptr().cast_mut(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: ptr::null_mut(),
            TargetAlias: ptr::null_mut(),
            UserName: ptr::null_mut(),
        };
        // SAFETY: `cred` and its `TargetName`/`CredentialBlob` buffers stay live for the call.
        #[allow(unsafe_code)]
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            return Err(map_last_error());
        }
        Ok(())
    }

    pub fn read_secret(reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
        let target = target_wide(reference);
        let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
        // SAFETY: `target` is NUL-terminated UTF-16 and `cred_ptr` receives a CredFree-owned item.
        #[allow(unsafe_code)]
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            return Err(map_last_error());
        }
        if cred_ptr.is_null() {
            return Err(KeychainError::Platform(
                "CredReadW returned null".to_owned(),
            ));
        }
        // SAFETY: `cred_ptr` is non-null and valid until `CredFree` runs below.
        #[allow(unsafe_code)]
        let bytes = unsafe {
            let cred = &*cred_ptr;
            let slice = if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
            };
            let copied = slice.to_vec();
            CredFree(cred_ptr.cast());
            copied
        };
        let text = String::from_utf8(bytes)
            .map_err(|_| KeychainError::InvalidSecret("stored secret is not valid UTF-8"))?;
        Ok(Zeroizing::new(text))
    }

    pub fn delete_secret(reference: &KeychainRef) -> Result<(), KeychainError> {
        let target = target_wide(reference);
        // SAFETY: `target` is a valid NUL-terminated UTF-16 target name.
        #[allow(unsafe_code)]
        let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            return Err(map_last_error());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{KeychainError, KeychainRef, KeychainStore};
    use crate::keyring::SecretToolStore;
    use std::time::Duration;
    use zeroize::Zeroizing;

    const SECRET_TOOL_TIMEOUT: Duration = Duration::from_secs(30);

    pub fn write_secret(reference: &KeychainRef, secret: &str) -> Result<(), KeychainError> {
        SecretToolStore::system(SECRET_TOOL_TIMEOUT).write_secret(reference, secret)
    }

    pub fn read_secret(reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
        SecretToolStore::system(SECRET_TOOL_TIMEOUT).read_secret(reference)
    }

    pub fn delete_secret(reference: &KeychainRef) -> Result<(), KeychainError> {
        SecretToolStore::system(SECRET_TOOL_TIMEOUT).delete_secret(reference)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod platform {
    use super::{KeychainError, KeychainRef};
    use zeroize::Zeroizing;

    pub fn write_secret(_reference: &KeychainRef, _secret: &str) -> Result<(), KeychainError> {
        Err(KeychainError::Unsupported(
            "OS keychain leaf requires macOS Security.framework, Linux Secret Service, or Windows Credential Manager",
        ))
    }

    pub fn read_secret(_reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
        Err(KeychainError::Unsupported(
            "OS keychain leaf requires macOS Security.framework, Linux Secret Service, or Windows Credential Manager",
        ))
    }

    pub fn delete_secret(_reference: &KeychainRef) -> Result<(), KeychainError> {
        Err(KeychainError::Unsupported(
            "OS keychain leaf requires macOS Security.framework, Linux Secret Service, or Windows Credential Manager",
        ))
    }
}

impl KeychainStore for OsKeychainStore {
    fn write_secret(&self, reference: &KeychainRef, secret: &str) -> Result<(), KeychainError> {
        platform::write_secret(reference, secret)
    }

    fn read_secret(&self, reference: &KeychainRef) -> Result<Zeroizing<String>, KeychainError> {
        platform::read_secret(reference)
    }

    fn delete_secret(&self, reference: &KeychainRef) -> Result<(), KeychainError> {
        platform::delete_secret(reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_ref_parses_strict_scheme_and_rejects_hazards() {
        let parsed = KeychainRef::parse("keychain://sharbh.anthropic/work-api_key:v1")
            .unwrap_or_else(|e| panic!("valid ref rejected: {e}"));
        assert_eq!(parsed.service(), "sharbh.anthropic");
        assert_eq!(parsed.account(), "work-api_key:v1");
        assert_eq!(
            parsed.to_uri(),
            "keychain://sharbh.anthropic/work-api_key:v1"
        );

        for invalid in [
            "",
            "keychain:sharbh/default",
            "aws://us-east-1/key",
            "keychain://sharbh",
            "keychain://sharbh/a/b",
            "keychain://../acct",
            "keychain://svc/a..b",
            "keychain://svc/bad space",
            "keychain://svc/bidi\u{202E}acct",
            "keychain://svc/bad$char",
        ] {
            assert!(
                matches!(
                    KeychainRef::parse(invalid),
                    Err(KeychainError::InvalidRef(_))
                ),
                "expected InvalidRef for {invalid:?}"
            );
        }
    }

    #[test]
    fn in_memory_keychain_store_crud_and_secret_validation() {
        let store = InMemoryKeychainStore::new();
        let reference = KeychainRef::parse("keychain://sharbh.openai/default")
            .unwrap_or_else(|e| panic!("parse ref: {e}"));

        assert_eq!(store.read_secret(&reference), Err(KeychainError::NotFound));
        assert_eq!(
            store.write_secret(&reference, ""),
            Err(KeychainError::InvalidSecret("secret must not be empty"))
        );
        assert_eq!(
            store.write_secret(&reference, "bad\0secret"),
            Err(KeychainError::InvalidSecret(
                "secret must not contain NUL bytes"
            ))
        );

        let oversized = "x".repeat(MAX_KEYCHAIN_SECRET_BYTES + 1);
        assert!(matches!(
            store.write_secret(&reference, &oversized),
            Err(KeychainError::InvalidSecret(_))
        ));

        store
            .write_secret(&reference, "first-secret")
            .unwrap_or_else(|e| panic!("write first: {e}"));
        let first = store
            .read_secret(&reference)
            .unwrap_or_else(|e| panic!("read first: {e}"));
        assert_eq!(first.as_str(), "first-secret");

        store
            .write_secret(&reference, "updated-secret")
            .unwrap_or_else(|e| panic!("write second: {e}"));
        let second = store
            .read_secret(&reference)
            .unwrap_or_else(|e| panic!("read second: {e}"));
        assert_eq!(second.as_str(), "updated-secret");

        store
            .delete_secret(&reference)
            .unwrap_or_else(|e| panic!("delete: {e}"));
        assert_eq!(
            store.delete_secret(&reference),
            Err(KeychainError::NotFound)
        );
        assert_eq!(store.read_secret(&reference), Err(KeychainError::NotFound));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_map_status_treats_auth_canceled_as_locked() {
        assert_eq!(
            platform::map_status(-60006),
            Err(KeychainError::LockedOrCanceled)
        );
        assert_eq!(
            platform::map_status(-60007),
            Err(KeychainError::LockedOrCanceled)
        );
    }
}
