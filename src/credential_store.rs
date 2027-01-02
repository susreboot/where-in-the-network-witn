//! Secure storage for integration secrets.
//!
//! Windows builds use the current user's Windows Credential Manager via the
//! keyring crate. Other platforms return an explicit unsupported-platform error.

#[cfg(windows)]
const SERVICE: &str = "WITN.WhereInTheNetwork";

#[cfg(windows)]
fn entry(name: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(SERVICE, name)
        .map_err(|error| format!("Credential Manager unavailable: {error}"))
}

#[cfg(windows)]
pub fn save_secret(name: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err("Refusing to save an empty credential.".into());
    }
    entry(name)?
        .set_password(value)
        .map_err(|error| format!("Could not save credential: {error}"))
}

#[cfg(windows)]
pub fn load_secret(name: &str) -> Result<Option<String>, String> {
    match entry(name)?.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(format!("Could not read credential: {error}")),
    }
}

#[cfg(windows)]
pub fn delete_secret(name: &str) -> Result<bool, String> {
    match entry(name)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(error) => Err(format!("Could not delete credential: {error}")),
    }
}

#[cfg(not(windows))]
pub fn save_secret(_name: &str, _value: &str) -> Result<(), String> {
    Err("Secure credential storage is currently implemented for Windows only.".into())
}

#[cfg(not(windows))]
pub fn load_secret(_name: &str) -> Result<Option<String>, String> {
    Err("Secure credential storage is currently implemented for Windows only.".into())
}

#[cfg(not(windows))]
pub fn delete_secret(_name: &str) -> Result<bool, String> {
    Err("Secure credential storage is currently implemented for Windows only.".into())
}
