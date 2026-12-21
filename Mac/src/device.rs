//! Keep the same non-secret device identity as the Swift Mac client. Account
//! and password storage remain separate between clients.
use anyhow::{Context, Result, bail};
use objc2_foundation::{NSString, NSUserDefaults};
use uuid::Uuid;

pub(crate) fn fingerprint() -> Result<String> {
    let settings = NSUserDefaults::standardUserDefaults();
    read(&settings, crate::native::lookup_device)
}

fn read(
    settings: &NSUserDefaults,
    lookup: impl FnOnce(&str, &str) -> security_framework::base::Result<Vec<u8>>,
) -> Result<String> {
    let key = &NSString::from_str(crate::native::DEVICE_KEY);
    if let Some(value) = settings
        .stringForKey(key)
        .map(|s| s.to_string())
        .filter(|s| !s.trim().is_empty())
    {
        return Ok(value);
    }
    let value = match lookup("com.winjay.personalvpn", "auth-device-fingerprint") {
        Ok(data) => String::from_utf8(data)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .context("本机设备标识无效")?,
        Err(e) if e.code() == -25300 => format!("mac-{}", Uuid::new_v4()),
        Err(_) => bail!("无法读取本机设备标识，请解锁钥匙串后重试"),
    };
    // SAFETY: NSString is a supported UserDefaults property-list value.
    unsafe { settings.setObject_forKey(Some(&NSString::from_str(&value)), key) }
    Ok(value)
}

pub(crate) fn os_version() -> String {
    let v = objc2_foundation::NSProcessInfo::processInfo().operatingSystemVersion();
    version(v.majorVersion, v.minorVersion, v.patchVersion)
}

fn version(major: isize, minor: isize, patch: isize) -> String {
    let mut text = format!("macOS {major}.{minor}");
    if patch > 0 {
        text.push_str(&format!(".{patch}"))
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2::AnyThread;
    use security_framework::base::Error;

    #[test]
    fn identity_loads_only_the_device_marker_and_keeps_the_first_value() {
        for mode in ["new", "old", "unavailable", "malformed"] {
            let suite = NSString::from_str(&format!("com.winjay.ygtest.{}", Uuid::new_v4()));
            let prefs =
                NSUserDefaults::initWithSuiteName(NSUserDefaults::alloc(), Some(&suite)).unwrap();
            let fixed = format!("mac-{}", Uuid::new_v4());
            let result = read(&prefs, |service, record| {
                assert_eq!(service, "com.winjay.personalvpn");
                assert_eq!(record, "auth-device-fingerprint");
                match mode {
                    "new" => Err(Error::from_code(-25300)),
                    "old" => Ok(fixed.as_bytes().to_vec()),
                    "unavailable" => Err(Error::from_code(-25308)),
                    _ => Ok(vec![255]),
                }
            });
            if matches!(mode, "old" | "new") {
                let id = result.unwrap();
                assert!(id.starts_with("mac-"));
                assert_eq!(id == fixed, mode == "old");
                assert_eq!(
                    read(&prefs, |_, _| panic!("second device lookup")).unwrap(),
                    id
                );
            } else {
                assert!(result.is_err());
                assert!(
                    prefs
                        .stringForKey(&NSString::from_str(crate::native::DEVICE_KEY))
                        .is_none()
                )
            }
            prefs.removePersistentDomainForName(&suite)
        }
        // The test build uses a separate key and rejects real Keychain lookups.
        assert!(fingerprint().is_err());
        assert!(os_version().starts_with("macOS "));
        assert_eq!(version(15, 1, 3), "macOS 15.1.3");
        assert_eq!(version(15, 1, 0), "macOS 15.1");
    }
}
