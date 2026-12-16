//! What the device is: its own name and OS release.
//!
//! Two readers of the same facts — the retained `NodeInfo` snapshot (the
//! Gateway's dialog and sidebar glyph) and the default node name minted on
//! first start — so the phone answers "which device is this?" the same way in
//! both places. Both degrade to `""` rather than guess: a host build has no
//! bionic, and an unset property is simply not reported.

/// One Android system property, or `""` when it is unset/unreadable.
///
/// `__system_property_get` is bionic's own reader (API 1, deprecated in 26 but
/// present in every libc.so) and returns without spawning anything — the
/// alternative is a `getprop` process for two strings. Buffers are
/// `PROP_VALUE_MAX` (92) + slack; a truncated value is still a value.
#[cfg(target_os = "android")]
fn android_property(name: &str) -> String {
    use std::ffi::CString;
    use std::os::raw::c_char;

    unsafe extern "C" {
        fn __system_property_get(name: *const c_char, value: *mut c_char) -> i32;
    }

    let Ok(cname) = CString::new(name) else {
        return String::new();
    };
    let mut buf = [0u8; 128];
    // SAFETY: `cname` is NUL-terminated and `buf` is 128 bytes, above
    // bionic's PROP_VALUE_MAX; the call writes at most that many bytes.
    let n = unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr().cast()) };
    if n <= 0 {
        return String::new();
    }
    let len = (n as usize).min(buf.len() - 1);
    String::from_utf8_lossy(&buf[..len]).trim().to_string()
}

/// Android release as the user knows it ("9", "14"), from
/// `ro.build.version.release` — the API level only as a fallback for builds
/// that leave the release unset.
pub fn os_version() -> String {
    #[cfg(target_os = "android")]
    {
        let release = android_property("ro.build.version.release");
        if !release.is_empty() {
            return release;
        }
        let sdk = android_property("ro.build.version.sdk");
        return if sdk.is_empty() {
            String::new()
        } else {
            format!("API {sdk}")
        };
    }
    #[cfg(not(target_os = "android"))]
    String::new()
}

/// Brand + model ("HUAWEI BLA-AL00"), prefixing the brand only when the model
/// does not already carry it — pure, so the rule is testable on a host build.
pub fn compose_device_model(brand: &str, model: &str) -> String {
    let model = model.trim();
    if model.is_empty() {
        return String::new();
    }
    let brand = brand.trim();
    if brand.is_empty() || model.to_lowercase().starts_with(&brand.to_lowercase()) {
        return model.to_string();
    }
    format!("{brand} {model}")
}

/// Physical device model off the standard `ro.product.*` properties — the
/// closest thing Android has to "the device's own name" that a plain process
/// can read (the user-editable name lives in the Settings provider and needs
/// a Context we do not have here).
pub fn device_model() -> String {
    #[cfg(target_os = "android")]
    {
        compose_device_model(
            &android_property("ro.product.brand"),
            &android_property("ro.product.model"),
        )
    }
    #[cfg(not(target_os = "android"))]
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_device_model_prefixes_brand_only_when_missing() {
        assert_eq!(
            compose_device_model("HUAWEI", "BLA-AL00"),
            "HUAWEI BLA-AL00"
        );
        assert_eq!(compose_device_model("", "Pixel 8"), "Pixel 8");
        // A model that already names the brand must not repeat it.
        assert_eq!(
            compose_device_model("google", "Google Pixel 8"),
            "Google Pixel 8"
        );
        assert_eq!(compose_device_model("HUAWEI", ""), "");
        assert_eq!(compose_device_model("HUAWEI", "  "), "");
    }
}
