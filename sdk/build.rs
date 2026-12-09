//! Target-aware availability for the impersonation lane.
//!
//! wreq/btls-sys (BoringSSL) cannot cross-compile for
//! aarch64-unknown-linux-gnu: its build script emits host-arch objects and
//! the final aarch64 link fails with 'file in wrong format' (v0.1.10 CI,
//! Dec 9). That target compiles the plain-reqwest fallback lane only, so
//! the impersonation code — gated on
//! `all(feature = "impersonation", impersonation_available)` — is compiled
//! out there. Every other target sets `impersonation_available`.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(impersonation_available)");
    println!("cargo:rerun-if-env-changed=TARGET");
    let target = std::env::var("TARGET").unwrap_or_default();
    let btls_broken = target.contains("aarch64") && target.contains("linux");
    if !btls_broken {
        println!("cargo:rustc-cfg=impersonation_available");
    }
}
