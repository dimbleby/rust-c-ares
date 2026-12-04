use std::path::PathBuf;

#[cfg(feature = "vendored")]
use {pkg_config as _, vcpkg as _};

#[cfg(feature = "maybe-vendored")]
mod vendored;

fn main() {
    let include_dirs = get_cares();
    check_version(&include_dirs);
}

fn get_cares() -> Vec<PathBuf> {
    // Use the installed libcares if it is available.
    #[cfg(not(feature = "vendored"))]
    if let Some(p) = probe_installed() {
        return p;
    }

    #[cfg(not(feature = "maybe-vendored"))]
    panic!(
        "no pre installed c-ares library found, \
         you may want to install it or use the maybe-vendored feature"
    );

    #[cfg(feature = "maybe-vendored")]
    vendored::build()
}

#[cfg(not(feature = "vendored"))]
fn probe_installed() -> Option<Vec<PathBuf>> {
    if let Ok(lib) = pkg_config::Config::new()
        .atleast_version("1.18.0")
        .print_system_libs(false)
        .probe("libcares")
    {
        return Some(lib.include_paths);
    }

    if let Ok(lib) = vcpkg::Config::new()
        .emit_includes(true)
        .find_package("c-ares")
    {
        return Some(lib.include_paths);
    }

    None
}

fn check_version(include_dirs: &[PathBuf]) {
    println!("cargo:rerun-if-changed=build/expando.c");
    let expanded = cc::Build::new()
        .includes(include_dirs)
        .file("build/expando.c")
        .expand();
    let expanded = String::from_utf8(expanded).unwrap();

    let version = expanded
        .lines()
        .find_map(|line| line.trim().strip_prefix("RUST_VERSION_C_ARES_"))
        .map(parse_version)
        .unwrap();

    println!("cargo:version_number={version:x}");

    for minor in [19, 20, 22, 23, 26, 29] {
        let minimum = (1 << 16) | (minor << 8);
        println!("cargo::rustc-check-cfg=cfg(cares1_{minor})");
        if version >= minimum {
            println!("cargo:rustc-cfg=cares1_{minor}");
        }
    }
}

fn parse_version(version: &str) -> u64 {
    let mut it = version.split('_');
    let major: u64 = it.next().unwrap().parse().unwrap();
    let minor: u64 = it.next().unwrap().parse().unwrap();
    let patch: u64 = it.next().unwrap().parse().unwrap();

    (major << 16) | (minor << 8) | patch
}
