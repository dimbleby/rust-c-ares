use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if let Ok(version) = env::var("DEP_CARES_VERSION_NUMBER") {
        let version = u64::from_str_radix(&version, 16).unwrap();

        for minor in [19, 20, 22, 23, 24, 26, 27, 28, 29, 30, 34, 35] {
            let minimum = (1 << 16) | (minor << 8);
            println!("cargo::rustc-check-cfg=cfg(cares1_{minor})");
            if version >= minimum {
                println!("cargo:rustc-cfg=cares1_{minor}");
            }
        }
    }
}
