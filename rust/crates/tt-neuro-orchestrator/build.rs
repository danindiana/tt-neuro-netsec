use std::env;
use std::path::PathBuf;

fn main() {
    // Link against our C++20 C-ABI library built in ../../lib/libtt_neuro_capi.so
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let lib_dir = manifest.join("../../../lib").canonicalize().unwrap_or_else(|_| manifest.join("../../../lib"));
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=dylib=tt_neuro_capi");
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../lib");
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../../../lib");
}
