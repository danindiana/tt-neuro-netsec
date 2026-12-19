use std::env;
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let lib_dir = manifest
        .join("../../../lib")
        .canonicalize()
        .unwrap_or_else(|_| manifest.join("../../../lib"));
    let capi_lib = env::var("TT_NEURO_CAPI_LIB").unwrap_or_else(|_| "tt_neuro_capi".to_string());
    println!("cargo:rerun-if-env-changed=TT_NEURO_CAPI_LIB");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=dylib={}", capi_lib);
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../lib");
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../../../lib");
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN/../../../../lib");
}
