use std::path::PathBuf;

// The panel is embedded from web/dist. A fresh checkout that has not built the web part yet
// still compiles: it embeds a page that says how to build it.
fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist = manifest.join("../../web/dist");
    println!("cargo:rerun-if-changed=../../web/dist");
    println!("cargo:rerun-if-changed=build.rs");
    let chosen = if dist.join("index.html").exists() {
        dist.canonicalize().unwrap()
    } else {
        let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("empty-dist");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join("index.html"),
            "<!doctype html><meta charset=utf-8><title>FirstBoot</title><p>The panel has not been built. Run <code>pnpm install &amp;&amp; pnpm build</code> in <code>web/</code>, then rebuild the server.</p>",
        )
        .unwrap();
        out
    };
    println!("cargo:rustc-env=FB_WEB_DIST={}", chosen.display());
}
