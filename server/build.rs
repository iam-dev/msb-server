// Bundle Vite assets with stable, origin-relative paths. Tests can run before npm ci.
use std::{env, fs, io, path::Path};
fn collect(root: &Path, dir: &Path, output: &mut String) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect(root, &path, output)?
        } else if entry.file_type()?.is_file() {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let source = path.canonicalize()?;
            output.push_str(&format!("{name:?} => Some(include_bytes!({source:?})),\n"));
        }
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let dist = Path::new("../web/dist");
    println!("cargo:rerun-if-changed=../web/dist");
    println!("cargo:rerun-if-env-changed=MSB_REQUIRE_DASHBOARD");
    let mut table = String::from("match name {\n");
    if dist.join("index.html").is_file() {
        collect(dist, dist, &mut table)?
    } else if env::var_os("MSB_REQUIRE_DASHBOARD").is_some() {
        panic!("build web/dist with npm ci && npm run build in web before compiling the server")
    } else {
        println!(
            "cargo:warning=dashboard missing; run npm ci && npm run build in web and rebuild msb-server"
        );
    }
    table.push_str("_ => None }");
    fs::write(
        Path::new(&env::var("OUT_DIR").unwrap()).join("assets.rs"),
        table,
    )
}
