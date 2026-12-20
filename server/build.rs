// Bundle Vite assets with stable, origin-relative paths. Tests can run before npm ci.
use std::{env, fs, io, path::Path};
fn collect(root: &Path, dir: &Path, snapshot: &Path, output: &mut String) -> io::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect(root, &path, snapshot, output)?
        } else if entry.file_type()?.is_file() {
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            // A concurrent Vite rebuild replaces dist and its hashed names.
            // Keep the table and the bytes rustc reads in the same build directory.
            let source = snapshot.join(&name);
            fs::create_dir_all(source.parent().unwrap())?;
            fs::copy(path, &source)?;
            output.push_str(&format!("{name:?} => Some(include_bytes!({source:?})),\n"));
        }
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let out = env::var_os("OUT_DIR").unwrap();
    let out = Path::new(&out);
    let dist = Path::new("../web/dist");
    println!("cargo:rerun-if-changed=../web/dist");
    println!("cargo:rerun-if-env-changed=MSB_REQUIRE_DASHBOARD");
    let mut table = String::from("match name {\n");
    if dist.join("index.html").is_file() {
        collect(dist, dist, &out.join("dashboard"), &mut table)?
    } else if env::var_os("MSB_REQUIRE_DASHBOARD").is_some() {
        panic!("build web/dist with npm ci && npm run build in web before compiling the server")
    } else {
        println!(
            "cargo:warning=dashboard missing; run npm ci && npm run build in web and rebuild msb-server"
        );
    }
    table.push_str("_ => None }");
    fs::write(out.join("assets.rs"), table)
}
