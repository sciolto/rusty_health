//! Packs data/mibs/*.txt into one blob of individually compressed MIBs, so
//! that a plugin run only has to unpack the few MIBs it really needs.
use flate2::{write::DeflateEncoder, Compression};
use std::io::Write;
use std::{env, fs, path::Path, process::Command};

/// The git commit for -V, with a + if there are uncommitted changes.
fn commit() -> Option<String> {
    let git = |args: &[&str]| {
        let o = Command::new("git").args(args).output().ok().filter(|o| o.status.success())?;
        Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    // not the commit of another repository around an unpacked archive
    if !Path::new(".git").exists() {
        return None;
    }
    let id = git(&["rev-parse", "--short=7", "HEAD"])?;
    let changed = git(&["status", "--porcelain", "--untracked-files=no"])?;
    Some(if changed.is_empty() { id } else { id + "+" })
}

fn main() {
    for f in ["build.rs", "Cargo.toml", "Cargo.lock", "src", "data", ".git/logs/HEAD"] {
        if Path::new(f).exists() {
            println!("cargo:rerun-if-changed={f}");
        }
    }
    println!("cargo:rustc-env=GIT_COMMIT={}", commit().map_or(String::new(), |c| format!(" ({c})")));
    let out = env::var("OUT_DIR").unwrap();
    let mut files: Vec<_> = fs::read_dir("data/mibs").unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    let mut blob = Vec::new();
    let mut index = Vec::new();
    for f in files {
        let text = fs::read(&f).unwrap();
        let first = text.split(|b| *b == b'\n').next().unwrap();
        let name = String::from_utf8(first.to_vec()).unwrap();
        let name = name.strip_prefix("M\t").expect("mib file without M line").to_string();
        let id = String::from_utf8_lossy(&text)
            .lines()
            .find_map(|l| l.strip_prefix("I\t").map(str::to_string));
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&text).unwrap();
        let packed = enc.finish().unwrap();
        index.push((name, id, blob.len(), packed.len()));
        blob.extend(packed);
    }
    index.sort();
    let mut src = String::from("pub static INDEX: &[(&str, Option<&str>, usize, usize)] = &[\n");
    for (n, id, o, l) in index {
        src.push_str(&format!("({n:?}, {id:?}, {o}, {l}),\n"));
    }
    src.push_str("];\n");
    fs::write(Path::new(&out).join("mibs.bin"), blob).unwrap();
    fs::write(Path::new(&out).join("mibs_index.rs"), src).unwrap();
}
