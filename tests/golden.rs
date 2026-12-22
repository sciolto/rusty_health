//! Compares with the recorded output of the original plugin.
//! `tests/compare.py --golden` makes the files in tests/golden.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const NOW: i64 = 2_000_000_000;
const STEP: i64 = 300;

/// Splits like a posix shell, only with single quotes.
fn words(line: &str) -> Vec<String> {
    let (mut l, mut cur, mut quoted) = (vec![], None::<String>, false);
    for c in line.chars() {
        match c {
            '\'' => {
                quoted = !quoted;
                cur.get_or_insert_with(String::new);
            }
            c if c.is_whitespace() && !quoted => l.extend(cur.take()),
            c => cur.get_or_insert_with(String::new).push(c),
        }
    }
    l.extend(cur);
    l
}

/// The order of some lists is random in the original.
fn loose(s: &str) -> Vec<String> {
    let mut s = s.to_string();
    for sep in ["\n", " | ", " - ", "(", ")", ": "] {
        s = s.replace(sep, ", ");
    }
    let s = s.replace(" '", ", '");
    let mut l: Vec<String> = s.split(", ").map(|x| x.trim_matches([' ', ',']).to_string()).filter(|x| !x.is_empty()).collect();
    l.sort();
    l
}

fn run(case: &serde_json::Value, golden: &Path, dir: &Path) -> Result<(), String> {
    let line = case["case"].as_str().unwrap();
    let mut args = words(line);
    let first = args.remove(0);
    let (name, times) = match first.rsplit_once('x').and_then(|(n, t)| Some((n, t.parse::<usize>().ok()?))) {
        Some((n, t)) => (n.to_string(), t),
        None => (first, 1),
    };
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    for n in 0..times {
        let mut c = Command::new(env!("CARGO_BIN_EXE_check_nwc_health"));
        c.args(&args).arg("--statefilesdir").arg(dir.join("state")).current_dir(dir);
        c.env("FAKE_NOW", (NOW + n as i64 * STEP).to_string()).env("TZ", "UTC").env("LC_ALL", "C");
        if name != "none" {
            let walk = (1..=n + 1).rev().map(|i| golden.join(format!("{name}.{i}.walk"))).find(|p| p.exists());
            std::fs::copy(walk.expect("walk exists"), dir.join("walk")).unwrap();
            c.args(["--snmpwalk", "walk"]);
        }
        let r = c.output().unwrap();
        // like in cases.json: every byte is a character
        let out: String = r.stdout.iter().map(|b| *b as char).collect();
        let (want, rc) = (case["expect"][n][0].as_str().unwrap(), case["expect"][n][1].as_i64().unwrap());
        let same = if case["order"] == true { out == want } else { loose(&out) == loose(want) };
        if !same || r.status.code() != Some(rc as i32) {
            let (a, b) = (loose(want), loose(&out));
            let only = |a: &[String], b: &[String]| a.iter().filter(|x| !b.contains(x)).cloned().collect::<Vec<_>>();
            return Err(format!(
                "{line} (run {})\n  want {rc}: {want}\n  got {:?}: {out}\n  missing: {:?}\n  too much: {:?}",
                n + 1,
                r.status.code(),
                only(&a, &b),
                only(&b, &a)
            ));
        }
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[test]
fn same_output_as_the_original() {
    let golden = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(golden.join("cases.json")).unwrap()).unwrap();
    assert!(cases.len() > 100);
    let (next, failed) = (AtomicUsize::new(0), Mutex::new(vec![]));
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                let Some(case) = cases.get(n) else { break };
                if let Err(e) = run(case, &golden, &tmp.join(format!("golden-{n}"))) {
                    failed.lock().unwrap().push(e);
                }
            });
        }
    });
    let f = failed.into_inner().unwrap();
    assert!(f.is_empty(), "{} of {} cases differ:\n{}", f.len(), cases.len(), f.join("\n"));
}
