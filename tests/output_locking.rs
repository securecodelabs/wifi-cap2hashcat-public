mod common;
#[path = "../src/output_lock.rs"]
mod output_lock;
#[path = "support/output_owner.rs"]
mod owner;

use std::{fs, path::Path, process::Command};

#[test]
fn lock_owner_process() {
    owner::hold_in_child();
}

#[test]
fn overlapping_converters_preserve_both_files_and_recover_after_owner_death() {
    let root = tempfile::tempdir().unwrap();
    let capture = root.path().join("synthetic.pcap");
    let words = root.path().join("words.txt");
    let manifest = root.path().join("manifest.json");
    fs::write(&capture, common::capture()).unwrap();
    fs::write(&words, b"old hashes").unwrap();
    fs::write(&manifest, b"old report").unwrap();
    let owner = owner::Owner::start(root.path());
    let run = |output: &Path, report: &Path| {
        Command::new(env!("CARGO_BIN_EXE_wifi-cap2hashcat"))
            .arg(&capture)
            .arg("--output")
            .arg(output)
            .arg("--report")
            .arg(report)
            .arg("--overwrite")
            .output()
            .unwrap()
    };
    let other_words = root.path().join("aaa.txt");
    let other_report = root.path().join("other.json");
    fs::create_dir(root.path().join("nested")).unwrap();
    let alias = root.path().join("nested/../words.txt");
    for (output, report) in [
        (&words, &manifest),
        (&words, &other_report),
        (&other_words, &manifest),
        (&manifest, &words),
        (&alias, &other_report),
    ] {
        let result = run(output, report);
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("Output is busy"),
            "{result:?}"
        );
        assert_eq!(fs::read(&words).unwrap(), b"old hashes");
        assert_eq!(fs::read(&manifest).unwrap(), b"old report");
        assert!(!other_words.exists() && !other_report.exists());
    }
    #[cfg(windows)]
    {
        let result = run(&root.path().join("WORDS.TXT"), &other_report);
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("Output is busy"));
        assert!(!other_report.exists());
    }
    let independent = run(&other_words, &other_report);
    assert!(independent.status.success(), "{independent:?}");
    assert_eq!(fs::read(&words).unwrap(), b"old hashes");
    assert_eq!(fs::read(&manifest).unwrap(), b"old report");
    drop(owner);
    let result = run(&words, &manifest);
    assert!(result.status.success(), "{result:?}");
    assert!(fs::read_to_string(&words).unwrap().starts_with("WPA*02*"));
    let report: serde_json::Value = serde_json::from_slice(&fs::read(manifest).unwrap()).unwrap();
    assert_eq!(report["exports"].as_array().unwrap().len(), 1);
}

#[test]
fn failed_partial_acquisition_releases_earlier_locks() {
    owner::partial_failure_releases_ownership();
}

#[test]
fn outputs_cannot_replace_their_lock_namespace() {
    owner::reserved_namespace_cannot_be_an_output();
}
