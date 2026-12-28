// SPDX-License-Identifier: GPL-2.0-only
use std::{env, path::PathBuf, process::Command};

const CLANG_CANDIDATES: &[&str] = &[
    "clang",
    "clang-20",
    "clang-19",
    "clang-18",
    "clang-17",
    "clang-16",
    "clang-15",
    "clang-14",
];

fn discover_clang() -> (String, String) {
    if let Ok(explicit) = env::var("CLANG") {
        let ver = Command::new(&explicit)
            .arg("--version")
            .output()
            .ok()
            .and_then(|o| o.status.success().then(|| o.stdout))
            .map(|b| String::from_utf8_lossy(&b).lines().next().unwrap_or("unknown").to_string())
            .unwrap_or_else(|| "unavailable".to_string());
        return (explicit, ver);
    }
    for cand in CLANG_CANDIDATES {
        if let Ok(out) = Command::new(cand).arg("--version").output() {
            if out.status.success() {
                let ver = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or("unknown")
                    .to_string();
                return ((*cand).to_string(), ver);
            }
        }
    }
    panic!(
        "hearth-bpf: no clang compiler found (probed: {}); install clang (14+) or set CLANG=/usr/bin/clang-<ver>",
        CLANG_CANDIDATES.join(", ")
    );
}

fn main() {
    if env::var_os("CARGO_FEATURE_LIVE").is_none() {
        return;
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let (bpf_arch, multiarch) = match arch.as_str() {
        "x86_64" => ("__TARGET_ARCH_x86", "/usr/include/x86_64-linux-gnu"),
        "aarch64" => ("__TARGET_ARCH_arm64", "/usr/include/aarch64-linux-gnu"),
        other => panic!("unsupported target architecture for HearthAV BPF: {other}"),
    };
    assert_eq!(env::var("CARGO_CFG_TARGET_OS").unwrap(), "linux");
    for source in [
        "../../bpf",
        "../../../confinement/sensor/event.h",
        "../../../confinement/sensor/policy.h",
        "../../../confinement/lsm/gate.h",
        "../../../confinement/lsm/policy.h",
    ] {
        println!("cargo:rerun-if-changed={source}");
    }
    println!("cargo:rerun-if-env-changed=CLANG");
    let (clang, clang_ver) = discover_clang();
    let include = env::var("DEP_BPF_INCLUDE").unwrap();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("plane.o");
    let mut cmd = Command::new(&clang);
    cmd.current_dir("../../bpf")
        .args([
            "-target",
            "bpf",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wframe-larger-than=512",
            "-fdebug-compilation-dir=/src/hearthav/core/bpf",
        ])
        .arg(format!("-D{bpf_arch}"))
        .arg(format!("-fdebug-prefix-map={include}=/src/libbpf"))
        .arg(format!("-I{include}"));
    if std::path::Path::new(multiarch).is_dir() {
        cmd.arg(format!("-I{multiarch}"));
    }
    let status = cmd
        .args(["-c", "plane.bpf.c", "-o"])
        .arg(out)
        .status()
        .unwrap_or_else(|err| {
            panic!("hearth-bpf: failed to execute clang={clang} ({clang_ver}): {err}")
        });
    if !status.success() {
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        eprintln!("hearth-bpf: clang={clang} ({clang_ver}) failed compiling plane.bpf.c (exit={code})");
        panic!("could not compile HearthAV CO-RE plane with clang={clang} ({clang_ver})");
    }
}
