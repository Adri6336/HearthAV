// SPDX-License-Identifier: GPL-2.0-only
use std::{env, path::PathBuf, process::Command};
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
    let clang = env::var("CLANG").unwrap_or_else(|_| {
        if Command::new("clang").arg("--version").output().is_ok() {
            "clang".into()
        } else {
            "clang-14".into()
        }
    });
    let include = env::var("DEP_BPF_INCLUDE").unwrap();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("plane.o");
    let mut cmd = Command::new(clang);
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
        .expect("CLANG with BPF support");
    assert!(status.success(), "could not compile HearthAV CO-RE plane");
}
