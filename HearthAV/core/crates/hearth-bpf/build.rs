// SPDX-License-Identifier: GPL-2.0-only
use std::{env, path::PathBuf, process::Command};
fn main() {
    if env::var_os("CARGO_FEATURE_LIVE").is_none() {
        return;
    }
    assert_eq!(env::var("CARGO_CFG_TARGET_ARCH").unwrap(), "x86_64");
    assert_eq!(env::var("CARGO_CFG_TARGET_OS").unwrap(), "linux");
    for source in [
        "../../bpf",
        "../../../sensor/event.h",
        "../../../sensor/policy.h",
        "../../../lsm/gate.h",
        "../../../lsm/policy.h",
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
    let status = Command::new(clang)
        .current_dir("../../bpf")
        .args([
            "-target",
            "bpf",
            "-O2",
            "-g",
            "-D__TARGET_ARCH_x86",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wframe-larger-than=512",
            "-fdebug-compilation-dir=/src/hearthav/core/bpf",
            "-I/usr/include/x86_64-linux-gnu",
        ])
        .arg(format!("-fdebug-prefix-map={include}=/src/libbpf"))
        .arg(format!("-I{include}"))
        .args(["-c", "plane.bpf.c", "-o"])
        .arg(out)
        .status()
        .expect("CLANG with BPF support");
    assert!(status.success(), "could not compile HearthAV CO-RE plane");
}
