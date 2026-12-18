fn main() {
    // Compile the native Slint UI. No WebView, no JS runtime.
    slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");

    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let asm_x86_64 = target_arch == "x86_64" && (target_os == "linux" || target_os == "android");

    if asm_x86_64 {
        // Hand-written x86-64 guard routines: secure wipe, cache-line flush,
        // constant-time compare, secure copy and CPU fences.
        cc::Build::new()
            .file("native/asmguard_x86_64.S")
            .flag_if_supported("-Wa,--noexecstack")
            .compile("asmguard_x86_64");
        println!("cargo:rerun-if-changed=native/asmguard.h");
        println!("cargo:rerun-if-changed=native/asmguard_x86_64.S");
    }

    // Low-level memory guard: C for mlock/VirtualLock, C++ for the
    // compiler-barrier wipe. They are linked into the same binary.
    cc::Build::new()
        .file("native/memguard.c")
        .include("native")
        .flag_if_supported("-std=c11")
        .flag_if_supported("-fstack-protector-strong")
        .warnings(true)
        .compile("memguard_c");

    let mut memguard_cpp = cc::Build::new();
    memguard_cpp
        .cpp(true)
        .file("native/memguard.cpp")
        .include("native")
        .flag_if_supported("-std=c++17")
        .flag_if_supported("-fstack-protector-strong")
        .warnings(true);
    if asm_x86_64 {
        memguard_cpp.define("VOIDVAULT_ASM_X86_64", None);
    }
    memguard_cpp.compile("memguard_cpp");

    println!("cargo:rerun-if-changed=ui/app.slint");
    println!("cargo:rerun-if-changed=ui/fonts");
    println!("cargo:rerun-if-changed=native/memguard.h");
    println!("cargo:rerun-if-changed=native/memguard.c");
    println!("cargo:rerun-if-changed=native/memguard.cpp");
}
