#[cfg(not(target_os = "android"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    voidvault::run_desktop()
}

#[cfg(target_os = "android")]
fn main() {}
