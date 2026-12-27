fn main() {
    // Regenerate native resources when only the icon artwork changes.
    println!("cargo:rerun-if-changed=icons");
    tauri_build::build();
}
