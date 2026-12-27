fn main() {
    // MSVC otherwise discards the unreferenced libFuzzer main object while
    // deciding the executable entry point. cargo-fuzz supplies this on its
    // supported configurations; preserve it for local Windows smoke runs too.
    if std::env::var("TARGET").is_ok_and(|target| target.ends_with("windows-msvc")) {
        println!("cargo:rustc-link-arg=/INCLUDE:main");
        println!("cargo:rustc-link-arg=/SUBSYSTEM:CONSOLE");
    }
}
