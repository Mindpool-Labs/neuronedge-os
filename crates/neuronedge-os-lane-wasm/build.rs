//! Record the exact Cargo target, including ABI.
fn main() {
    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=LANE_TARGET={target}");
    }
}
