fn main() {
    // Keep syn 2's `extra-traits` feature unified for azure_core_macros 1.0.0 without linking syn into the binary.
    let _ = std::any::type_name::<syn::Expr>();
    println!("cargo::rerun-if-changed=build.rs");
}
