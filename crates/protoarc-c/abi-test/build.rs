//! Compiles `c/a3_fork.c`, `c/collections.c` and `c/plain_hash.c` as strict C11 against
//! `../include/protoarc_c.h` only.

fn main() {
    println!("cargo:rerun-if-changed=c/a3_fork.c");
    println!("cargo:rerun-if-changed=c/collections.c");
    println!("cargo:rerun-if-changed=c/plain_hash.c");
    println!("cargo:rerun-if-changed=../include/protoarc_c.h");
    cc::Build::new()
        .file("c/a3_fork.c")
        .file("c/collections.c")
        .file("c/plain_hash.c")
        .include("../include")
        .std("c11")
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Werror")
        .flag("-pedantic")
        .compile("protoarc_c_a3");
}
