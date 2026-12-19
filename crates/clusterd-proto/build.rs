//! Generates the Rust types for `proto/*.proto`.
//!
//! The files are compiled by `protox`, a Protocol Buffers compiler written
//! in Rust, rather than by `protoc`: building clusterd then needs nothing
//! installed beyond a Rust toolchain and a C compiler, on any machine.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let files = ["proto/wire.proto", "proto/local.proto"];
    for file in files {
        println!("cargo:rerun-if-changed={file}");
    }
    let descriptors = protox::compile(files, ["proto"])?;
    prost_build::Config::new().compile_fds(descriptors)?;
    Ok(())
}
