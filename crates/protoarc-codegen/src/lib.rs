// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-codegen` — Descriptor-driven ProtoArc compiler and build helper.
//!
//! Takes a Protobuf `FileDescriptorSet` (proto2, proto3, or Edition 2023) and generates
//! specialized Flat (`PFD1`), Persistent (copy-on-write), and structurally shared Radix-16
//! Merkle wrappers alongside `buffa-build` generated structs. Enable the `build` feature for
//! [`Build`], a one-call `build.rs` helper bundling vendored `protoc`, `buffa-build`, built-in
//! `protoarc/*.proto` includes, and optional `source_code_info` descriptor sets.
//!
//! Zero proc-macros, zero `prost`, and zero runtime reflection in generated code.

#![forbid(unsafe_code)]

#[cfg(feature = "build")]
pub mod build_helper;
pub mod flat;
pub mod ir;
pub mod merkle;
pub mod persistent;

#[cfg(feature = "build")]
pub use build_helper::{Build, BuildOutput};

use std::fs;
use std::path::{Path, PathBuf};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use thiserror::Error;

use crate::flat::emit_compiled_flat;
use crate::ir::SchemaIr;
use crate::merkle::emit_compiled_merkle_with_options;
use crate::persistent::emit_compiled_persistent;

/// Errors returned during descriptor loading or Rust code generation.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CodegenError {
    #[error("neither descriptor_set path nor descriptor_set_bytes configured")]
    MissingDescriptorSet,
    #[error("failed to read descriptor set `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to decode FileDescriptorSet: {0}")]
    DecodeDescriptorSet(#[from] buffa::DecodeError),
    #[error("missing referenced protobuf type `{0}` in FileDescriptorSet")]
    MissingType(String),
    #[error("unsupported field `{field}` in `{message}`: {detail}")]
    UnsupportedField {
        message: String,
        field: String,
        detail: String,
    },
    #[error("OUT_DIR environment variable is not set and no out_file specified")]
    MissingOutDir,
    #[error("build pipeline failed: {detail}")]
    Build { detail: String },
}

/// Codegen configuration for `protoarc-codegen`.
#[derive(Debug, Clone)]
pub struct Config {
    descriptor_set_path: Option<PathBuf>,
    descriptor_set_bytes: Option<Vec<u8>>,
    packages: Vec<String>,
    messages: Vec<String>,
    module_root: String,
    use_bytes_type: bool,
    out_file: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    pub fn new() -> Self {
        Self {
            descriptor_set_path: None,
            descriptor_set_bytes: None,
            packages: Vec::new(),
            messages: Vec::new(),
            module_root: String::new(),
            use_bytes_type: false,
            out_file: None,
        }
    }

    pub fn descriptor_set(mut self, path: impl AsRef<Path>) -> Self {
        self.descriptor_set_path = Some(path.as_ref().to_path_buf());
        self
    }

    pub fn descriptor_set_bytes(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.descriptor_set_bytes = Some(bytes.into());
        self
    }

    pub fn packages<I, S>(mut self, pkgs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.packages = pkgs.into_iter().map(Into::into).collect();
        self
    }

    pub fn messages<I, S>(mut self, msgs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.messages = msgs.into_iter().map(Into::into).collect();
        self
    }

    pub fn module_root(mut self, root: impl Into<String>) -> Self {
        self.module_root = root.into();
        self
    }

    pub fn use_bytes_type(mut self, enabled: bool) -> Self {
        self.use_bytes_type = enabled;
        self
    }

    pub fn out_file(mut self, path: impl AsRef<Path>) -> Self {
        self.out_file = Some(path.as_ref().to_path_buf());
        self
    }

    fn load_fds_bytes(&self) -> Result<Vec<u8>, CodegenError> {
        match (&self.descriptor_set_bytes, &self.descriptor_set_path) {
            (Some(b), _) => Ok(b.clone()),
            (None, Some(path)) => fs::read(path).map_err(|source| CodegenError::Io {
                path: path.clone(),
                source,
            }),
            (None, None) => Err(CodegenError::MissingDescriptorSet),
        }
    }

    /// Parse the configured `FileDescriptorSet` into a `SchemaIr`.
    pub fn extract_ir(&self) -> Result<SchemaIr, CodegenError> {
        let bytes = self.load_fds_bytes()?;
        let fds = FileDescriptorSet::decode_from_slice(&bytes)?;
        SchemaIr::from_descriptor_set(&fds, &self.packages, &self.messages, &self.module_root)
    }

    /// Generate Rust source implementing `ProtoArc[compiled, flat]`.
    pub fn generate_flat(&self) -> Result<String, CodegenError> {
        let ir = self.extract_ir()?;
        Ok(emit_compiled_flat(&ir, self.use_bytes_type))
    }

    /// Generate Rust source implementing `ProtoArc[compiled, persistent]` (unhashed COW).
    pub fn generate_persistent(&self) -> Result<String, CodegenError> {
        let ir = self.extract_ir()?;
        Ok(emit_compiled_persistent(&ir, self.use_bytes_type))
    }

    /// Generate Rust source implementing `ProtoArc[compiled, merkle]` (PARC3 `CommittedProtoArc`).
    pub fn generate_merkle(&self) -> Result<String, CodegenError> {
        let bytes = self.load_fds_bytes()?;
        let fds = FileDescriptorSet::decode_from_slice(&bytes)?;
        let ir =
            SchemaIr::from_descriptor_set(&fds, &self.packages, &self.messages, &self.module_root)?;
        Ok(emit_compiled_merkle_with_options(
            &ir,
            &bytes,
            self.use_bytes_type,
        ))
    }

    /// Generate ALL three compiled tiers (`Flat` + `Persistent` + `Merkle`) into one source file.
    pub fn generate_all(&self) -> Result<String, CodegenError> {
        let bytes = self.load_fds_bytes()?;
        let fds = FileDescriptorSet::decode_from_slice(&bytes)?;
        let ir =
            SchemaIr::from_descriptor_set(&fds, &self.packages, &self.messages, &self.module_root)?;
        let mut combined = emit_compiled_flat(&ir, self.use_bytes_type);
        combined.push('\n');
        combined.push_str(&emit_compiled_persistent(&ir, self.use_bytes_type));
        combined.push('\n');
        combined.push_str(&emit_compiled_merkle_with_options(
            &ir,
            &bytes,
            self.use_bytes_type,
        ));
        Ok(combined)
    }

    /// Generate and write `CompiledFlat` to `out_file` (or `$OUT_DIR/protoarc_compiled_flat.rs`).
    pub fn compile_flat(&self) -> Result<PathBuf, CodegenError> {
        self.write_source(self.generate_flat()?, "protoarc_compiled_flat.rs")
    }

    /// Generate and write all 3 tiers (`Flat` + `Persistent` + `Merkle`) to `out_file`.
    pub fn compile_all(&self) -> Result<PathBuf, CodegenError> {
        self.write_source(self.generate_all()?, "protoarc_compiled_all.rs")
    }

    fn write_source(&self, src: String, default_name: &str) -> Result<PathBuf, CodegenError> {
        let out_path = match &self.out_file {
            Some(p) => p.clone(),
            None => {
                let out_dir = std::env::var_os("OUT_DIR").ok_or(CodegenError::MissingOutDir)?;
                PathBuf::from(out_dir).join(default_name)
            }
        };
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent).map_err(|source| CodegenError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(&out_path, src).map_err(|source| CodegenError::Io {
            path: out_path.clone(),
            source,
        })?;
        Ok(out_path)
    }
}
