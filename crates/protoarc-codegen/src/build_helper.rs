// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One-step `build.rs` helper combining vendored `protoc`, `buffa-build`, ProtoArc's built-in
//! `protoarc/*.proto` schemas (`arc.proto`, `arcstar.proto`, `arcstar_dissect.proto`,
//! `path.proto`, `proof.proto`, `mask_algebra.proto`, `derived_index.proto`), and
//! `protoarc-codegen`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{CodegenError, Config};

const BUILTIN_PROTOS: &[&str] = &[
    "protoarc/arc.proto",
    "protoarc/arcstar.proto",
    "protoarc/arcstar_dissect.proto",
    "protoarc/arcstar_lowering.proto",
    "protoarc/derived_index.proto",
    "protoarc/mask_algebra.proto",
    "protoarc/path.proto",
    "protoarc/proof.proto",
];

/// Paths produced by [`Build::compile_all`], [`Build::compile_flat`], or
/// [`Build::compile_buffa_only`].
#[derive(Debug, Clone)]
pub struct BuildOutput {
    /// Compiled `FileDescriptorSet` written inside `OUT_DIR` (ready for `include_bytes!`).
    pub descriptor_set_path: PathBuf,
    /// Generated ProtoArc Rust source path, if ProtoArc codegen was requested.
    pub generated_source: Option<PathBuf>,
}

/// High-level `build.rs` builder that compiles `.proto` files with vendored `protoc`, generates
/// Buffa message structs, and emits compiled ProtoArc Flat/Persistent/Merkle wrappers in one call.
#[derive(Debug, Clone)]
pub struct Build {
    protos: Vec<PathBuf>,
    includes: Vec<PathBuf>,
    packages: Vec<String>,
    messages: Vec<String>,
    module_root: String,
    descriptor_set_name: String,
    buffa_include_file: String,
    use_bytes_type: bool,
    preserve_unknown_fields: bool,
    generate_views: bool,
    include_builtin_protos: bool,
    include_source_info: bool,
    emit_rerun_if_changed: bool,
    out_file: Option<PathBuf>,
}

impl Default for Build {
    fn default() -> Self {
        Self::new()
    }
}

impl Build {
    /// Create a new `build.rs` compiler pipeline with ProtoArc's built-in schemas enabled.
    pub fn new() -> Self {
        Self {
            protos: Vec::new(),
            includes: Vec::new(),
            packages: Vec::new(),
            messages: Vec::new(),
            module_root: String::from("generated"),
            descriptor_set_name: String::from("protoarc.fds"),
            buffa_include_file: String::from("buffa_mod.rs"),
            use_bytes_type: false,
            preserve_unknown_fields: true,
            generate_views: false,
            include_builtin_protos: true,
            include_source_info: false,
            emit_rerun_if_changed: true,
            out_file: None,
        }
    }

    /// Add `.proto` source paths (relative to one of the configured `includes` directories).
    pub fn protos<I, P>(mut self, files: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        self.protos
            .extend(files.into_iter().map(|p| p.as_ref().to_path_buf()));
        self
    }

    /// Add `-I` / `--proto_path` include directories (relative paths resolve against
    /// `CARGO_MANIFEST_DIR`).
    pub fn includes<I, P>(mut self, dirs: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        self.includes
            .extend(dirs.into_iter().map(|p| p.as_ref().to_path_buf()));
        self
    }

    /// Restrict `protoarc-codegen` output to messages in these Protobuf packages.
    pub fn packages<I, S>(mut self, pkgs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.packages = pkgs.into_iter().map(Into::into).collect();
        self
    }

    /// Restrict `protoarc-codegen` output to specific fully-qualified message names.
    pub fn messages<I, S>(mut self, msgs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.messages = msgs.into_iter().map(Into::into).collect();
        self
    }

    /// Rust module path where the crate includes the Buffa-generated module (default: `"generated"`).
    pub fn module_root(mut self, root: impl Into<String>) -> Self {
        self.module_root = root.into();
        self
    }

    /// File name for the compiled `FileDescriptorSet` inside `OUT_DIR` (default: `"protoarc.fds"`).
    pub fn descriptor_set_name(mut self, name: impl Into<String>) -> Self {
        self.descriptor_set_name = name.into();
        self
    }

    /// File name for Buffa's generated include module inside `OUT_DIR` (default: `"buffa_mod.rs"`).
    pub fn buffa_include_file(mut self, name: impl Into<String>) -> Self {
        self.buffa_include_file = name.into();
        self
    }

    /// Use `bytes::Bytes` instead of `Vec<u8>` for `bytes` fields in generated code.
    pub fn use_bytes_type(mut self, enabled: bool) -> Self {
        self.use_bytes_type = enabled;
        self
    }

    /// Preserve unknown fields in generated Buffa structs (default: `true`).
    pub fn preserve_unknown_fields(mut self, enabled: bool) -> Self {
        self.preserve_unknown_fields = enabled;
        self
    }

    /// Generate Buffa zero-copy `MessageView` types alongside owned structs (default: `false`).
    pub fn generate_views(mut self, enabled: bool) -> Self {
        self.generate_views = enabled;
        self
    }

    /// Automatically add ProtoArc's bundled `proto/protoarc/*.proto` directory to `protoc`
    /// includes (default: `true`).
    pub fn include_builtin_protos(mut self, enabled: bool) -> Self {
        self.include_builtin_protos = enabled;
        self
    }

    /// Emit `cargo:rerun-if-changed=...` lines (default: `true`).
    pub fn emit_rerun_if_changed(mut self, enabled: bool) -> Self {
        self.emit_rerun_if_changed = enabled;
        self
    }

    /// Explicit output file path for `protoarc-codegen` output (defaults to
    /// `$OUT_DIR/protoarc_compiled_all.rs` or `$OUT_DIR/protoarc_compiled_flat.rs`).
    pub fn out_file(mut self, path: impl AsRef<Path>) -> Self {
        self.out_file = Some(path.as_ref().to_path_buf());
        self
    }

    /// Return the directory containing ProtoArc's bundled `protoarc/*.proto` files.
    pub fn builtin_proto_include_dir() -> PathBuf {
        let codegen_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let local = codegen_manifest.join("proto");
        if local.join("protoarc/arc.proto").exists() {
            local
        } else {
            codegen_manifest.join("../../proto")
        }
    }

    /// Pass `--include_source_info` to `protoc` so `.proto` comments are preserved in the
    /// compiled `FileDescriptorSet` (useful for JSON Schema descriptions and MCP tool docs).
    pub fn include_source_info(mut self, enable: bool) -> Self {
        self.include_source_info = enable;
        self
    }

    fn run_protoc(&self) -> Result<(PathBuf, Vec<PathBuf>), CodegenError> {
        let out_dir =
            PathBuf::from(std::env::var_os("OUT_DIR").ok_or(CodegenError::MissingOutDir)?);
        let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));

        let mut include_dirs: Vec<PathBuf> = self
            .includes
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    manifest_dir.join(p)
                }
            })
            .collect();

        let builtin_dir = Self::builtin_proto_include_dir();
        if self.include_builtin_protos && builtin_dir.exists() {
            include_dirs.push(builtin_dir.clone());
        }

        let vendored_inc =
            protoc_bin_vendored::include_path().map_err(|e| CodegenError::Build {
                detail: format!("vendored protoc include path unavailable: {e}"),
            })?;
        include_dirs.push(vendored_inc);

        if self.emit_rerun_if_changed {
            println!("cargo:rerun-if-changed=build.rs");
            for proto in &self.protos {
                for dir in &include_dirs {
                    let candidate = dir.join(proto);
                    if candidate.exists() {
                        println!("cargo:rerun-if-changed={}", candidate.display());
                        break;
                    }
                }
            }
            if self.include_builtin_protos {
                for rel in BUILTIN_PROTOS {
                    let path = builtin_dir.join(rel);
                    if path.exists() {
                        println!("cargo:rerun-if-changed={}", path.display());
                    }
                }
            }
        }

        fs::create_dir_all(&out_dir).map_err(|source| CodegenError::Io {
            path: out_dir.clone(),
            source,
        })?;
        let fds_path = out_dir.join(&self.descriptor_set_name);

        let protoc = protoc_bin_vendored::protoc_bin_path().map_err(|e| CodegenError::Build {
            detail: format!("vendored protoc unavailable: {e}"),
        })?;
        let mut cmd = Command::new(&protoc);
        cmd.arg("--include_imports");
        if self.include_source_info {
            cmd.arg("--include_source_info");
        }
        for dir in &include_dirs {
            cmd.arg(format!("--proto_path={}", dir.display()));
        }
        cmd.arg(format!("--descriptor_set_out={}", fds_path.display()));
        for proto in &self.protos {
            cmd.arg(proto);
        }
        let output = cmd.output().map_err(|source| CodegenError::Io {
            path: protoc.clone(),
            source,
        })?;
        if !output.status.success() {
            return Err(CodegenError::Build {
                detail: format!(
                    "protoc failed ({}):\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                ),
            });
        }
        Ok((fds_path, include_dirs))
    }

    fn run_protoc_and_buffa(&self) -> Result<PathBuf, CodegenError> {
        let (fds_path, include_dirs) = self.run_protoc()?;

        let inc_refs: Vec<&Path> = include_dirs.iter().map(PathBuf::as_path).collect();
        let file_refs: Vec<&Path> = self.protos.iter().map(PathBuf::as_path).collect();
        let mut buffa = buffa_build::Config::new()
            .descriptor_set(&fds_path)
            .files(&file_refs)
            .includes(&inc_refs)
            .include_file(&self.buffa_include_file)
            .generate_views(self.generate_views)
            .preserve_unknown_fields(self.preserve_unknown_fields);
        if self.use_bytes_type {
            buffa = buffa.use_bytes_type();
        }
        buffa.compile().map_err(|e| CodegenError::Build {
            detail: format!("buffa-build compile failed: {e}"),
        })?;

        Ok(fds_path)
    }

    fn codegen_config(&self, fds_path: &Path) -> Config {
        let mut cfg = Config::new()
            .descriptor_set(fds_path)
            .packages(self.packages.iter().cloned())
            .messages(self.messages.iter().cloned())
            .module_root(self.module_root.clone())
            .use_bytes_type(self.use_bytes_type);
        if let Some(out) = &self.out_file {
            cfg = cfg.out_file(out);
        }
        cfg
    }

    /// Compile `.proto` files to a `FileDescriptorSet` only (skipping Buffa and ProtoArc codegen).
    pub fn compile_descriptor_set(&self) -> Result<BuildOutput, CodegenError> {
        let (descriptor_set_path, _) = self.run_protoc()?;
        Ok(BuildOutput {
            descriptor_set_path,
            generated_source: None,
        })
    }

    /// Compile `.proto` files to a `FileDescriptorSet` and Buffa Rust structs only (no
    /// `protoarc-codegen` wrapper file).
    pub fn compile_buffa_only(&self) -> Result<BuildOutput, CodegenError> {
        let descriptor_set_path = self.run_protoc_and_buffa()?;
        Ok(BuildOutput {
            descriptor_set_path,
            generated_source: None,
        })
    }

    /// Compile `.proto` files to a `FileDescriptorSet`, Buffa structs, and `CompiledFlat`.
    pub fn compile_flat(&self) -> Result<BuildOutput, CodegenError> {
        let descriptor_set_path = self.run_protoc_and_buffa()?;
        let src = self.codegen_config(&descriptor_set_path).compile_flat()?;
        Ok(BuildOutput {
            descriptor_set_path,
            generated_source: Some(src),
        })
    }

    /// Compile `.proto` files to a `FileDescriptorSet`, Buffa structs, and all three ProtoArc
    /// tiers (`Flat` + `Persistent` + `Merkle`).
    pub fn compile_all(&self) -> Result<BuildOutput, CodegenError> {
        let descriptor_set_path = self.run_protoc_and_buffa()?;
        let src = self.codegen_config(&descriptor_set_path).compile_all()?;
        Ok(BuildOutput {
            descriptor_set_path,
            generated_source: Some(src),
        })
    }
}
