use std::path::PathBuf;

use color_eyre::eyre::{Result, WrapErr};

fn main() -> Result<()> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    println!("cargo:rerun-if-changed=build.rs");

    for depth in semaphore_rs_depth_config::get_supported_depths() {
        for (directory, filename, variable) in [
            ("assets", "semaphore.arkzkey", "BUILD_RS_ARKZKEY_FILE"),
            ("graphs", "graph.bin", "BUILD_RS_GRAPH_FILE"),
        ] {
            let path = manifest_dir
                .join(directory)
                .join(depth.to_string())
                .join(filename);
            // Never fall back to a network download if a packaged artifact is missing.
            let path = path.canonicalize().wrap_err_with(|| {
                format!(
                    "Missing vendored Semaphore depth-{depth} artifact: {}",
                    path.display()
                )
            })?;
            println!("cargo:rerun-if-changed={}", path.display());
            println!("cargo:rustc-env={variable}_{depth}={}", path.display());
        }
    }

    #[cfg(any(feature = "embed-provekit-prover", feature = "embed-provekit-verifier"))]
    provekit::build(&manifest_dir)?;

    Ok(())
}

/// Compiles the Noir circuit with the pinned nargo and writes its ProveKit prover and verifier to
/// `OUT_DIR`, so every builder embeds keys derived from the checked-in circuit source.
#[cfg(any(feature = "embed-provekit-prover", feature = "embed-provekit-verifier"))]
mod provekit {
    use std::{
        env, fs,
        path::{Path, PathBuf},
        process::Command,
    };

    use color_eyre::eyre::{bail, eyre, Result, WrapErr};
    use provekit_common::{NoirProofScheme, Prover, Verifier};
    use provekit_r1cs_compiler::NoirProofSchemeBuilder as _;

    /// ProveKit 1.0.3 needs exactly this toolchain, and `Nargo.toml` cannot pin a pre-release.
    const NARGO_VERSION: &str = "1.0.0-beta.26";
    /// The reviewed commit of the `poseidon` v0.4.0 tag in `Nargo.toml`. Nargo resolves git
    /// dependencies by tag only and reuses its cache without checking the revision.
    const POSEIDON_COMMIT: &str = "e105cdd5c79c222860d53c5dfdb8fa8012b291c0";

    pub(super) fn build(manifest_dir: &Path) -> Result<()> {
        let out_dir = PathBuf::from(env::var("OUT_DIR")?);
        let circuit_dir = manifest_dir.join("noir/semaphore");
        println!(
            "cargo:rerun-if-changed={}",
            circuit_dir.join("Nargo.toml").display()
        );
        println!(
            "cargo:rerun-if-changed={}",
            circuit_dir.join("src").display()
        );

        // docs.rs has no nargo and no network; the documentation does not need the keys.
        if env::var_os("DOCS_RS").is_some() {
            fs::write(out_dir.join("semaphore.pkp"), [])?;
            fs::write(out_dir.join("semaphore.pkv"), [])?;
            return Ok(());
        }

        check_nargo_version()?;
        // nargo writes `target/` next to `Nargo.toml`, and a build script must not write to the
        // source tree, so it compiles a copy.
        let build_dir = out_dir.join("noir");
        copy_circuit(&circuit_dir, &build_dir)?;
        let output = Command::new("nargo")
            .arg("compile")
            .current_dir(&build_dir)
            .output()
            .wrap_err("failed to run `nargo compile`")?;
        if !output.status.success() {
            bail!(
                "`nargo compile` failed:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        check_poseidon_commit()?;

        let scheme = NoirProofScheme::from_file(build_dir.join("target/semaphore.json"))
            .map_err(|e| eyre!("ProveKit could not compile the circuit: {e:#}"))?;
        provekit_common::file::write(
            &Prover::from_noir_proof_scheme(scheme.clone()),
            &out_dir.join("semaphore.pkp"),
        )
        .map_err(|e| eyre!("failed to write the prover: {e:#}"))?;
        provekit_common::file::write(
            &Verifier::from_noir_proof_scheme(scheme),
            &out_dir.join("semaphore.pkv"),
        )
        .map_err(|e| eyre!("failed to write the verifier: {e:#}"))?;
        Ok(())
    }

    fn check_nargo_version() -> Result<()> {
        let output = Command::new("nargo").arg("--version").output().wrap_err(
            "`nargo` is required to build the Semaphore circuit. \
             Install it with `noirup --version v1.0.0-beta.26`",
        )?;
        let version = String::from_utf8_lossy(&output.stdout);
        if !version.contains(&format!("nargo version = {NARGO_VERSION}\n")) {
            bail!(
                "nargo {NARGO_VERSION} is required, found:\n{version}\
                 Install it with `noirup --version v{NARGO_VERSION}`"
            );
        }
        Ok(())
    }

    fn copy_circuit(from: &Path, to: &Path) -> Result<()> {
        if to.exists() {
            fs::remove_dir_all(to)?;
        }
        fs::create_dir_all(to.join("src"))?;
        fs::copy(from.join("Nargo.toml"), to.join("Nargo.toml"))?;
        for entry in fs::read_dir(from.join("src"))? {
            let path = entry?.path();
            let name = path
                .file_name()
                .ok_or_else(|| eyre!("unexpected path {}", path.display()))?;
            fs::copy(&path, to.join("src").join(name))?;
        }
        Ok(())
    }

    fn check_poseidon_commit() -> Result<()> {
        let home = env::var_os("HOME").ok_or_else(|| eyre!("HOME is not set"))?;
        let checkout = Path::new(&home).join("nargo/github.com/noir-lang/poseidon/v0.4.0");
        let output = Command::new("git")
            .arg("-C")
            .arg(&checkout)
            .args(["rev-parse", "HEAD"])
            .output()
            .wrap_err("failed to run git")?;
        let resolved = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || resolved.trim() != POSEIDON_COMMIT {
            bail!(
                "poseidon v0.4.0 at {} resolved to {:?}, expected {POSEIDON_COMMIT}. \
                 Delete that directory to fetch the tag again.",
                checkout.display(),
                resolved.trim()
            );
        }
        Ok(())
    }
}
