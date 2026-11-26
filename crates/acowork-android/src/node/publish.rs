//! Publish prepare / build (ADR-055 §6.20) — the Android port of upstream
//! `acowork-node::package::publish`.
//!
//! ADR-AND-003: independent implementation, not a dependency on upstream. What
//! MUST match upstream is the wire shape: the Gateway forwards the node's
//! `result_json` verbatim to the Desktop, which renders `checks` / `warnings` /
//! `errors` / `cleaned` (prepare) and `output_path` / `signed` / `file_size`
//! (build) by name.
//!
//! Signing is not implemented: there is no key material on a phone, and
//! upstream's own behaviour when the key directory is missing is to emit an
//! unsigned package. We report `signed: false` and let the UI say "Unsigned".

use std::io::Write;
use std::path::{Path, PathBuf};

use super::package::{InstalledPackage, PackageInventory};

/// Result of a publish prepare — mirrors upstream `PrepareResult`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PrepareResult {
    /// Individual check results.
    pub checks: Vec<CheckItem>,
    /// Non-blocking findings.
    pub warnings: Vec<String>,
    /// Blocking findings.
    pub errors: Vec<String>,
    /// Whether cleanup changed anything.
    pub cleaned: bool,
}

/// One check row — mirrors upstream `CheckItem`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CheckItem {
    /// Check name (e.g. `manifest.agent_id`).
    pub name: String,
    /// `ok` | `warning` | `error`.
    pub status: String,
    /// Optional detail message.
    pub detail: Option<String>,
}

/// Result of a publish build — mirrors upstream `BuildResult`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BuildResult {
    /// Node-local path of the written `.bot`.
    pub output_path: String,
    /// Always `false` here: no signing key material on the device.
    pub signed: bool,
    /// Written file size in bytes.
    pub file_size: u64,
}

/// Fields the checks need from `manifest.toml`, all optional.
///
/// Deliberately permissive (unlike [`super::package::ManifestSummary`], which is
/// the install gate): prepare is a linter, so a missing or malformed field must
/// become a check row, not a hard error.
#[derive(Debug, Default, serde::Deserialize)]
struct ManifestFields {
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    author: String,
    #[serde(default)]
    runtime_version: String,
    #[serde(default)]
    dev: bool,
}

/// Run the publish checks for one installed instance (upstream `prepare_publish`).
///
/// `instance_id` is the ADR-073 identity, which is what the Gateway routes the
/// command with and what the inventory is keyed by.
pub fn prepare_publish(
    instance_id: &str,
    clean: bool,
    packages: &PackageInventory,
) -> Result<PrepareResult, String> {
    let pkg = lookup(instance_id, packages)?;
    let dir = Path::new(&pkg.install_path);
    if !dir.is_dir() {
        return Err(format!(
            "Agent install path does not exist: {}",
            dir.display()
        ));
    }

    let manifest_path = dir.join("manifest.toml");
    let raw = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let manifest: ManifestFields =
        toml::from_str(&raw).map_err(|e| format!("manifest.toml: {e}"))?;

    let mut result = PrepareResult {
        checks: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
        cleaned: false,
    };

    // ── manifest completeness ──
    required(
        &mut result,
        "manifest.agent_id",
        &manifest.agent_id,
        "agent_id",
    );
    required(
        &mut result,
        "manifest.version",
        &manifest.version,
        "version",
    );
    required(&mut result, "manifest.name", &manifest.name, "name");
    warned(
        &mut result,
        "manifest.description",
        &manifest.description,
        "description",
    );
    warned(&mut result, "manifest.author", &manifest.author, "author");
    warned(
        &mut result,
        "manifest.runtime_version",
        &manifest.runtime_version,
        "runtime_version",
    );

    if is_valid_agent_id(&manifest.agent_id) {
        result.checks.push(ok("manifest.agent_id_format", None));
    } else {
        result.warnings.push(format!(
            "agent_id '{}' does not follow reverse-domain format",
            manifest.agent_id
        ));
        result.checks.push(CheckItem {
            name: "manifest.agent_id_format".into(),
            status: "warning".into(),
            detail: Some(format!(
                "'{}' does not follow reverse-domain format (e.g. com.example.myagent)",
                manifest.agent_id
            )),
        });
    }

    // ── prompts ──
    check_prompts(&mut result, dir);

    // ── skills ──
    result.checks.push(check_skills(dir));

    // ── cleanup ──
    if clean {
        clean_agent_dir(&mut result, dir, &raw, manifest.dev);
    }

    Ok(result)
}

/// Build `{agent_id}-{version}.bot` from an installed instance
/// (upstream `build_package`, minus signing).
pub fn build_package(
    instance_id: &str,
    agent_id: &str,
    output_dir: &Path,
    packages: &PackageInventory,
) -> Result<BuildResult, String> {
    let pkg = lookup(instance_id, packages)?;
    let agent_dir = Path::new(&pkg.install_path);
    if !agent_dir.is_dir() {
        return Err(format!(
            "Agent install path does not exist: {}",
            agent_dir.display()
        ));
    }

    let agent_id = if agent_id.is_empty() {
        pkg.agent_id.as_str()
    } else {
        agent_id
    };
    let output_path = output_dir.join(format!("{agent_id}-{}.bot", pkg.version));
    std::fs::create_dir_all(output_dir)
        .map_err(|e| format!("mkdir {}: {e}", output_dir.display()))?;
    zip_dir(agent_dir, &output_path)?;

    let file_size = std::fs::metadata(&output_path)
        .map(|m| m.len())
        .unwrap_or(0);
    Ok(BuildResult {
        output_path: output_path.to_string_lossy().replace('\\', "/"),
        signed: false,
        file_size,
    })
}

/// Default `.bot` output directory for a build: the node's own packages dir.
pub fn default_output_dir(home: &Path) -> PathBuf {
    PackageInventory::packages_dir(home)
}

fn lookup<'a>(
    instance_id: &str,
    packages: &'a PackageInventory,
) -> Result<&'a InstalledPackage, String> {
    if instance_id.is_empty() {
        return Err("instance_id is required".into());
    }
    packages
        .agents
        .get(instance_id)
        .ok_or_else(|| format!("agent instance not installed: {instance_id}"))
}

fn ok(name: &str, detail: Option<String>) -> CheckItem {
    CheckItem {
        name: name.into(),
        status: "ok".into(),
        detail,
    }
}

/// Field must be present — an empty value blocks publishing.
fn required(result: &mut PrepareResult, name: &str, value: &str, label: &str) {
    if value.is_empty() {
        let msg = format!("{label} is empty");
        result.errors.push(msg.clone());
        result.checks.push(CheckItem {
            name: name.into(),
            status: "error".into(),
            detail: Some(msg),
        });
    } else {
        result.checks.push(ok(name, None));
    }
}

/// Field is reported when absent, but does not block publishing.
fn warned(result: &mut PrepareResult, name: &str, value: &str, label: &str) {
    if value.is_empty() {
        let msg = format!("{label} is empty");
        result.warnings.push(msg.clone());
        result.checks.push(CheckItem {
            name: name.into(),
            status: "warning".into(),
            detail: Some(msg),
        });
    } else {
        result.checks.push(ok(name, None));
    }
}

fn check_prompts(result: &mut PrepareResult, dir: &Path) {
    let prompts = dir.join("prompts");
    if !prompts.is_dir() {
        let msg = "prompts/ directory does not exist".to_string();
        result.errors.push(msg.clone());
        result.checks.push(CheckItem {
            name: "prompts".into(),
            status: "error".into(),
            detail: Some(msg),
        });
        return;
    }
    let count = std::fs::read_dir(&prompts)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.path()
                .extension()
                .is_some_and(|ext| ext == "md" || ext == "txt")
        })
        .count();
    if count == 0 {
        let msg = "prompts/ directory contains no .md or .txt files".to_string();
        result.warnings.push(msg.clone());
        result.checks.push(CheckItem {
            name: "prompts".into(),
            status: "warning".into(),
            detail: Some(msg),
        });
    } else {
        result.checks.push(ok("prompts", None));
    }
}

/// `skills/` is optional; every skill that ships must carry SKILL.md with YAML
/// frontmatter (upstream reports a missing frontmatter as a warning).
fn check_skills(dir: &Path) -> CheckItem {
    let skills = dir.join("skills");
    if !skills.is_dir() {
        return ok("skills", Some("No skills/ directory (optional)".into()));
    }
    let mut details: Vec<String> = Vec::new();
    let mut warned = false;
    let mut entries: Vec<_> = std::fs::read_dir(&skills)
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let skill_md = path.join("SKILL.md");
        if !skill_md.exists() {
            details.push(format!("{name}: missing SKILL.md"));
            warned = true;
            continue;
        }
        match std::fs::read_to_string(&skill_md) {
            Ok(content) if content.trim_start().starts_with("---") => {
                details.push(format!("{name}: ok"));
            }
            Ok(_) => {
                details.push(format!("{name}: missing frontmatter"));
                warned = true;
            }
            Err(_) => {
                details.push(format!("{name}: SKILL.md unreadable"));
                warned = true;
            }
        }
    }
    if details.is_empty() {
        return ok("skills", Some("skills/ directory is empty".into()));
    }
    CheckItem {
        name: "skills".into(),
        status: if warned { "warning" } else { "ok" }.into(),
        detail: Some(details.join("; ")),
    }
}

/// Cleanup pass (`clean: true`): drop the dev flag, clear recordings, reset the
/// shipped settings file. Everything here is best effort — a failed cleanup of
/// an optional directory must not fail the publish.
fn clean_agent_dir(result: &mut PrepareResult, dir: &Path, raw_manifest: &str, dev: bool) {
    if dev {
        // Textual top-level edit, never a re-serialize: `ManifestFields` holds a
        // subset, and rewriting through it would drop every key it does not model.
        let patched: String = raw_manifest
            .lines()
            .map(|line| {
                if line.split('=').next().is_some_and(|k| k.trim() == "dev") {
                    "dev = false"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        // `lines()` drops the trailing newline; restore it so the file keeps its
        // shape.
        let patched = format!("{patched}\n");
        match std::fs::write(dir.join("manifest.toml"), patched) {
            Ok(()) => {
                result.cleaned = true;
                result.checks.push(ok(
                    "cleanup.dev_removed",
                    Some("dev flag removed from manifest".into()),
                ));
            }
            Err(e) => result
                .warnings
                .push(format!("failed to rewrite manifest.toml: {e}")),
        }
    }

    let recordings = dir.join("recordings");
    if recordings.is_dir() && std::fs::remove_dir_all(&recordings).is_ok() {
        result.checks.push(ok(
            "cleanup.recordings_cleared",
            Some("recordings/ directory cleared".into()),
        ));
    }

    let settings = dir.join("config").join("settings.toml");
    if settings.is_file() {
        let default_settings =
            "# ACowork Agent Configuration\n# See documentation for available options\n";
        if std::fs::write(&settings, default_settings).is_ok() {
            result.checks.push(ok(
                "cleanup.config_reset",
                Some("config/settings.toml reset to defaults".into()),
            ));
        }
    }
}

/// Reverse-domain package id (upstream `is_valid_agent_id`).
fn is_valid_agent_id(agent_id: &str) -> bool {
    if agent_id.is_empty() || agent_id.len() > 128 || !agent_id.contains('.') {
        return false;
    }
    agent_id
        .split('.')
        .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_alphanumeric() || c == '-'))
}

// ── ZIP writer ────────────────────────────────────────────────────────

/// Runtime data that never travels in a package (mirror of upstream
/// `PACKAGE_ALWAYS_EXCLUDE_DIRS` / `PACKAGE_DEFAULT_EXCLUDE_DIRS`).
///
/// ponytail: a local copy, not `acowork_core::packaging::should_exclude_path` —
/// `acowork-android` takes no upstream crate dependency (ADR-AND-003) and one
/// 8-entry list does not justify pulling the whole shared crate into the JNI
/// library. If upstream grows real glob rules here, vendor the function instead
/// of extending this list.
const EXCLUDE_DIRS: &[&str] = &["memory", "workspace", "runtime", "conversations", "config"];
/// Mirror of upstream `PACKAGE_EXCLUDE_PATTERNS`.
const EXCLUDE_SUFFIXES: &[&str] = &[".log", ".tmp"];

fn should_exclude(relative_path: &str) -> bool {
    let first = relative_path.split('/').next().unwrap_or("");
    if EXCLUDE_DIRS.contains(&first) {
        return true;
    }
    EXCLUDE_SUFFIXES
        .iter()
        .any(|suffix| relative_path.ends_with(suffix))
}

fn zip_dir(root: &Path, output: &Path) -> Result<(), String> {
    let file =
        std::fs::File::create(output).map_err(|e| format!("create {}: {e}", output.display()))?;
    let mut zip = zip::ZipWriter::new(file);
    // ponytail: entry timestamps are the wall clock, so two builds of one tree
    // differ in bytes. Upstream pins a timestamp for reproducible builds; the
    // phone has no source-commit clock to pin to, and nothing downstream
    // compares package hashes across nodes today. Pin here if that changes.
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    add_dir(&mut zip, root, root, opts)?;
    zip.finish()
        .map_err(|e| format!("finish {}: {e}", output.display()))?;
    Ok(())
}

fn add_dir(
    zip: &mut zip::ZipWriter<std::fs::File>,
    root: &Path,
    dir: &Path,
    opts: zip::write::SimpleFileOptions,
) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("read {}: {e}", dir.display()))?
        .flatten()
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if rel.is_empty() || should_exclude(&rel) {
            continue;
        }
        if path.is_dir() {
            add_dir(zip, root, &path, opts)?;
        } else if path.is_file() {
            let bytes =
                std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            zip.start_file(rel.as_str(), opts)
                .map_err(|e| format!("zip entry {rel}: {e}"))?;
            zip.write_all(&bytes)
                .map_err(|e| format!("zip write {rel}: {e}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!(
            "acowork-publish-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    fn write_agent(home: &Path, manifest: &str) -> PackageInventory {
        let dir = home.join("packages/com.demo.weather/inst-1");
        std::fs::create_dir_all(dir.join("prompts")).unwrap();
        std::fs::create_dir_all(dir.join("skills/forecast")).unwrap();
        std::fs::create_dir_all(dir.join("config")).unwrap();
        std::fs::create_dir_all(dir.join("conversations")).unwrap();
        std::fs::write(dir.join("manifest.toml"), manifest).unwrap();
        std::fs::write(dir.join("prompts/system.md"), "You are a demo agent.").unwrap();
        std::fs::write(
            dir.join("skills/forecast/SKILL.md"),
            "---\nname: forecast\n---\nbody\n",
        )
        .unwrap();
        std::fs::write(dir.join("config/settings.toml"), "temperature = 0.9").unwrap();
        std::fs::write(dir.join("conversations/a.jsonl"), "{}").unwrap();
        std::fs::write(dir.join("debug.log"), "noise").unwrap();

        let mut inventory = PackageInventory::default();
        inventory.agents.insert(
            "inst-1".into(),
            InstalledPackage {
                agent_id: "com.demo.weather".into(),
                instance_id: "inst-1".into(),
                install_path: dir.to_string_lossy().replace('\\', "/"),
                name: "Weather".into(),
                version: "1.0.0".into(),
            },
        );
        inventory
    }

    const MANIFEST: &str = r#"agent_id = "com.demo.weather"
version = "1.0.0"
name = "Weather"
description = "demo"
author = "someone"
runtime_version = "0.1.0"
dev = true

[llm]
provider = "openai"
model = "gpt-4"
"#;

    #[test]
    fn prepare_reports_ok_for_a_complete_agent() {
        let home = temp_home("ok");
        let inventory = write_agent(&home, MANIFEST);
        let result = prepare_publish("inst-1", false, &inventory).unwrap();
        assert!(result.errors.is_empty(), "errors: {:?}", result.errors);
        assert_eq!(result.checks.len(), 9);
        assert!(!result.cleaned);
    }

    #[test]
    fn prepare_rejects_missing_required_fields_and_prompts() {
        let home = temp_home("bad");
        let inventory = write_agent(&home, "agent_id = \"\"\nversion = \"\"\n");
        std::fs::remove_dir_all(home.join("packages/com.demo.weather/inst-1/prompts")).unwrap();
        let result = prepare_publish("inst-1", false, &inventory).unwrap();
        assert!(result.errors.iter().any(|e| e.contains("agent_id")));
        assert!(result.errors.iter().any(|e| e.contains("version")));
        assert!(result.errors.iter().any(|e| e.contains("name")));
        assert!(result.errors.iter().any(|e| e.contains("prompts/")));
    }

    #[test]
    fn prepare_unknown_instance_is_an_error() {
        let inventory = PackageInventory::default();
        assert!(prepare_publish("nope", false, &inventory).is_err());
    }

    #[test]
    fn clean_strips_dev_and_keeps_unmodelled_manifest_keys() {
        let home = temp_home("clean");
        let inventory = write_agent(&home, MANIFEST);
        let result = prepare_publish("inst-1", true, &inventory).unwrap();
        assert!(result.cleaned);

        let manifest =
            std::fs::read_to_string(home.join("packages/com.demo.weather/inst-1/manifest.toml"))
                .unwrap();
        assert!(manifest.contains("dev = false"), "{manifest}");
        assert!(!manifest.contains("dev = true"), "{manifest}");
        // The `[llm]` table the field struct does not model must survive.
        assert!(manifest.contains("[llm]"), "{manifest}");
        assert!(manifest.contains("model = \"gpt-4\""), "{manifest}");

        let settings = std::fs::read_to_string(
            home.join("packages/com.demo.weather/inst-1/config/settings.toml"),
        )
        .unwrap();
        assert!(settings.starts_with("# ACowork Agent Configuration"));
        assert!(
            result
                .checks
                .iter()
                .any(|c| c.name == "cleanup.dev_removed" && c.status == "ok")
        );
    }

    #[test]
    fn build_writes_a_zip_without_runtime_data() {
        let home = temp_home("build");
        let inventory = write_agent(&home, MANIFEST);
        let out = home.join("packages");
        let result = build_package("inst-1", "com.demo.weather", &out, &inventory).unwrap();

        assert_eq!(
            result.output_path,
            format!(
                "{}/com.demo.weather-1.0.0.bot",
                out.to_string_lossy().replace('\\', "/")
            )
        );
        assert!(!result.signed);
        assert!(result.file_size > 0);

        let file = std::fs::File::open(&result.output_path).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let names: Vec<String> = (0..archive.len())
            .map(|i| archive.by_index(i).unwrap().name().to_string())
            .collect();
        assert!(names.contains(&"manifest.toml".to_string()), "{names:?}");
        assert!(
            names.contains(&"prompts/system.md".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"skills/forecast/SKILL.md".to_string()),
            "{names:?}"
        );
        assert!(
            !names.iter().any(|n| n.starts_with("conversations")),
            "{names:?}"
        );
        assert!(!names.iter().any(|n| n.starts_with("config")), "{names:?}");
        assert!(!names.iter().any(|n| n.ends_with("debug.log")), "{names:?}");
    }

    #[test]
    fn agent_id_format_matches_upstream() {
        assert!(is_valid_agent_id("com.demo.weather"));
        assert!(!is_valid_agent_id("nodots"));
        assert!(!is_valid_agent_id("com..weather"));
        assert!(!is_valid_agent_id(""));
    }

    /// The Gateway encodes with upstream `mqtt_payload.proto`. A field-number
    /// drift here is exactly the defect this module fixes: the command arrived
    /// as an unknown `oneof` variant, the handler fell through to
    /// "unknown or unsupported control command", and the Gateway surfaced it as
    /// a 500 "Publish prepare failed".
    #[test]
    fn upstream_publish_commands_decode_into_our_variants() {
        use prost::Message;

        use crate::node::mqtt::decode_envelope;
        use crate::node::proto::{data_envelope, node_control_command};

        fn round_trip(
            command: acowork_core::mqtt_proto::node_control_command::Command,
        ) -> node_control_command::Command {
            let upstream = acowork_core::mqtt_proto::DataEnvelope {
                version: 1,
                payload: Some(
                    acowork_core::mqtt_proto::data_envelope::Payload::NodeControlCommand(
                        acowork_core::mqtt_proto::NodeControlCommand {
                            node_id: "node-1".into(),
                            request_id: "req-1".into(),
                            command: Some(command),
                        },
                    ),
                ),
            };
            let decoded = decode_envelope(&upstream.encode_to_vec()).unwrap();
            match decoded.payload {
                Some(data_envelope::Payload::NodeControlCommand(cmd)) => cmd.command.unwrap(),
                other => panic!("not a node control command: {other:?}"),
            }
        }

        match round_trip(
            acowork_core::mqtt_proto::node_control_command::Command::PublishPrepare(
                acowork_core::mqtt_proto::NodePublishPrepare {
                    agent_id: "com.demo.weather".into(),
                    clean: true,
                    instance_id: "inst-1".into(),
                },
            ),
        ) {
            node_control_command::Command::PublishPrepare(p) => {
                assert_eq!(p.agent_id, "com.demo.weather");
                assert_eq!(p.instance_id, "inst-1");
                assert!(p.clean);
            }
            other => panic!("publish_prepare decoded as {other:?}"),
        }

        match round_trip(
            acowork_core::mqtt_proto::node_control_command::Command::PublishBuild(
                acowork_core::mqtt_proto::NodePublishBuild {
                    agent_id: "com.demo.weather".into(),
                    output_dir: String::new(),
                    sign: true,
                    key_dir: String::new(),
                    instance_id: "inst-1".into(),
                },
            ),
        ) {
            node_control_command::Command::PublishBuild(b) => {
                assert_eq!(b.instance_id, "inst-1");
                assert!(b.sign);
                assert!(b.output_dir.is_empty());
            }
            other => panic!("publish_build decoded as {other:?}"),
        }
    }
}
