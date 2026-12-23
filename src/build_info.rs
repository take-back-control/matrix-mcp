//! Which release and which source revision this binary was built from.
//!
//! `Cargo.toml` says `0.0.1` and always has, so `CARGO_PKG_VERSION` names
//! nothing. Before this module the MCP `serverInfo` said less than that: rmcp's
//! `ServerInfo::new` fills it from `Implementation::from_build_env()`, whose
//! `env!` calls expand inside rmcp, so every client was told it was talking to
//! `rmcp 1.7.0`. Neither is evidence of what is running.
//!
//! The identity is stamped at build time from two environment variables the
//! Dockerfile sets from build args: `MATRIX_MCP_VERSION` (the release tag) and
//! `MATRIX_MCP_REVISION` (the full commit SHA). `option_env!` is tracked by
//! rustc as a build input, so cargo recompiles when either changes. The
//! Dockerfile then runs the built binary's `--version` against the same args
//! and fails the build on any difference, which is what catches a stale binary
//! surviving a cached layer.
//!
//! An absent, empty or malformed stamp reads as [`UNSTAMPED`], never as a
//! guess. A local `cargo build` is unstamped, and saying so is the point: a
//! version that falls back to something plausible is the failure this exists
//! to remove.

use serde::Serialize;

/// What a field reads when the build did not stamp it, or stamped it with a
/// value that does not have the expected shape.
pub const UNSTAMPED: &str = "unstamped";

/// The product name reported to MCP clients and on `/version`.
pub const NAME: &str = "matrix-mcp";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BuildInfo {
    pub name: &'static str,
    /// The release tag, e.g. `v0.10.15`, or [`UNSTAMPED`].
    pub version: &'static str,
    /// The full 40-character commit SHA, or [`UNSTAMPED`].
    pub revision: &'static str,
}

impl BuildInfo {
    /// The identity this binary was compiled with.
    pub const fn current() -> Self {
        Self::from_stamps(
            option_env!("MATRIX_MCP_VERSION"),
            option_env!("MATRIX_MCP_REVISION"),
        )
    }

    /// Separated from [`Self::current`] so the validation can be tested
    /// without recompiling under different environments.
    pub const fn from_stamps(
        version: Option<&'static str>,
        revision: Option<&'static str>,
    ) -> Self {
        Self {
            name: NAME,
            version: match version {
                Some(v) if is_release_tag(v.as_bytes()) => v,
                _ => UNSTAMPED,
            },
            revision: match revision {
                Some(r) if is_full_sha(r.as_bytes()) => r,
                _ => UNSTAMPED,
            },
        }
    }

    /// The `serverInfo.version` string: the tag with the revision as semver
    /// build metadata, so a client that shows only this one field still
    /// shows both.
    pub fn mcp_version(&self) -> String {
        format!("{}+{}", self.version, self.revision)
    }

    /// The `--version` line. The Dockerfile compares it byte for byte with
    /// `matrix-mcp <tag> <sha>`, so its format is part of the build.
    pub fn cli_line(&self) -> String {
        format!("{} {} {}", self.name, self.version, self.revision)
    }

    pub fn server_info(&self) -> rmcp::model::Implementation {
        rmcp::model::Implementation::new(self.name, self.mcp_version()).with_title("Matrix MCP")
    }
}

/// `v` then a digit, then only characters a tag of ours uses. Deliberately
/// loose about semver: the job is to refuse an empty value, a branch name or
/// something carrying whitespace, not to parse versions.
const fn is_release_tag(b: &[u8]) -> bool {
    if b.len() < 2 || b.len() > 64 || b[0] != b'v' || !b[1].is_ascii_digit() {
        return false;
    }
    let mut i = 1;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// Exactly 40 lowercase hex characters. An abbreviated SHA is refused because
/// it stops being unique, and uppercase because git never prints it.
const fn is_full_sha(b: &[u8]) -> bool {
    if b.len() != 40 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !matches!(b[i], b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "d79c7c2dd50d18e2ea40667655d466566160363a";

    #[test]
    fn a_stamped_build_reports_its_tag_and_revision() {
        let info = BuildInfo::from_stamps(Some("v0.10.15"), Some(SHA));
        assert_eq!(info.version, "v0.10.15");
        assert_eq!(info.revision, SHA);
        assert_eq!(info.mcp_version(), format!("v0.10.15+{SHA}"));
        assert_eq!(info.cli_line(), format!("matrix-mcp v0.10.15 {SHA}"));
    }

    #[test]
    fn an_unstamped_build_says_so_rather_than_guessing() {
        // The two guesses available to a build with no stamp are both wrong:
        // `CARGO_PKG_VERSION` is `0.0.1` forever, and rmcp's default is rmcp's
        // own name and version.
        for info in [
            BuildInfo::from_stamps(None, None),
            BuildInfo::from_stamps(Some(""), Some("")),
        ] {
            assert_eq!(info.version, UNSTAMPED);
            assert_eq!(info.revision, UNSTAMPED);
            let reported = info.mcp_version();
            assert!(!reported.contains(env!("CARGO_PKG_VERSION")), "{reported}");
            assert!(!reported.contains("rmcp"), "{reported}");
        }
    }

    #[test]
    fn a_malformed_stamp_is_refused_field_by_field() {
        // Each of these is a plausible mistake in a build script: a branch
        // name, a short SHA, a bare semver, a value with a newline in it.
        for bad in ["main", "0.10.15", "v", "vX", "v0.10.15\n", "v0.10.15 rc"] {
            assert_eq!(
                BuildInfo::from_stamps(Some(bad), Some(SHA)).version,
                UNSTAMPED,
                "{bad:?}"
            );
        }
        for bad in [&SHA[..12], &SHA.to_uppercase(), &format!("{SHA}0"), "HEAD"] {
            let leaked: &'static str = Box::leak(bad.to_owned().into_boxed_str());
            let info = BuildInfo::from_stamps(Some("v0.10.15"), Some(leaked));
            assert_eq!(info.revision, UNSTAMPED, "{bad:?}");
            // One bad field does not discard the other.
            assert_eq!(info.version, "v0.10.15");
        }
    }

    #[test]
    fn the_mcp_server_info_names_this_server_not_the_library() {
        let info = BuildInfo::from_stamps(Some("v0.10.15"), Some(SHA)).server_info();
        assert_eq!(info.name, "matrix-mcp");
        assert_eq!(info.version, format!("v0.10.15+{SHA}"));
    }
}
