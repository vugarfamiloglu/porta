//! Jailed virtual filesystem — the security core. Every FTP path is normalized
//! in *virtual* space (rooted at the user's home as "/") with ".." clamped so
//! it can never rise above the root, then mapped to a real path under it. This
//! prevents path-traversal escapes (`../../etc/passwd`), the #1 FTP vulnerability.

use std::path::PathBuf;

pub struct Vfs {
    root: PathBuf,
}

impl Vfs {
    pub fn new(root: impl Into<PathBuf>) -> Vfs {
        Vfs { root: root.into() }
    }

    /// Resolve `input` (absolute, or relative to `cwd`) into a clean virtual
    /// path like "/a/b". ".." pops a component and is clamped at "/", so the
    /// result can never escape the jail root.
    pub fn virtual_join(cwd: &str, input: &str) -> String {
        let mut stack: Vec<String> = if input.starts_with('/') {
            Vec::new()
        } else {
            cwd.split('/')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        };
        for comp in input.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                other => stack.push(other.to_string()),
            }
        }
        format!("/{}", stack.join("/"))
    }

    /// Map a normalized virtual path to its real filesystem path under root.
    pub fn real(&self, vpath: &str) -> PathBuf {
        let rel = vpath.trim_start_matches('/');
        if rel.is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        }
    }

    /// Defense in depth: for existing paths, confirm the canonical path stays
    /// under the canonical root (catches symlink escapes). Non-existent targets
    /// (e.g. a STOR destination) are already constrained by virtual clamping.
    pub fn is_within(&self, real: &PathBuf) -> bool {
        match (real.canonicalize(), self.root.canonicalize()) {
            (Ok(rp), Ok(rr)) => rp.starts_with(rr),
            _ => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_basic() {
        assert_eq!(Vfs::virtual_join("/", "uploads"), "/uploads");
        assert_eq!(Vfs::virtual_join("/uploads", "file.txt"), "/uploads/file.txt");
        assert_eq!(Vfs::virtual_join("/a/b", "/x"), "/x");
    }

    #[test]
    fn dotdot_is_clamped_at_root() {
        assert_eq!(Vfs::virtual_join("/", ".."), "/");
        assert_eq!(Vfs::virtual_join("/a", "../.."), "/");
        assert_eq!(Vfs::virtual_join("/a/b", "../../../../etc/passwd"), "/etc/passwd");
        // "/etc/passwd" here is a *virtual* path → real() keeps it under root.
    }

    #[test]
    fn real_stays_under_root() {
        let vfs = Vfs::new("/srv/ftp/alice");
        let vp = Vfs::virtual_join("/", "../../../../etc/passwd");
        let real = vfs.real(&vp);
        assert!(real.starts_with("/srv/ftp/alice"));
        assert!(!real.to_string_lossy().contains(".."));
    }
}
