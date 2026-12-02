//! The owner's files at the top of the checkout, which are never committed, and the one-time move
//! of their names from before the project was called loquat.
//!
//! On the card the configuration is still `qberrypi.toml` (`slot::CONFIG_FILE`); only the copy the
//! owner keeps here is `loquat.toml`. Each old name is moved to its new one once, by whichever
//! command runs first: only when the old one is there and the new one is not, so nothing is ever
//! overwritten. A rename keeps the file's mode (0600 for the two that hold secrets).

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context, Result};

/// The owner's configuration (the Wi-Fi passphrase, the API's password hash), in the top of the
/// repository. The slots on the card hold it as [`crate::slot::CONFIG_FILE`].
pub const LOCAL_CONFIG: &str = "loquat.toml";

/// The template for [`LOCAL_CONFIG`], which is committed.
pub const EXAMPLE_CONFIG: &str = "loquat.example.toml";

/// The names the owner's files had before the rename, and the names they have now, relative to
/// the top of the repository.
pub const RENAMED: [(&str, &str); 3] = [
    ("qberrypi.toml", LOCAL_CONFIG),
    ("qberrypi-tls.pem", crate::cert::CERT_FILE),
    ("private/qberrypi-card.img", "private/loquat-card.img"),
];

/// Moves each file of [`RENAMED`] under `root` from its old name to its new one, once, and
/// returns a line for each move made and for each old file left because the new one is there
/// too.
pub fn move_old_names(root: &Path) -> Result<Vec<String>> {
    let mut said = Vec::new();
    for (old, new) in RENAMED {
        let (from, to) = (root.join(old), root.join(new));
        match fs::symlink_metadata(&from) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("cannot look at {old}")),
        }
        match fs::symlink_metadata(&to) {
            Ok(_) => said.push(format!(
                "{old} is still there beside {new}; {new} is the one read, so remove {old} once \
                 you no longer need it"
            )),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::rename(&from, &to).with_context(|| format!("cannot move {old} to {new}"))?;
                said.push(format!(
                    "moved {old} to {new} (the project is called loquat now)"
                ));
            }
            Err(e) => return Err(e).with_context(|| format!("cannot look at {new}")),
        }
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn moves_each_old_name_once_and_keeps_the_mode() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("private")).unwrap();
        for (old, _) in RENAMED {
            let path = root.path().join(old);
            fs::write(&path, old).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let said = move_old_names(root.path()).unwrap();

        assert_eq!(said.len(), RENAMED.len(), "{said:?}");
        for (old, new) in RENAMED {
            assert!(!root.path().join(old).exists(), "{old}");
            let path = root.path().join(new);
            assert_eq!(fs::read_to_string(&path).unwrap(), old);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(move_old_names(root.path()).unwrap().is_empty());
    }

    #[test]
    fn never_overwrites_a_new_name_that_is_there() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("qberrypi.toml"), "old").unwrap();
        fs::write(root.path().join(LOCAL_CONFIG), "new").unwrap();

        let said = move_old_names(root.path()).unwrap();

        assert_eq!(
            fs::read_to_string(root.path().join(LOCAL_CONFIG)).unwrap(),
            "new"
        );
        assert_eq!(
            fs::read_to_string(root.path().join("qberrypi.toml")).unwrap(),
            "old"
        );
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("still there"), "{}", said[0]);
    }

    #[test]
    fn a_checkout_without_old_names_is_left_alone() {
        let root = tempfile::tempdir().unwrap();
        assert!(move_old_names(root.path()).unwrap().is_empty());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_new_names_are_the_ones_gitignore_keeps_out() {
        let ignore = include_str!("../../.gitignore");
        for name in [LOCAL_CONFIG, "/loquat-tls.pem*", "/private/"] {
            assert!(ignore.lines().any(|line| line == name), "{name}");
        }
    }
}
