//! Select a native file-manager path resolving to only the task-owned profile.
use crate::managed_fixture::TestResult;
use std::path::{Path, PathBuf};
use verysync_sidecar::{files::ResourcePath, files::ResourceVolume, ManagedInstance, TargetPath};
fn canonical(path: &Path) -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        dunce::canonicalize(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::canonicalize(path)
    }
}
pub fn owned_base(
    core: &ManagedInstance,
    volumes: &[ResourceVolume],
) -> TestResult<(PathBuf, ResourcePath, PathBuf)> {
    let profile = canonical(&core.state_directory().join("profile"))?;
    let mut candidates = Vec::new();
    let mut diagnostic = Vec::new();
    for volume in volumes {
        let path = Path::new(&volume.path);
        let root = canonical(path);
        let relative = root
            .as_ref()
            .ok()
            .and_then(|root| profile.strip_prefix(root).ok());
        diagnostic.push(serde_json::json!({"local_kind":volume.kind=="local","kind_empty":volume.kind.is_empty(),
            "locator_absolute":path.is_absolute(),"canonical_available":root.is_ok(),
            "exact_owned_profile":relative.is_some_and(|p|p.as_os_str().is_empty()),
            "contains_owned_profile":relative.is_some(),"locator_components":path.components().count()}));
        if volume.kind != "local" {
            continue;
        }
        let Some(relative) = relative else {
            continue;
        };
        let base = if relative.as_os_str().is_empty() {
            ResourcePath::root(
                volume.id.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&profile).unwrap())
                    .style(),
            )
        } else {
            ResourcePath::relative(
                volume.id.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&profile)?).style(),
                &verysync_sidecar::RelativeSubpath::parse(
                    &relative
                        .components()
                        .map(|part| part.as_os_str().to_str().ok_or("non-UTF-8 component"))
                        .collect::<Result<Vec<_>, _>>()?
                        .join("/"),
                )?,
            )?
        };
        candidates.push((relative.components().count(), base, relative.to_path_buf()));
    }
    candidates.sort_by_key(|(depth, _, _)| *depth);
    let Some((_, base, relative)) = candidates.into_iter().next() else {
        eprintln!(
            "private resource volume ownership diagnostic: {}",
            serde_json::to_string(&diagnostic)?
        );
        return Err("no actual local mount resolves to the exact task-owned profile".into());
    };
    Ok((profile, base, relative))
}
