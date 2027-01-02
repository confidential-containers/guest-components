// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use nix::libc::{self, timespec};
use pathrs::{Handle, InodeType, Root, flags::OpenFlags};
use thiserror::Error;
use tracing::{debug, warn};

use std::{
    convert::TryInto,
    ffi::CString,
    fs::Permissions,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::fs::PermissionsExt,
    },
    path::Path,
};
use tokio::{fs, io::AsyncRead};
use tokio_tar::{Archive, ArchiveBuilder, Entry};
use xattr::FileExt;

pub type UnpackResult<T> = std::result::Result<T, UnpackError>;

#[derive(Error, Debug)]
pub enum UnpackError {
    #[error("Failed to delete existing broken layer when unpacking")]
    DeleteExistingLayerFailed {
        #[source]
        source: io::Error,
    },

    #[error("Create layer directory failed")]
    CreateLayerDirectoryFailed {
        #[source]
        source: io::Error,
    },

    #[error("Failed to read entries from the tar")]
    ReadTarEntriesFailed {
        #[source]
        source: io::Error,
    },

    #[error("Illegal entry name in the layer tar: {0}")]
    IllegalEntryName(String),

    #[error("Failed to get a legal UID of the file")]
    IllegalUid {
        #[source]
        source: anyhow::Error,
    },

    #[error("Failed to get a legal GID of the file")]
    IllegalGid {
        #[source]
        source: anyhow::Error,
    },

    #[error("Failed to get a legal mtime of the file")]
    IllegalMtime {
        #[source]
        source: io::Error,
    },

    #[error("Convert whiteout file failed: {source}")]
    ConvertWhiteoutFailed {
        #[source]
        source: anyhow::Error,
    },

    #[error("Failed to unpack layer to destination")]
    UnpackFailed {
        #[source]
        source: io::Error,
    },

    #[error("Failed to set ownership for path: {path}")]
    SetOwnershipsFailed {
        #[source]
        source: anyhow::Error,
        path: String,
    },

    #[error("Failed to set permissions for path: {path}")]
    SetPermissionsFailed {
        #[source]
        source: anyhow::Error,
        path: String,
    },

    #[error("Failed to set file mtime: {path}")]
    SetMTimeFailed {
        #[source]
        source: anyhow::Error,
        path: String,
    },

    #[error("pathrs error: {source}")]
    PathRsFailed {
        #[source]
        source: pathrs::error::Error,
    },
}

// TODO: Add unit tests for both xattr supporting case and
// non-supporting case.
fn is_attr_available(path: &Path) -> bool {
    let Ok(dest) = std::fs::File::open(path) else {
        return false;
    };
    match dest.set_xattr("user.overlay.origin", b"") {
        Ok(_) => {
            debug!("xattrs supported for {path:?}");
            true
        }
        Err(e) => {
            debug!("xattrs is not supported for {path:?}, because {e:?}");
            false
        }
    }
}

const WHITEOUT_PREFIX: &str = ".wh.";
const WHITEOUT_OPAQUE_DIR: &str = ".wh..wh..opq";

/// Returns whether the file name is a whiteout file
fn is_whiteout(name: &str) -> bool {
    name.starts_with(WHITEOUT_PREFIX)
}

/// Returns whether the tar entry names the layer root directory itself.
///
/// OCI image layers may include a `.` entry to carry the root directory metadata.
/// The layer extraction directory already exists, so this entry must not be unpacked
/// again; only its ownership and timestamps are applied at the end.
fn is_layer_root_entry(path: &Path) -> bool {
    path.as_os_str().is_empty() || path == Path::new(".") || path == Path::new("./")
}

/// Returns whether the tar entry should be treated as a directory when applying
/// ownership, mode, and deferred mtime after unpack.
///
/// OCI layer tars are usually ustar or PAX. In those formats, directories are
/// identified by typeflag `5` ([`EntryType::Directory`]), which
/// [`EntryType::is_dir`] checks.
///
/// Pre-ustar (v7 / old BSD) headers do not carry a reliable directory typeflag;
/// there, a trailing `/` on the path name historically meant "directory". That
/// heuristic is applied only when [`Header::as_ustar`] is `None`, so ustar and
/// later headers rely on the typeflag alone. This matches
/// `tokio_tar::Entry::unpack` ("Old BSD-tar compatibility").
fn is_dir<R: AsyncRead + Unpin>(
    kind: &tokio_tar::EntryType,
    file: &Entry<Archive<R>>,
) -> UnpackResult<bool> {
    let is_dir = kind.is_dir()
        || file.header().as_ustar().is_none()
            && file
                .path_bytes()
                .map_err(|source| UnpackError::ReadTarEntriesFailed { source })?
                .ends_with(b"/");
    Ok(is_dir)
}

/// Converts a whiteout file or opaque directory.
///
/// Regular deletion whiteouts only need mknod() and work without xattr.
/// Opaque directory whiteouts require xattr to set trusted.overlay.opaque.
///
/// See OverlayFS and Aufs documentation for details:
/// https://www.kernel.org/doc/Documentation/filesystems/overlayfs.txt
/// https://aufs.sourceforge.net/aufs.html
async fn convert_whiteout(
    name: &str,
    path: &Path,
    layer_dir: &Path,
    attr_available: bool,
) -> Result<()> {
    let parent = path
        .parent()
        .ok_or(anyhow!("Invalid whiteout parent for path: {:?}", path))?;

    let layer_dir = pathrs::Root::open(layer_dir).context("Failed initialize layer dir")?;

    // Handle opaque directories
    if name == WHITEOUT_OPAQUE_DIR {
        let opaque_dir = layer_dir.resolve(parent)?;

        // Opaque directory whiteout requires xattr support
        if !attr_available {
            debug!(
                "Skipping opaque directory whiteout (xattr unavailable) for: {:?}",
                opaque_dir
            );
            return Ok(());
        }

        let opaque_dir = opaque_dir.reopen(OpenFlags::O_RDONLY)?;
        opaque_dir.set_xattr("trusted.overlay.opaque", b"y")?;

        return Ok(());
    }

    // Handle whiteout files
    let original_name = name
        .strip_prefix(WHITEOUT_PREFIX)
        .ok_or(anyhow!("Failed to strip whiteout prefix for: {}", name))?;
    let original_path = parent.join(original_name);

    if let Some(parent) = original_path.parent() {
        layer_dir.mkdir_all(parent, &Permissions::from_mode(0o755))?;
    }

    layer_dir.create(
        &original_path,
        &InodeType::CharacterDevice(Permissions::from_mode(0o000), 0),
    )?;

    Ok(())
}

/// Unpack the contents of a layer tarball into `layer_dir`.
///
/// Metadata is applied in two phases: `unpack_in` via astral-tokio-tar 0.6
/// (`preserve_permissions=true`, `preserve_mtime=true`), then image-rs corrections.
/// Astral never sets uid/gid; our chown/chmod also bumps mtime, so we restore mtime after
/// our changes whenever astral may have set it during `unpack_in`.
///
/// Legend: astral = set by astral during unpack_in; us = set by image-rs; defer = after all
///         entries; - = not applied from tar header
///
/// | entry type                         | uid/gid | mode        | mtime       |
/// |------------------------------------|---------|-------------|-------------|
/// | whiteout                           | -       | us (0o000)  | -           |
/// | layer root "."                     | us      | us          | defer       |
/// | directory                          | us      | astral only | defer       |
/// | symlink                            | us      | -           | astral + us |
/// | hard link                          | us      | -           | us          |
/// | regular file / fifo / char / block | us      | astral + us | astral + us |
///
/// Timestamps are applied with `utimensat(AT_EMPTY_PATH)` on the `pathrs` handle.
/// `layer_dir.join(entry_path)` is not used: `Path::join` drops the left side when
/// the tar name is absolute, which would set atime and mtime outside the layer.
///
/// See issue https://github.com/astral-sh/tokio-tar/issues/81
#[allow(
    deprecated,
    reason = "std::fs path timestamp setters require Rust 1.99"
)]
pub async fn unpack<R: AsyncRead + Unpin>(input: R, layer_dir: &Path) -> UnpackResult<()> {
    if layer_dir.exists() {
        warn!("layer_dir {layer_dir:?} already exists, will delete and rewrite the layer",);
        fs::remove_dir_all(layer_dir)
            .await
            .map_err(|source| UnpackError::DeleteExistingLayerFailed { source })?;
    }

    fs::create_dir_all(layer_dir)
        .await
        .map_err(|source| UnpackError::CreateLayerDirectoryFailed { source })?;

    let layer_root =
        Root::open(layer_dir).map_err(|source| UnpackError::PathRsFailed { source })?;

    let attr_available = is_attr_available(layer_dir);
    let mut archive = ArchiveBuilder::new(input)
        .set_ignore_zeros(true)
        .set_unpack_xattrs(attr_available)
        .set_preserve_permissions(true)
        .build();

    let mut entries = archive
        .entries()
        .map_err(|source| UnpackError::ReadTarEntriesFailed { source })?;

    // Directory mtimes are applied after every entry exists. Creating a child
    // updates the parent directory's mtime, so the tar value has to be restored last.
    let mut dirs: Vec<(Handle, i64, String)> = Vec::new();
    let mut root_mtime: Option<i64> = None;
    while let Some(file) = entries.next().await {
        let mut file = file.map_err(|source| UnpackError::ReadTarEntriesFailed { source })?;

        // 1. collect the entry path, name, uid, gid, mode, and mtime
        let entry_path = file
            .path()
            .map_err(|source| UnpackError::ReadTarEntriesFailed { source })?
            .into_owned();
        let entry_name = entry_path.file_name().unwrap_or_default().to_str().ok_or(
            UnpackError::IllegalEntryName(entry_path.to_string_lossy().to_string()),
        )?;
        let uid = file
            .header()
            .uid()
            .map_err(|e| UnpackError::IllegalUid {
                source: anyhow!("corrupted UID in header: {e:?}"),
            })?
            .try_into()
            .map_err(|_| UnpackError::IllegalUid {
                source: anyhow!("UID too large"),
            })?;
        let gid = file
            .header()
            .gid()
            .map_err(|e| UnpackError::IllegalGid {
                source: anyhow!("corrupted GID in header: {e:?}"),
            })?
            .try_into()
            .map_err(|_| UnpackError::IllegalGid {
                source: anyhow!("GID too large"),
            })?;
        let mode = file.header().mode().ok();
        let kind = file.header().entry_type();
        let mtime = file
            .header()
            .mtime()
            .map_err(|source| UnpackError::IllegalMtime { source })? as i64;

        // 2. whiteout: astral-tokio-tar does not handle overlay whiteouts.
        if is_whiteout(entry_name) {
            convert_whiteout(entry_name, &entry_path, layer_dir, attr_available)
                .await
                .map_err(|source| UnpackError::ConvertWhiteoutFailed { source })?;
            continue;
        }

        let is_dir = is_dir(&kind, &file)?;

        // 3. layer root ".": do not unpack_in; apply ownership and mode, defer mtime.
        if is_layer_root_entry(&entry_path) {
            if is_dir {
                let path = layer_dir.display().to_string();
                fchown_at(layer_root.as_fd(), uid, gid).map_err(|source| {
                    UnpackError::SetOwnershipsFailed {
                        source,
                        path: path.clone(),
                    }
                })?;
                if let Some(mode) = mode {
                    fchmodat(layer_root.as_fd(), mode).map_err(|source| {
                        UnpackError::SetPermissionsFailed {
                            source: source.context("failed to set permissions for layer root"),
                            path,
                        }
                    })?;
                }
                root_mtime = Some(mtime);
            } else {
                warn!(
                    "skipping layer root tar entry {:?}: not a directory (type {:?})",
                    entry_path, kind
                );
            }
            continue;
        }

        // 4. unpack the entry to the layer directory
        // Both of these paths ensure that the entry is actually inside the layer dir
        if let Err(e) = file.unpack_in(layer_dir).await {
            match try_hardlink_fallback(&kind, &mut file, layer_dir).await {
                Ok(true) => {}
                Ok(false) => return Err(UnpackError::UnpackFailed { source: e }),
                Err(f) => {
                    return Err(UnpackError::UnpackFailed {
                        source: io::Error::other(format!(
                            "Try hardlink fallback failed, {f:?}, after original unpack error: {e:?}"
                        )),
                    });
                }
            }
        }

        // 5. apply ownership / mode / mtime (see `unpack` doc comment for per-type details).
        let err_path = entry_path.display().to_string();

        if is_dir {
            let handle = layer_root
                .resolve(&entry_path)
                .map_err(|source| UnpackError::PathRsFailed { source })?;
            fchown_at(handle.as_fd(), uid, gid).map_err(|source| {
                UnpackError::SetOwnershipsFailed {
                    source,
                    path: err_path.clone(),
                }
            })?;
            dirs.push((handle, mtime, err_path));
        } else if kind.is_symlink() {
            let handle = layer_root
                .resolve_nofollow(&entry_path)
                .map_err(|source| UnpackError::PathRsFailed { source })?;
            fchown_at(handle.as_fd(), uid, gid).map_err(|source| {
                UnpackError::SetOwnershipsFailed {
                    source,
                    path: err_path.to_string(),
                }
            })?;
            set_times_at(handle.as_fd(), mtime, true).map_err(|source| {
                UnpackError::SetMTimeFailed {
                    source,
                    path: err_path.clone(),
                }
            })?;
        } else if kind.is_hard_link() {
            let handle = layer_root
                .resolve(&entry_path)
                .map_err(|source| UnpackError::PathRsFailed { source })?;
            fchown_at(handle.as_fd(), uid, gid).map_err(|source| {
                UnpackError::SetOwnershipsFailed {
                    source,
                    path: err_path.clone(),
                }
            })?;
            set_times_at(handle.as_fd(), mtime, false).map_err(|source| {
                UnpackError::SetMTimeFailed {
                    source,
                    path: err_path.clone(),
                }
            })?;
        } else {
            let handle = layer_root
                .resolve(&entry_path)
                .map_err(|source| UnpackError::PathRsFailed { source })?;
            fchown_at(handle.as_fd(), uid, gid).map_err(|source| {
                UnpackError::SetOwnershipsFailed {
                    source,
                    path: err_path.clone(),
                }
            })?;
            if let Some(mode) = mode {
                fchmodat(handle.as_fd(), mode).map_err(|source| {
                    UnpackError::SetPermissionsFailed {
                        source,
                        path: err_path.clone(),
                    }
                })?;
            }
            set_times_at(handle.as_fd(), mtime, false).map_err(|source| {
                UnpackError::SetMTimeFailed {
                    source,
                    path: err_path.clone(),
                }
            })?;
        }
    }

    // Directory timestamps need update after all files are extracted.
    for (handle, mtime, path) in dirs {
        set_times_at(handle.as_fd(), mtime, false)
            .map_err(|source| UnpackError::SetMTimeFailed { source, path })?;
    }

    // The layer root directory is created before unpacking and is modified while
    // entries are extracted; apply the root entry timestamps last.
    if let Some(mtime) = root_mtime {
        let path = layer_dir.display().to_string();
        set_times_at(layer_root.as_fd(), mtime, false)
            .map_err(|source| UnpackError::SetMTimeFailed { source, path })?;
    }

    Ok(())
}

fn fchown_at(fd: BorrowedFd<'_>, uid: u32, gid: u32) -> Result<()> {
    let ret =
        unsafe { libc::fchownat(fd.as_raw_fd(), c"".as_ptr(), uid, gid, libc::AT_EMPTY_PATH) };
    if ret != 0 {
        bail!("failed to fchownat: {:?}", io::Error::last_os_error());
    }
    Ok(())
}

/// Set atime and mtime on an `O_PATH` fd from pathrs.
///
/// `futimens(2)` returns `EBADF` for `O_PATH`. `utimensat(2)` with an empty path
/// and `AT_EMPTY_PATH` updates the inode the fd already refers to, so the tar
/// entry name is not looked up again. `nofollow` sets `AT_SYMLINK_NOFOLLOW`,
/// which is required when the fd is the symlink itself.
fn set_times_at(fd: BorrowedFd<'_>, mtime: i64, nofollow: bool) -> Result<()> {
    let times = [
        timespec {
            tv_sec: mtime,
            tv_nsec: 0,
        },
        timespec {
            tv_sec: mtime,
            tv_nsec: 0,
        },
    ];
    let mut flags = libc::AT_EMPTY_PATH;
    if nofollow {
        flags |= libc::AT_SYMLINK_NOFOLLOW;
    }
    let ret = unsafe { libc::utimensat(fd.as_raw_fd(), c"".as_ptr(), times.as_ptr(), flags) };
    if ret != 0 {
        bail!("failed to utimensat: {:?}", io::Error::last_os_error());
    }
    Ok(())
}

/// Set mode on the inode referenced by an `O_PATH` fd (`Root` / `Handle` from pathrs).
///
/// The underlying `fchmodat(2)` syscall has no flags argument, so `AT_EMPTY_PATH`
/// is only honored through the `fchmodat2(2)` syscall introduced in Linux 6.6.
/// On older guest kernels the libc falls back and rejects `AT_EMPTY_PATH` with
/// `EINVAL`. `chmod(2)` cannot be issued on an `O_PATH` fd directly either, so
/// resolve the inode via `/proc/self/fd/<N>`, which works on any kernel as long
/// as procfs is mounted (always the case in the guest).
fn fchmodat(fd: BorrowedFd<'_>, mode: u32) -> Result<()> {
    let proc_path = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let proc_path =
        CString::new(proc_path).map_err(|_| anyhow!("procfs path contains null byte"))?;
    let ret = unsafe { libc::chmod(proc_path.as_ptr(), mode as libc::mode_t) };
    if ret != 0 {
        bail!("failed to chmod: {:?}", io::Error::last_os_error());
    }
    Ok(())
}

/// Try creating a hardlink with an absolute link name/target.
/// Returns Ok(True) if the hardlink is created.
async fn try_hardlink_fallback<R: AsyncRead + Unpin>(
    kind: &tokio_tar::EntryType,
    file: &mut tokio_tar::Entry<R>,
    layer_dir: &Path,
) -> UnpackResult<bool> {
    if !kind.is_hard_link() {
        return Ok(false);
    }

    // With tar archives, the link name refers to the file that
    // the hard link is pointing to.
    // This is the opposite of how the term is used with ln.
    let link_target = match file
        .link_name()
        .map_err(|source| UnpackError::ReadTarEntriesFailed { source })?
    {
        Some(cow) => cow.into_owned(),
        None => return Ok(false),
    };
    if !link_target.is_absolute() {
        return Ok(false);
    }

    // Hardlinks may not exit the layer dir.
    let layer_dir =
        pathrs::Root::open(layer_dir).map_err(|source| UnpackError::PathRsFailed { source })?;

    let link_path = file
        .path()
        .map_err(|source| UnpackError::ReadTarEntriesFailed { source })?;

    // Create parent directories for the link path (link target must already exist)
    if let Some(parent) = link_path.parent() {
        layer_dir
            .mkdir_all(parent, &Permissions::from_mode(0o755))
            .map_err(|source| UnpackError::PathRsFailed { source })?;
    }

    layer_dir
        .create(&link_path, &InodeType::Hardlink(link_target.to_path_buf()))
        .map_err(|source| UnpackError::PathRsFailed { source })?;

    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, chown, lchown};

    use std::os::unix::fs::FileTypeExt;
    use tokio::{
        fs::{self, File},
        io::{AsyncWriteExt, empty},
    };
    use tokio_tar::{Builder, EntryType, Header};

    use rstest::rstest;

    use super::*;

    #[tokio::test]
    #[cfg_attr(any(target_arch = "s390x", target_arch = "powerpc64"), ignore)]
    #[allow(
        deprecated,
        reason = "std::fs path timestamp setters require Rust 1.99"
    )]
    async fn test_unpack() {
        let mut ar = Builder::new(Vec::new());
        let tempdir = tempfile::tempdir().unwrap();

        let path = tempdir.path().join("file.txt");
        let mut f = File::create(&path).await.unwrap();
        f.write_all(b"file data").await.unwrap();
        f.flush().await.unwrap();

        chown(path.clone(), Some(10), Some(10)).unwrap();

        let mtime = filetime::FileTime::from_unix_time(20_000, 0);
        filetime::set_file_mtime(&path, mtime).unwrap();

        ar.append_file("file.txt", &mut File::open(&path).await.unwrap())
            .await
            .unwrap();

        let path = tempdir.path().join("link");
        tokio::fs::symlink("file.txt", &path).await.unwrap();
        let mtime = filetime::FileTime::from_unix_time(20_000, 0);
        filetime::set_file_mtime(&path, mtime).unwrap();
        lchown(path.clone(), Some(10), Some(10)).unwrap();
        ar.append_file("link", &mut File::open(&path).await.unwrap())
            .await
            .unwrap();

        let path = tempdir
            .path()
            .join(WHITEOUT_PREFIX.to_owned() + "whiteout_file.txt");
        File::create(&path).await.unwrap();
        ar.append_file(
            WHITEOUT_PREFIX.to_owned() + "whiteout_file.txt",
            &mut File::open(&path).await.unwrap(),
        )
        .await
        .unwrap();

        let path = tempdir.path().join("dir");
        fs::create_dir(&path).await.unwrap();

        filetime::set_file_mtime(&path, mtime).unwrap();
        ar.append_path_with_name(&path, "dir").await.unwrap();

        let path = tempdir.path().join("whiteout_dir");
        fs::create_dir(&path).await.unwrap();
        ar.append_path_with_name(&path, "whiteout_dir")
            .await
            .unwrap();

        let path = tempdir
            .path()
            .join("whiteout_dir/".to_owned() + WHITEOUT_OPAQUE_DIR);
        fs::create_dir(&path).await.unwrap();
        ar.append_path_with_name(&path, "whiteout_dir/".to_owned() + WHITEOUT_OPAQUE_DIR)
            .await
            .unwrap();

        // A file inside usr/bin which the hard link will point to.
        let test_src_fs = tempdir.path().join("usr/bin/test_binary");
        fs::create_dir_all(test_src_fs.parent().unwrap())
            .await
            .unwrap();
        let mut fu = File::create(&test_src_fs).await.unwrap();
        fu.write_all(b"unzip-data").await.unwrap();
        fu.flush().await.unwrap();
        ar.append_file(
            "usr/bin/test_binary",
            &mut File::open(&test_src_fs).await.unwrap(),
        )
        .await
        .unwrap();

        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(EntryType::Link); // hard link
        hdr.set_link_name("/usr/bin/test_binary").unwrap(); // absolute linkname
        hdr.set_path("usr/bin/test_binary_hardlink").unwrap(); // entry path inside the archive
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(20_000);
        hdr.set_cksum();
        ar.append(&hdr, empty()).await.unwrap();

        // TODO: Add more file types like symlink, char, block devices.
        let data = ar.into_inner().await.unwrap();
        tempdir.close().unwrap();

        let destination = Path::new("/tmp/image_test_dir");
        if destination.exists() {
            fs::remove_dir_all(destination).await.unwrap();
        }

        assert!(unpack(data.as_slice(), destination).await.is_ok());

        let path = destination.join("file.txt");
        let metadata = fs::metadata(path).await.unwrap();
        let new_mtime = filetime::FileTime::from_last_modification_time(&metadata);
        assert_eq!(mtime, new_mtime);
        assert_eq!(metadata.gid(), 10);
        assert_eq!(metadata.uid(), 10);

        let path = destination.join("link");
        let metadata = fs::symlink_metadata(path).await.unwrap();
        let new_mtime = filetime::FileTime::from_last_modification_time(&metadata);
        assert_eq!(mtime, new_mtime);
        assert_eq!(metadata.gid(), 10);
        assert_eq!(metadata.uid(), 10);

        let attr_available = is_attr_available(destination);
        if attr_available {
            let path = destination.join("whiteout_file.txt");
            let metadata = fs::metadata(path).await.unwrap();
            assert!(metadata.file_type().is_char_device());
        }

        let path = destination.join("dir");
        let metadata = fs::metadata(path).await.unwrap();
        let new_mtime = filetime::FileTime::from_last_modification_time(&metadata);
        assert_eq!(mtime, new_mtime);

        if attr_available {
            let path = destination.join("whiteout_dir");
            let opaque = xattr::get(path, "trusted.overlay.opaque").unwrap().unwrap();
            assert_eq!(opaque, b"y");
        }

        // Validate absolute hard link has been anchored inside destination by fallback.
        let test_binary = destination.join("usr/bin/test_binary");
        let test_binary_hardlink = destination.join("usr/bin/test_binary_hardlink");
        let meta_test_binary = fs::metadata(&test_binary).await.unwrap();
        let meta_test_binary_hardlink = fs::metadata(&test_binary_hardlink).await.unwrap();
        assert!(meta_test_binary.is_file() && meta_test_binary_hardlink.is_file());
        // On Unix, hard links share the same inode and usually nlink >= 2.
        assert_eq!(meta_test_binary.ino(), meta_test_binary_hardlink.ino());

        // though destination already exists, it will be deleted
        // and rewrite
        assert!(unpack(data.as_slice(), destination).await.is_ok());
    }

    #[tokio::test]
    #[allow(
        deprecated,
        reason = "std::fs path timestamp setters require Rust 1.99"
    )]
    async fn test_unpack_layer_root_mtime() {
        let root_mtime = filetime::FileTime::from_unix_time(42_000, 0);
        let mut ar = Builder::new(Vec::new());
        let root_src = tempfile::tempdir().unwrap();
        let file_src = tempfile::tempdir().unwrap();

        filetime::set_file_mtime(root_src.path(), root_mtime).unwrap();
        ar.append_path_with_name(root_src.path(), ".")
            .await
            .unwrap();

        let file_path = file_src.path().join("file.txt");
        let mut f = File::create(&file_path).await.unwrap();
        f.write_all(b"data").await.unwrap();
        f.flush().await.unwrap();
        ar.append_file("file.txt", &mut File::open(&file_path).await.unwrap())
            .await
            .unwrap();

        let data = ar.into_inner().await.unwrap();
        let destination = tempfile::tempdir().unwrap().path().join("layer");
        unpack(data.as_slice(), &destination).await.unwrap();

        let metadata = fs::metadata(&destination).await.unwrap();
        let new_mtime = filetime::FileTime::from_last_modification_time(&metadata);
        assert_eq!(root_mtime, new_mtime);
    }

    #[rstest]
    #[case::absolute_link_target("/etc/os-release", true)]
    #[case::relative_escape_link_target("../../etc/os-release", false)]
    #[tokio::test]
    async fn test_unpack_hardlink_tar_cases(#[case] link_name: &str, #[case] expect_ok: bool) {
        let td = tempfile::tempdir().unwrap();
        let mut ar = Builder::new(Vec::new());

        // 1. Create a file, write content, add it to the archive as the link target.
        let source_file = td.path().join("os-release");
        let mut f = File::create(&source_file).await.unwrap();
        f.write_all(b"test-data\n").await.unwrap();
        f.flush().await.unwrap();
        ar.append_file(
            "etc/os-release",
            &mut File::open(&source_file).await.unwrap(),
        )
        .await
        .unwrap();

        // 2. Append a hardlink entry with case-provided link target.
        let link_entry_path = "etc/os-release.hardlink";

        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(EntryType::Link);
        hdr.set_link_name(link_name).unwrap();
        hdr.set_path(link_entry_path).unwrap();
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(20_000);
        hdr.set_cksum();
        ar.append(&hdr, empty()).await.unwrap();

        let data = ar.into_inner().await.unwrap();
        let destination = td.path().join("dest");
        let res = unpack(data.as_slice(), &destination).await;

        // 3. Assert unpack outcome and resulting paths under destination.
        let hardlink_path = destination.join(link_entry_path);
        if expect_ok {
            res.unwrap();
            let target = destination.join("etc/os-release");
            let target_meta = fs::metadata(&target).await.unwrap();
            let hardlink_meta = fs::metadata(&hardlink_path).await.unwrap();
            assert!(target_meta.is_file() && hardlink_meta.is_file());
            assert_eq!(target_meta.ino(), hardlink_meta.ino());
        } else {
            assert!(
                res.is_err(),
                "unpack should fail when hardlink target resolves outside the layer root: {res:?}"
            );
            assert!(
                fs::metadata(&hardlink_path).await.is_err(),
                "hardlink entry must not be created under destination"
            );
        }
    }

    /// `Header::set_path` rejects absolute names, so write the ustar name field directly.
    fn push_raw_entry(
        buf: &mut Vec<u8>,
        name: &str,
        kind: EntryType,
        mtime: u64,
        link: Option<&str>,
        data: &[u8],
    ) {
        assert!(
            name.len() < 100,
            "ustar name field is 100 bytes, got {name}"
        );
        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(kind);
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(mtime);
        if let Some(link) = link {
            hdr.set_link_name(link).unwrap();
        }
        hdr.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        hdr.set_cksum();
        buf.extend_from_slice(hdr.as_bytes());
        buf.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        buf.extend(std::iter::repeat_n(0u8, pad));
    }

    async fn assert_times(path: &Path, secs: i64, follow: bool) {
        let meta = if follow {
            fs::metadata(path).await.unwrap()
        } else {
            fs::symlink_metadata(path).await.unwrap()
        };
        assert_eq!(meta.atime(), secs, "atime of {}", path.display());
        assert_eq!(meta.mtime(), secs, "mtime of {}", path.display());
    }

    #[tokio::test]
    async fn test_unpack_absolute_entry_timestamps_stay_inside() {
        const ORIGINAL: i64 = 1_577_836_800;
        const ATTACKER: i64 = 1_234_567_890;

        let sandbox = tempfile::tempdir().unwrap();
        let outside = sandbox.path().join("outside");
        fs::create_dir(&outside).await.unwrap();

        let victim_file = outside.join("victim.txt");
        let victim_dir = outside.join("victim.dir");
        let victim_link = outside.join("victim.link");
        let victim_hard = outside.join("victim.hard");
        let original = filetime::FileTime::from_unix_time(ORIGINAL, 0);

        let mut host_file = File::create(&victim_file).await.unwrap();
        host_file.write_all(b"host-file").await.unwrap();
        host_file.flush().await.unwrap();
        drop(host_file);
        filetime::set_file_times(&victim_file, original, original).unwrap();

        fs::create_dir(&victim_dir).await.unwrap();
        filetime::set_file_times(&victim_dir, original, original).unwrap();

        fs::symlink("host-target", &victim_link).await.unwrap();
        filetime::set_symlink_file_times(&victim_link, original, original).unwrap();

        File::create(&victim_hard).await.unwrap();
        filetime::set_file_times(&victim_hard, original, original).unwrap();

        let mut archive = Vec::new();
        push_raw_entry(
            &mut archive,
            "inside.txt",
            EntryType::Regular,
            ATTACKER as u64,
            None,
            b"inside",
        );
        push_raw_entry(
            &mut archive,
            "payload",
            EntryType::Regular,
            ATTACKER as u64,
            None,
            b"payload",
        );
        push_raw_entry(
            &mut archive,
            &victim_file.display().to_string(),
            EntryType::Regular,
            ATTACKER as u64,
            None,
            b"layer-file",
        );
        push_raw_entry(
            &mut archive,
            &victim_dir.display().to_string(),
            EntryType::Directory,
            ATTACKER as u64,
            None,
            b"",
        );
        push_raw_entry(
            &mut archive,
            &victim_link.display().to_string(),
            EntryType::Symlink,
            ATTACKER as u64,
            Some("payload"),
            b"",
        );
        push_raw_entry(
            &mut archive,
            &victim_hard.display().to_string(),
            EntryType::Link,
            ATTACKER as u64,
            Some("payload"),
            b"",
        );

        let layer = sandbox.path().join("layer");
        unpack(archive.as_slice(), &layer).await.unwrap();

        assert_times(&victim_file, ORIGINAL, true).await;
        assert_times(&victim_dir, ORIGINAL, true).await;
        assert_times(&victim_link, ORIGINAL, false).await;
        assert_times(&victim_hard, ORIGINAL, true).await;

        let inside = |absolute: &Path| layer.join(absolute.strip_prefix("/").unwrap());
        assert_times(&layer.join("inside.txt"), ATTACKER, true).await;
        assert_times(&inside(&victim_file), ATTACKER, true).await;
        assert_times(&inside(&victim_dir), ATTACKER, true).await;
        assert_times(&inside(&victim_link), ATTACKER, false).await;
        assert_times(&inside(&victim_hard), ATTACKER, true).await;

        let host_bytes = fs::read(&victim_file).await.unwrap();
        assert_eq!(host_bytes, b"host-file");
    }
}
