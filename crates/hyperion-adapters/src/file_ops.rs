//! The file manager's tree operations: copy, pack into a .zip, unpack an
//! archive, change permissions.
//!
//! Everything here runs as root inside a tree the site user can write, and
//! unlike the single-entry calls in [`crate::files`] these walk many entries,
//! so there is time for that user to move things while the walk is under way.
//! For that reason nothing below reaches an entry by its path. The jail root
//! is opened once, and every step down from it is an `openat` with
//! `O_NOFOLLOW` on the directory descriptor already held: a symlink swapped
//! in at any level is an error or a skipped entry, never a way out.

// `st_mode` and `st_nlink` are narrower on macOS than on Linux; the casts
// that are needed on one are flagged as needless on the other.
#![allow(clippy::unnecessary_cast)]

use crate::files::safe_component;
use crate::AdapterError;
use rustix::fs::{AtFlags, FileType, Gid, Mode, OFlags, RawMode, Uid};
use std::ffi::{CStr, CString};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

type Res<T> = Result<T, AdapterError>;

/// The most entries one copy, permission change or download walks.
pub const MAX_TREE_ENTRIES: u64 = 200_000;
/// How deep a walk follows folders inside folders.
pub const MAX_TREE_DEPTH: usize = 64;
/// The largest .zip handed back: it travels in one RPC answer, like a
/// single downloaded file, so it has the same ceiling.
pub const MAX_ZIP_BYTES: u64 = crate::files::MAX_WRITE_BYTES;
/// The most file content read while packing, so a folder of highly
/// compressible data cannot keep a node busy for minutes.
pub const MAX_ZIP_INPUT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// The most an archive may unpack to.
pub const MAX_UNPACK_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// The most entries an archive may hold.
pub const MAX_UNPACK_ENTRIES: u64 = 200_000;

fn bad(msg: impl Into<String>) -> AdapterError {
    AdapterError::Other(msg.into())
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Never blocks on a FIFO the tenant put where a file was a moment ago.
fn read_flags() -> OFlags {
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
}

fn create_flags() -> OFlags {
    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn mode_of(bits: u32) -> Mode {
    Mode::from_bits_truncate((bits & 0o777) as RawMode)
}

fn kind_of(st: &rustix::fs::Stat) -> FileType {
    FileType::from_raw_mode(st.st_mode as RawMode)
}

fn perm_of(st: &rustix::fs::Stat) -> u32 {
    (st.st_mode as u32) & 0o777
}

fn cname(name: &str) -> Res<CString> {
    CString::new(name).map_err(|_| bad("invalid path (NUL byte)"))
}

/// A relative path as its components, each one checked. Empty is the root.
fn components(rel: &str) -> Res<Vec<String>> {
    let mut out = Vec::new();
    for raw in rel.split('/') {
        if raw.is_empty() {
            continue;
        }
        if !safe_component(raw) {
            return Err(bad(format!("invalid path component: {raw:?}")));
        }
        out.push(raw.to_string());
    }
    Ok(out)
}

/// The jail root, held open, and who the site's files belong to.
struct Jail {
    root: OwnedFd,
    /// The owner of the web root. Provisioning creates it as the site user,
    /// and that user cannot hand it to anyone else, so new entries are given
    /// to this uid and gid.
    owner: (u32, u32),
    /// Who this process is: what a just-created entry belongs to.
    euid: u32,
}

impl Jail {
    fn open(canon: &Path) -> Res<Jail> {
        let root = rustix::fs::openat(rustix::fs::CWD, canon, dir_flags(), Mode::empty())
            .map_err(|e| bad(format!("jail not accessible: {e}")))?;
        let st = rustix::fs::fstat(&root).map_err(|e| bad(format!("stat jail: {e}")))?;
        Ok(Jail {
            root,
            owner: (st.st_uid, st.st_gid),
            euid: rustix::process::geteuid().as_raw(),
        })
    }

    /// Open the folder `comps` names, one `openat` per step.
    fn dir(&self, comps: &[String]) -> Res<OwnedFd> {
        let mut cur = self
            .root
            .try_clone()
            .map_err(|e| bad(format!("dup: {e}")))?;
        for c in comps {
            cur = open_dir(cur.as_fd(), &cname(c)?)
                .map_err(|e| bad(format!("{c}: not a folder that can be opened ({e})")))?;
        }
        Ok(cur)
    }

    /// The folder an entry sits in, and the entry's name. The entry itself
    /// is not opened or followed.
    fn entry(&self, rel: &str) -> Res<(OwnedFd, CString, String)> {
        let mut comps = components(rel)?;
        let Some(name) = comps.pop() else {
            return Err(bad("the website's top folder itself cannot be used here"));
        };
        Ok((self.dir(&comps)?, cname(&name)?, name))
    }
}

/// The jail's real path, after the same refusals every other file call
/// makes: a web root, or the folder above it, that is a symlink.
async fn jail_root(jail: &Path) -> Res<PathBuf> {
    crate::files::resolve_inside_jail(jail, "").await
}

async fn blocking<T, F>(f: F) -> Res<T>
where
    T: Send + 'static,
    F: FnOnce() -> Res<T> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| bad(format!("file task: {e}")))?
}

fn open_dir(parent: BorrowedFd<'_>, name: &CStr) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(parent, name, dir_flags(), Mode::empty())
}

fn names_in(dir: &OwnedFd) -> Res<Vec<CString>> {
    let mut out = Vec::new();
    let rd = rustix::fs::Dir::read_from(dir).map_err(|e| bad(format!("read folder: {e}")))?;
    for entry in rd {
        let entry = entry.map_err(|e| bad(format!("read folder: {e}")))?;
        let n = entry.file_name();
        if n.to_bytes() == b"." || n.to_bytes() == b".." {
            continue;
        }
        out.push(n.to_owned());
    }
    Ok(out)
}

/// Hand a just-created file or folder to the site user, through its
/// descriptor.
fn give(fd: &OwnedFd, owner: (u32, u32)) -> Res<()> {
    let st = rustix::fs::fstat(fd).map_err(|e| bad(format!("stat: {e}")))?;
    if (st.st_uid, st.st_gid) == owner {
        return Ok(());
    }
    rustix::fs::fchown(
        fd,
        Some(Uid::from_raw(owner.0)),
        Some(Gid::from_raw(owner.1)),
    )
    .map_err(|e| bad(format!("hand over to the website's user: {e}")))
}

fn too_many(done: u64) -> AdapterError {
    bad(format!(
        "more than {MAX_TREE_ENTRIES} items; stopped after {done}. Do it folder by folder"
    ))
}

fn too_deep() -> AdapterError {
    bad(format!(
        "folders nested more than {MAX_TREE_DEPTH} deep; stopped there"
    ))
}

// ────────────────────────── permissions ──────────────────────────

/// What a permission change did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChmodOutcome {
    pub changed: u64,
    /// Links, special files and files with a second hard link met inside a
    /// folder: left as they were.
    pub skipped: u64,
}

/// Refuse anything beyond the nine read/write/run bits. A setuid or setgid
/// file in a tenant's tree, made by root on request, is a privilege handed
/// out; the sticky bit has no use on a website.
pub fn plain_mode(mode: u32) -> Res<u32> {
    if mode & !0o777 != 0 {
        return Err(bad(
            "only read, write and run permissions can be set here (three digits, 000 to 777)",
        ));
    }
    Ok(mode)
}

/// Set permissions on one entry: `file_mode` if it is a file, `dir_mode` if
/// it is a folder. With `recursive`, a folder's contents get the same
/// treatment all the way down. Symlinks are never followed and never changed.
pub async fn chmod_in_jail(
    jail: &Path,
    rel_path: &str,
    file_mode: u32,
    dir_mode: u32,
    recursive: bool,
) -> Res<ChmodOutcome> {
    let modes = (plain_mode(file_mode)?, plain_mode(dir_mode)?);
    let root = jail_root(jail).await?;
    let rel = rel_path.to_string();
    blocking(move || {
        let jail = Jail::open(&root)?;
        let (parent, name, _) = jail.entry(&rel)?;
        let mut out = ChmodOutcome::default();
        chmod_at(parent.as_fd(), &name, modes, recursive, 0, &mut out)?;
        Ok(out)
    })
    .await
}

fn chmod_at(
    parent: BorrowedFd<'_>,
    name: &CStr,
    modes: (u32, u32),
    recursive: bool,
    depth: usize,
    out: &mut ChmodOutcome,
) -> Res<()> {
    let top = depth == 0;
    let label = name.to_string_lossy().into_owned();
    // Inside a folder an entry that cannot be changed is passed over; the
    // one the operator named is a refusal with the reason.
    let pass = |out: &mut ChmodOutcome, why: &str| -> Res<()> {
        if top {
            return Err(bad(format!("{label}: {why}")));
        }
        out.skipped += 1;
        Ok(())
    };
    if out.changed + out.skipped >= MAX_TREE_ENTRIES {
        return Err(too_many(out.changed));
    }
    let st = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| bad(format!("{label}: {e}")))?;
    match kind_of(&st) {
        FileType::RegularFile => {
            let fd = match rustix::fs::openat(parent, name, read_flags(), Mode::empty()) {
                Ok(fd) => fd,
                Err(e) => return pass(out, &format!("cannot be opened ({e})")),
            };
            let st = rustix::fs::fstat(&fd).map_err(|e| bad(format!("{label}: {e}")))?;
            if kind_of(&st) != FileType::RegularFile {
                return pass(out, "only files and folders have permissions to change");
            }
            // A second name for a file is how a site user would aim this at
            // a file that is not theirs: link it into the tree and ask for
            // it to be made writable. Files only; every folder has two links.
            if st.st_nlink as u64 != 1 {
                return pass(
                    out,
                    "this file has a second name somewhere (a hard link), so it is left alone",
                );
            }
            rustix::fs::fchmod(&fd, mode_of(modes.0)).map_err(|e| bad(format!("{label}: {e}")))?;
            out.changed += 1;
        }
        FileType::Directory => {
            if depth > MAX_TREE_DEPTH {
                return Err(too_deep());
            }
            let fd = match open_dir(parent, name) {
                Ok(fd) => fd,
                Err(e) => return pass(out, &format!("cannot be opened ({e})")),
            };
            if recursive {
                for child in names_in(&fd)? {
                    chmod_at(fd.as_fd(), &child, modes, true, depth + 1, out)?;
                }
            }
            // After the contents: taking "enter" off a folder first would
            // lock the walk out of it.
            rustix::fs::fchmod(&fd, mode_of(modes.1)).map_err(|e| bad(format!("{label}: {e}")))?;
            out.changed += 1;
        }
        FileType::Symlink => return pass(out, "a link has no permissions of its own"),
        _ => return pass(out, "only files and folders have permissions to change"),
    }
    Ok(())
}

// ────────────────────────────── copy ──────────────────────────────

/// What a copy did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopyOutcome {
    /// Files, folders and links created.
    pub copied: u64,
    /// Special files, and files with a second hard link, met inside a
    /// folder: not copied.
    pub skipped: u64,
}

/// Copy one file, folder or link to a name that is not taken yet.
///
/// A link is copied as a link: what it points at is never read, so a link
/// out of the website cannot pull anything in. The copy belongs to the site
/// user. A folder is built closed (root only) and opened up from the inside
/// out as each level is finished, so nobody else can step into it half-made.
pub async fn copy_in_jail(jail: &Path, from: &str, to: &str) -> Res<CopyOutcome> {
    let from_c = components(from)?;
    let to_c = components(to)?;
    if from_c.is_empty() || to_c.is_empty() {
        return Err(bad("copy: empty path"));
    }
    if to_c == from_c {
        return Err(bad("the copy would land on the original"));
    }
    if to_c.len() > from_c.len() && to_c[..from_c.len()] == from_c[..] {
        return Err(bad("a folder cannot be copied into itself"));
    }
    let root = jail_root(jail).await?;
    let (from, to) = (from.to_string(), to.to_string());
    blocking(move || {
        let jail = Jail::open(&root)?;
        let (src_parent, src_name, _) = jail.entry(&from)?;
        let (dst_parent, dst_name, _) = jail.entry(&to)?;
        if rustix::fs::statat(&dst_parent, &dst_name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
            return Err(bad("destination already exists"));
        }
        let mut out = CopyOutcome::default();
        let r = copy_at(
            &jail,
            src_parent.as_fd(),
            &src_name,
            dst_parent.as_fd(),
            &dst_name,
            0,
            &mut out,
        );
        if r.is_err() {
            // Half a copy looks like a whole one in a listing. What was
            // made so far is still root's own, so taking it back is safe.
            remove_own(&jail, dst_parent.as_fd(), &dst_name);
        }
        r.map(|()| out)
    })
    .await
}

fn copy_at(
    jail: &Jail,
    src_parent: BorrowedFd<'_>,
    src_name: &CStr,
    dst_parent: BorrowedFd<'_>,
    dst_name: &CStr,
    depth: usize,
    out: &mut CopyOutcome,
) -> Res<()> {
    let top = depth == 0;
    let label = src_name.to_string_lossy().into_owned();
    let pass = |out: &mut CopyOutcome, why: &str| -> Res<()> {
        if top {
            return Err(bad(format!("{label}: {why}")));
        }
        out.skipped += 1;
        Ok(())
    };
    if out.copied + out.skipped >= MAX_TREE_ENTRIES {
        return Err(too_many(out.copied));
    }
    let st = rustix::fs::statat(src_parent, src_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
        if top && e == rustix::io::Errno::NOENT {
            bad("source does not exist")
        } else {
            bad(format!("{label}: {e}"))
        }
    })?;
    match kind_of(&st) {
        FileType::RegularFile => {
            let src = match rustix::fs::openat(src_parent, src_name, read_flags(), Mode::empty()) {
                Ok(fd) => fd,
                Err(e) => return pass(out, &format!("cannot be opened ({e})")),
            };
            let st = rustix::fs::fstat(&src).map_err(|e| bad(format!("{label}: {e}")))?;
            if kind_of(&st) != FileType::RegularFile {
                return pass(out, "not a file that can be copied");
            }
            // Root reads here. A file linked in from outside the website
            // would come back as a copy the site user owns.
            if st.st_nlink as u64 != 1 {
                return pass(
                    out,
                    "this file has a second name somewhere (a hard link), so it is not copied",
                );
            }
            let dst = rustix::fs::openat(dst_parent, dst_name, create_flags(), mode_of(0o600))
                .map_err(|e| bad(format!("{label}: create the copy: {e}")))?;
            let mut r = std::fs::File::from(src);
            let mut w = std::fs::File::from(dst);
            std::io::copy(&mut r, &mut w).map_err(|e| bad(format!("{label}: {e}")))?;
            let dst = OwnedFd::from(w);
            give(&dst, jail.owner)?;
            rustix::fs::fchmod(&dst, mode_of(perm_of(&st)))
                .map_err(|e| bad(format!("{label}: {e}")))?;
            out.copied += 1;
        }
        FileType::Directory => {
            if depth > MAX_TREE_DEPTH {
                return Err(too_deep());
            }
            let src = match open_dir(src_parent, src_name) {
                Ok(fd) => fd,
                Err(e) => return pass(out, &format!("cannot be opened ({e})")),
            };
            let st = rustix::fs::fstat(&src).map_err(|e| bad(format!("{label}: {e}")))?;
            let dst = make_own_dir(jail, dst_parent, dst_name, 0o700)?
                .ok_or_else(|| bad(format!("{label}: the destination changed while copying")))?;
            for child in names_in(&src)? {
                copy_at(
                    jail,
                    src.as_fd(),
                    &child,
                    dst.as_fd(),
                    &child,
                    depth + 1,
                    out,
                )?;
            }
            give(&dst, jail.owner)?;
            rustix::fs::fchmod(&dst, mode_of(perm_of(&st)))
                .map_err(|e| bad(format!("{label}: {e}")))?;
            out.copied += 1;
        }
        FileType::Symlink => {
            let target = rustix::fs::readlinkat(src_parent, src_name, Vec::new())
                .map_err(|e| bad(format!("{label}: {e}")))?;
            rustix::fs::symlinkat(&target, dst_parent, dst_name)
                .map_err(|e| bad(format!("{label}: create the link: {e}")))?;
            // Below the top the folder is still root's alone, so the name
            // can only be the link just made. At the top it sits in a folder
            // the site user writes; there the link stays as created instead
            // of a chown by name that could land on something swapped in.
            if !top {
                let _ = rustix::fs::chownat(
                    dst_parent,
                    dst_name,
                    Some(Uid::from_raw(jail.owner.0)),
                    Some(Gid::from_raw(jail.owner.1)),
                    AtFlags::SYMLINK_NOFOLLOW,
                );
            }
            out.copied += 1;
        }
        _ => return pass(out, "not a file, folder or link"),
    }
    Ok(())
}

/// Create a folder and open it, making sure the thing opened is the folder
/// just made. `None` when the name now holds a folder that is not ours:
/// the site user put another one there in between.
fn make_own_dir(
    jail: &Jail,
    parent: BorrowedFd<'_>,
    name: &CStr,
    mode: u32,
) -> Res<Option<OwnedFd>> {
    let label = name.to_string_lossy();
    rustix::fs::mkdirat(parent, name, mode_of(mode))
        .map_err(|e| bad(format!("{label}: create the folder: {e}")))?;
    let fd = open_dir(parent, name).map_err(|e| bad(format!("{label}: {e}")))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| bad(format!("{label}: {e}")))?;
    Ok((st.st_uid == jail.euid).then_some(fd))
}

/// Remove what a failed copy left at `name`, as long as it is still this
/// process's own. Best-effort.
fn remove_own(jail: &Jail, parent: BorrowedFd<'_>, name: &CStr) {
    let Ok(st) = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return;
    };
    if st.st_uid != jail.euid {
        return;
    }
    if kind_of(&st) != FileType::Directory {
        let _ = rustix::fs::unlinkat(parent, name, AtFlags::empty());
        return;
    }
    if let Ok(fd) = open_dir(parent, name) {
        if let Ok(children) = names_in(&fd) {
            for c in children {
                remove_own(jail, fd.as_fd(), &c);
            }
        }
    }
    let _ = rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR);
}

// ────────────────────────── pack into a .zip ──────────────────────────

const ZIP_FULL: &str = "zip-output-cap";

/// The archive being built, refusing to grow past the cap.
struct Capped {
    inner: std::io::Cursor<Vec<u8>>,
    cap: u64,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.inner.position() + buf.len() as u64 > self.cap {
            return Err(std::io::Error::other(ZIP_FULL));
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Capped {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

struct Packer {
    zip: zip::ZipWriter<Capped>,
    entries: u64,
    read: u64,
}

fn zip_err(e: impl std::fmt::Display) -> AdapterError {
    let s = e.to_string();
    if s.contains(ZIP_FULL) {
        bad(format!(
            "this is more than fits in one download ({} MiB packed). Download smaller folders one at a time, or take a backup",
            MAX_ZIP_BYTES / (1024 * 1024)
        ))
    } else {
        bad(format!("pack: {s}"))
    }
}

/// Pack files and folders into one .zip, in memory. Each path becomes a
/// top-level entry under its own name; folders go in with everything inside.
/// Links and special files are left out: a link's target may be outside the
/// website, and it is never read.
pub async fn zip_in_jail(jail: &Path, paths: &[String]) -> Res<Vec<u8>> {
    if paths.is_empty() {
        return Err(bad("nothing to pack"));
    }
    let root = jail_root(jail).await?;
    let paths = paths.to_vec();
    blocking(move || {
        let jail = Jail::open(&root)?;
        let mut p = Packer {
            zip: zip::ZipWriter::new(Capped {
                inner: std::io::Cursor::new(Vec::new()),
                cap: MAX_ZIP_BYTES,
            }),
            entries: 0,
            read: 0,
        };
        let mut taken = std::collections::HashSet::new();
        for rel in &paths {
            let (parent, name, shown) = jail.entry(rel)?;
            if !taken.insert(shown.clone()) {
                return Err(bad(format!("{shown} was chosen twice")));
            }
            if rustix::fs::statat(&parent, &name, AtFlags::SYMLINK_NOFOLLOW).is_err() {
                return Err(bad(format!("{shown} does not exist")));
            }
            pack_at(&mut p, parent.as_fd(), &name, &shown, 0)?;
        }
        if p.entries == 0 {
            return Err(bad(
                "nothing here can be packed: links and special files are left out",
            ));
        }
        let done = p.zip.finish().map_err(zip_err)?;
        Ok(done.inner.into_inner())
    })
    .await
}

fn pack_at(
    p: &mut Packer,
    parent: BorrowedFd<'_>,
    name: &CStr,
    zip_path: &str,
    depth: usize,
) -> Res<()> {
    use zip::write::SimpleFileOptions;
    if p.entries >= MAX_TREE_ENTRIES {
        return Err(too_many(p.entries));
    }
    let Ok(st) = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) else {
        return Ok(());
    };
    match kind_of(&st) {
        FileType::RegularFile => {
            let Ok(fd) = rustix::fs::openat(parent, name, read_flags(), Mode::empty()) else {
                return Ok(());
            };
            let st = rustix::fs::fstat(&fd).map_err(|e| bad(format!("{zip_path}: {e}")))?;
            if kind_of(&st) != FileType::RegularFile {
                return Ok(());
            }
            let opts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(perm_of(&st));
            p.zip.start_file(zip_path, opts).map_err(zip_err)?;
            let left = MAX_ZIP_INPUT_BYTES.saturating_sub(p.read);
            let mut r = std::fs::File::from(fd).take(left + 1);
            let n = std::io::copy(&mut r, &mut p.zip).map_err(zip_err)?;
            p.read += n;
            if p.read > MAX_ZIP_INPUT_BYTES {
                return Err(zip_err(ZIP_FULL));
            }
            p.entries += 1;
        }
        FileType::Directory => {
            if depth > MAX_TREE_DEPTH {
                return Err(too_deep());
            }
            let Ok(fd) = open_dir(parent, name) else {
                return Ok(());
            };
            let opts = SimpleFileOptions::default().unix_permissions(perm_of(&st));
            p.zip
                .add_directory(format!("{zip_path}/"), opts)
                .map_err(zip_err)?;
            p.entries += 1;
            for child in names_in(&fd)? {
                let child_path = format!("{zip_path}/{}", child.to_string_lossy());
                pack_at(p, fd.as_fd(), &child, &child_path, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

// ─────────────────────────── unpack ───────────────────────────

/// What unpacking an archive did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnpackOutcome {
    pub files: u64,
    pub dirs: u64,
    /// Entries whose name was already taken, left as they were.
    pub skipped: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveKind {
    Zip,
    Tar,
    TarGz,
}

/// Which archive a file name says it is, or `None` for anything else.
pub fn is_archive_name(name: &str) -> bool {
    archive_kind(name).is_some()
}

fn archive_kind(name: &str) -> Option<ArchiveKind> {
    let n = name.to_ascii_lowercase();
    if n.ends_with(".zip") {
        Some(ArchiveKind::Zip)
    } else if n.ends_with(".tar.gz") || n.ends_with(".tgz") {
        Some(ArchiveKind::TarGz)
    } else if n.ends_with(".tar") {
        Some(ArchiveKind::Tar)
    } else {
        None
    }
}

enum Member {
    File { exec: bool },
    Dir,
    Link { target: String },
}

/// One entry of an archive, already judged safe to create.
struct Planned {
    comps: Vec<String>,
    member: Member,
}

enum RawKind {
    File,
    Dir,
    Symlink(Vec<u8>),
    /// Carries nothing to create (a tar's global header).
    Nothing,
    /// A hard link, a device, a FIFO.
    Refused(&'static str),
}

/// Judge one archive entry. Anything that would land outside the folder
/// being unpacked into is an error for the whole archive: such a name is
/// not an accident, and an archive that carries one is not to be trusted
/// for the rest of its contents either.
fn plan(path: &[u8], kind: RawKind, mode: u32) -> Res<Option<Planned>> {
    let shown = String::from_utf8_lossy(path).into_owned();
    let Ok(path) = std::str::from_utf8(path) else {
        return Err(bad(format!(
            "the archive holds a name that is not readable text: {shown}"
        )));
    };
    if path.starts_with('/') {
        return Err(bad(format!(
            "the archive holds a path from the top of the disk ({shown}), refused"
        )));
    }
    let mut comps = Vec::new();
    for c in path.split('/') {
        if c.is_empty() || c == "." {
            continue;
        }
        if c == ".." {
            return Err(bad(format!(
                "the archive holds a path that climbs out of its folder ({shown}), refused"
            )));
        }
        if !safe_component(c) {
            return Err(bad(format!(
                "the archive holds a name that cannot be used ({shown}), refused"
            )));
        }
        comps.push(c.to_string());
    }
    let member = match kind {
        RawKind::Nothing => return Ok(None),
        RawKind::Refused(what) => {
            return Err(bad(format!("the archive holds {what} ({shown}), refused")))
        }
        RawKind::File => Member::File {
            exec: mode & 0o111 != 0,
        },
        RawKind::Dir => Member::Dir,
        RawKind::Symlink(target) => {
            let Ok(target) = String::from_utf8(target) else {
                return Err(bad(format!(
                    "the archive holds a link with an unreadable target ({shown}), refused"
                )));
            };
            // Followed on paper from the folder the link sits in: it may
            // wander, but never above the folder being unpacked into.
            let mut at = comps.len().saturating_sub(1);
            let outside = target.starts_with('/')
                || target.contains('\0')
                || target.split('/').any(|c| match c {
                    "" | "." => false,
                    ".." => {
                        if at == 0 {
                            return true;
                        }
                        at -= 1;
                        false
                    }
                    _ => {
                        at += 1;
                        false
                    }
                });
            if outside || target.is_empty() {
                return Err(bad(format!(
                    "the archive holds a link that points outside its folder ({shown} -> {target}), refused"
                )));
            }
            Member::Link { target }
        }
    };
    if comps.is_empty() {
        // "./" — the folder itself.
        return Ok(None);
    }
    Ok(Some(Planned { comps, member }))
}

/// Call `f` for every entry of the archive, in order.
fn each_member(
    kind: ArchiveKind,
    file: &std::fs::File,
    f: &mut dyn FnMut(Planned, &mut dyn Read) -> Res<()>,
) -> Res<()> {
    let mut seen = 0u64;
    let count = |seen: &mut u64| -> Res<()> {
        *seen += 1;
        if *seen > MAX_UNPACK_ENTRIES {
            return Err(bad(format!(
                "the archive holds more than {MAX_UNPACK_ENTRIES} entries, refused"
            )));
        }
        Ok(())
    };
    let mut src = file;
    src.seek(std::io::SeekFrom::Start(0))
        .map_err(|e| bad(format!("read the archive: {e}")))?;
    if kind == ArchiveKind::Zip {
        let mut ar = zip::ZipArchive::new(src)
            .map_err(|e| bad(format!("this is not a .zip that can be read: {e}")))?;
        for i in 0..ar.len() {
            count(&mut seen)?;
            let mut m = ar
                .by_index(i)
                .map_err(|e| bad(format!("read the archive: {e}")))?;
            let mode = m.unix_mode().unwrap_or(0);
            let raw = if mode & 0o170000 == 0o120000 {
                let mut target = Vec::new();
                (&mut m)
                    .take(4096)
                    .read_to_end(&mut target)
                    .map_err(|e| bad(format!("read the archive: {e}")))?;
                RawKind::Symlink(target)
            } else if m.is_dir() {
                RawKind::Dir
            } else {
                RawKind::File
            };
            let name = m.name().as_bytes().to_vec();
            if let Some(p) = plan(&name, raw, mode)? {
                f(p, &mut m)?;
            }
        }
        return Ok(());
    }
    let reader: Box<dyn Read + '_> = match kind {
        ArchiveKind::TarGz => Box::new(flate2::read::MultiGzDecoder::new(src)),
        _ => Box::new(src),
    };
    let mut ar = tar::Archive::new(reader);
    let entries = ar
        .entries()
        .map_err(|e| bad(format!("this is not an archive that can be read: {e}")))?;
    for entry in entries {
        count(&mut seen)?;
        let mut entry =
            entry.map_err(|e| bad(format!("this is not an archive that can be read: {e}")))?;
        let path = entry.path_bytes().into_owned();
        let mode = entry.header().mode().unwrap_or(0);
        let raw = match entry.header().entry_type() {
            tar::EntryType::Regular | tar::EntryType::Continuous => RawKind::File,
            tar::EntryType::Directory => RawKind::Dir,
            tar::EntryType::Symlink => RawKind::Symlink(
                entry
                    .link_name_bytes()
                    .map(|b| b.into_owned())
                    .unwrap_or_default(),
            ),
            tar::EntryType::XGlobalHeader
            | tar::EntryType::XHeader
            | tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink => RawKind::Nothing,
            tar::EntryType::Link => RawKind::Refused("a hard link"),
            _ => RawKind::Refused("a device or another special file"),
        };
        if let Some(p) = plan(&path, raw, mode)? {
            f(p, &mut entry)?;
        }
    }
    Ok(())
}

struct Unpacker<'a> {
    jail: &'a Jail,
    dest: BorrowedFd<'a>,
    overwrite: bool,
    out: UnpackOutcome,
    written: u64,
    /// The folder the previous entry went into: archives list a folder's
    /// files together, so this saves walking down again for each one.
    last: Option<(Vec<String>, OwnedFd)>,
}

impl Unpacker<'_> {
    /// Open the folder `comps` names below the destination, creating what
    /// is missing. Existing folders are entered only if they are real
    /// folders: a link in the way, whoever put it there, stops the unpack.
    fn folder(&mut self, comps: &[String]) -> Res<OwnedFd> {
        if let Some((have, fd)) = &self.last {
            if have == comps {
                return fd.try_clone().map_err(|e| bad(format!("dup: {e}")));
            }
        }
        let mut cur = self
            .dest
            .try_clone_to_owned()
            .map_err(|e| bad(format!("dup: {e}")))?;
        for c in comps {
            let name = cname(c)?;
            cur = match open_dir(cur.as_fd(), &name) {
                Ok(fd) => fd,
                Err(e) if e == rustix::io::Errno::NOENT => {
                    // Not ours any more means the site user swapped another
                    // folder in: it is used as found and not handed over.
                    let (fd, ours) = match make_own_dir(self.jail, cur.as_fd(), &name, 0o755)? {
                        Some(fd) => (fd, true),
                        None => (
                            open_dir(cur.as_fd(), &name).map_err(|e| bad(format!("{c}: {e}")))?,
                            false,
                        ),
                    };
                    if ours {
                        give(&fd, self.jail.owner)?;
                        self.out.dirs += 1;
                    }
                    fd
                }
                Err(_) => {
                    return Err(bad(format!(
                        "{c} is in the way: it is not a folder, so nothing can be unpacked into it"
                    )))
                }
            };
        }
        self.last = Some((
            comps.to_vec(),
            cur.try_clone().map_err(|e| bad(format!("dup: {e}")))?,
        ));
        Ok(cur)
    }

    /// Make room for `name`, or report that it stays. `Ok(false)` = skip.
    fn clear(&mut self, parent: BorrowedFd<'_>, name: &CStr, shown: &str) -> Res<bool> {
        let Ok(st) = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) else {
            return Ok(true);
        };
        if kind_of(&st) == FileType::Directory {
            return Err(bad(format!(
                "{shown}: a folder with this name is in the way"
            )));
        }
        if !self.overwrite {
            self.out.skipped += 1;
            return Ok(false);
        }
        // Removes the name, whatever it is: a link goes, its target stays.
        rustix::fs::unlinkat(parent, name, AtFlags::empty())
            .map_err(|e| bad(format!("{shown}: replace: {e}")))?;
        Ok(true)
    }

    fn put(&mut self, p: Planned, data: &mut dyn Read) -> Res<()> {
        let shown = p.comps.join("/");
        match p.member {
            Member::Dir => {
                self.folder(&p.comps)?;
            }
            Member::File { exec } => {
                // `plan` never hands over an empty path.
                let Some((name, dirs)) = p.comps.split_last() else {
                    return Ok(());
                };
                let parent = self.folder(dirs)?;
                let name = cname(name)?;
                if !self.clear(parent.as_fd(), &name, &shown)? {
                    return Ok(());
                }
                let fd = rustix::fs::openat(&parent, &name, create_flags(), mode_of(0o600))
                    .map_err(|e| bad(format!("{shown}: {e}")))?;
                let mut w = std::fs::File::from(fd);
                let left = MAX_UNPACK_BYTES.saturating_sub(self.written);
                let n = std::io::copy(&mut data.take(left + 1), &mut w)
                    .map_err(|e| bad(format!("{shown}: {e}")))?;
                self.written += n;
                let fd = OwnedFd::from(w);
                give(&fd, self.jail.owner)?;
                // The archive's own modes are not taken over: no setuid, no
                // world-writable. "Can be run" is the one thing kept.
                rustix::fs::fchmod(&fd, mode_of(if exec { 0o755 } else { 0o644 }))
                    .map_err(|e| bad(format!("{shown}: {e}")))?;
                if self.written > MAX_UNPACK_BYTES {
                    return Err(bad(format!(
                        "the archive unpacks to more than {} GiB; stopped",
                        MAX_UNPACK_BYTES / (1024 * 1024 * 1024)
                    )));
                }
                self.out.files += 1;
            }
            Member::Link { target } => {
                // `plan` never hands over an empty path.
                let Some((name, dirs)) = p.comps.split_last() else {
                    return Ok(());
                };
                let parent = self.folder(dirs)?;
                let name = cname(name)?;
                if !self.clear(parent.as_fd(), &name, &shown)? {
                    return Ok(());
                }
                rustix::fs::symlinkat(target.as_str(), &parent, &name)
                    .map_err(|e| bad(format!("{shown}: {e}")))?;
                self.out.files += 1;
            }
        }
        Ok(())
    }
}

/// Unpack the archive at `rel_path` (.zip, .tar.gz, .tgz, .tar) into the
/// folder it sits in.
///
/// The archive is read twice. The first pass creates nothing and refuses the
/// whole archive for any entry that would land outside that folder: a path
/// from the top of the disk, one with `..`, a link pointing out, a hard
/// link, a device. Only then are entries created, each by descriptor from
/// the folder held open, exclusively, and handed to the site user. A name
/// that is taken is left alone unless `overwrite`.
pub async fn unpack_in_jail(jail: &Path, rel_path: &str, overwrite: bool) -> Res<UnpackOutcome> {
    let root = jail_root(jail).await?;
    let rel = rel_path.to_string();
    blocking(move || {
        let jail = Jail::open(&root)?;
        let (dest, name, shown) = jail.entry(&rel)?;
        let Some(kind) = archive_kind(&shown) else {
            return Err(bad(
                "this is not an archive that can be unpacked here (.zip, .tar.gz, .tgz or .tar)",
            ));
        };
        let fd = rustix::fs::openat(&dest, &name, read_flags(), Mode::empty())
            .map_err(|e| bad(format!("{shown}: {e}")))?;
        let st = rustix::fs::fstat(&fd).map_err(|e| bad(format!("{shown}: {e}")))?;
        if kind_of(&st) != FileType::RegularFile {
            return Err(bad(format!("{shown} is not a file")));
        }
        let file = std::fs::File::from(fd);
        each_member(kind, &file, &mut |_, _| Ok(()))?;
        let mut u = Unpacker {
            jail: &jail,
            dest: dest.as_fd(),
            overwrite,
            out: UnpackOutcome::default(),
            written: 0,
            last: None,
        };
        let r = each_member(kind, &file, &mut |p, data| u.put(p, data));
        let out = u.out;
        r.map_err(|e| {
            let text = e.to_string();
            let text = text.strip_prefix("other: ").unwrap_or(&text);
            bad(format!(
                "{text}. Stopped there: {} file(s) had been unpacked and are still in the folder",
                out.files
            ))
        })?;
        Ok(out)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p)
            .expect("stat")
            .permissions()
            .mode()
            & 0o7777
    }

    fn tree() -> tempfile::TempDir {
        let d = tempfile::tempdir().expect("tmp");
        let r = d.path();
        std::fs::create_dir_all(r.join("site/inner")).expect("mkdir");
        std::fs::write(r.join("site/a.txt"), "alpha").expect("write");
        std::fs::write(r.join("site/inner/b.php"), "<?php").expect("write");
        d
    }

    /// A tar with one entry of each given (path, type, link target).
    fn tar_of(entries: &[(&str, tar::EntryType, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, kind, link) in entries {
            let mut h = tar::Header::new_gnu();
            // Written straight into the header: `set_path` would refuse the
            // hostile names these tests exist for.
            let name = path.as_bytes();
            h.as_old_mut().name[..name.len()].copy_from_slice(name);
            h.set_entry_type(*kind);
            h.set_mode(0o4777);
            let body: &[u8] = if *kind == tar::EntryType::Regular {
                b"body"
            } else {
                b""
            };
            h.set_size(body.len() as u64);
            if !link.is_empty() {
                let l = link.as_bytes();
                h.as_old_mut().linkname[..l.len()].copy_from_slice(l);
            }
            h.set_cksum();
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(body);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let o = zip::write::SimpleFileOptions::default();
        for (name, body) in entries {
            if name.ends_with('/') {
                w.add_directory(*name, o).expect("dir");
            } else {
                w.start_file(*name, o).expect("start");
                w.write_all(body).expect("body");
            }
        }
        w.finish().expect("finish").into_inner()
    }

    // ── permissions ──

    #[tokio::test]
    async fn chmod_sets_one_file_and_refuses_special_bits() {
        let d = tree();
        let out = chmod_in_jail(d.path(), "site/a.txt", 0o600, 0o700, false)
            .await
            .expect("chmod");
        assert_eq!(out.changed, 1);
        assert_eq!(mode(&d.path().join("site/a.txt")), 0o600);
        for special in [0o4755, 0o2755, 0o1777, 0o10644] {
            let r = chmod_in_jail(d.path(), "site/a.txt", special, 0o755, false).await;
            assert!(r.is_err(), "{special:o} must be refused");
            let r = chmod_in_jail(d.path(), "site", 0o644, special, false).await;
            assert!(r.is_err(), "{special:o} must be refused for folders");
        }
        assert_eq!(mode(&d.path().join("site/a.txt")), 0o600, "untouched");
    }

    #[tokio::test]
    async fn chmod_on_a_folder_alone_leaves_its_contents() {
        let d = tree();
        chmod_in_jail(d.path(), "site", 0o600, 0o750, false)
            .await
            .expect("chmod");
        assert_eq!(mode(&d.path().join("site")), 0o750);
        assert_eq!(mode(&d.path().join("site/a.txt")), 0o644);
    }

    #[tokio::test]
    async fn chmod_recursive_gives_files_and_folders_their_own_mode() {
        let d = tree();
        let out = chmod_in_jail(d.path(), "site", 0o640, 0o750, true)
            .await
            .expect("chmod");
        assert_eq!(out.changed, 4);
        assert_eq!(mode(&d.path().join("site")), 0o750);
        assert_eq!(mode(&d.path().join("site/inner")), 0o750);
        assert_eq!(mode(&d.path().join("site/a.txt")), 0o640);
        assert_eq!(mode(&d.path().join("site/inner/b.php")), 0o640);
    }

    #[tokio::test]
    async fn chmod_never_follows_a_link_out_of_the_website() {
        let outside = tempfile::tempdir().expect("tmp");
        let victim = outside.path().join("victim");
        std::fs::write(&victim, "x").expect("write");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let vdir = outside.path().join("vdir");
        std::fs::create_dir(&vdir).expect("mkdir");
        std::fs::set_permissions(&vdir, std::fs::Permissions::from_mode(0o700)).expect("chmod");

        let d = tree();
        std::os::unix::fs::symlink(&victim, d.path().join("site/link")).expect("ln");
        std::os::unix::fs::symlink(&vdir, d.path().join("site/dirlink")).expect("ln");
        // Named directly: refused.
        assert!(chmod_in_jail(d.path(), "site/link", 0o666, 0o777, false)
            .await
            .is_err());
        // Through a linked folder: refused.
        assert!(
            chmod_in_jail(d.path(), "site/dirlink/x", 0o666, 0o777, false)
                .await
                .is_err()
        );
        // Met inside a folder: passed over, and counted.
        let out = chmod_in_jail(d.path(), "site", 0o666, 0o777, true)
            .await
            .expect("chmod");
        assert_eq!(out.skipped, 2);
        assert_eq!(mode(&victim), 0o600);
        assert_eq!(mode(&vdir), 0o700);
    }

    #[tokio::test]
    async fn chmod_refuses_traversal_the_root_and_hard_links() {
        let d = tree();
        for bad_path in ["../x", "site/../../x", "", "/"] {
            assert!(
                chmod_in_jail(d.path(), bad_path, 0o644, 0o755, true)
                    .await
                    .is_err(),
                "{bad_path:?}"
            );
        }
        // A second name for a file outside the tree.
        let outside = tempfile::tempdir_in(d.path().parent().expect("parent")).expect("tmp");
        let victim = outside.path().join("victim");
        std::fs::write(&victim, "x").expect("write");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        if std::fs::hard_link(&victim, d.path().join("site/hard")).is_ok() {
            assert!(chmod_in_jail(d.path(), "site/hard", 0o666, 0o777, false)
                .await
                .is_err());
            let out = chmod_in_jail(d.path(), "site", 0o666, 0o777, true)
                .await
                .expect("chmod");
            assert_eq!(out.skipped, 1);
            assert_eq!(mode(&victim), 0o600);
        }
    }

    // ── copy ──

    #[tokio::test]
    async fn copy_duplicates_a_file_with_its_mode() {
        let d = tree();
        std::fs::set_permissions(
            d.path().join("site/a.txt"),
            std::fs::Permissions::from_mode(0o640),
        )
        .expect("chmod");
        let out = copy_in_jail(d.path(), "site/a.txt", "site/inner/a copy.txt")
            .await
            .expect("copy");
        assert_eq!(out.copied, 1);
        let copy = d.path().join("site/inner/a copy.txt");
        assert_eq!(std::fs::read_to_string(&copy).expect("read"), "alpha");
        assert_eq!(mode(&copy), 0o640);
        assert!(d.path().join("site/a.txt").exists(), "the original stays");
    }

    #[tokio::test]
    async fn copy_duplicates_a_folder_with_everything_inside() {
        let d = tree();
        std::fs::set_permissions(
            d.path().join("site/inner"),
            std::fs::Permissions::from_mode(0o750),
        )
        .expect("chmod");
        let out = copy_in_jail(d.path(), "site", "site2").await.expect("copy");
        assert_eq!(out.copied, 4);
        assert_eq!(
            std::fs::read_to_string(d.path().join("site2/inner/b.php")).expect("read"),
            "<?php"
        );
        assert_eq!(mode(&d.path().join("site2/inner")), 0o750);
        assert_eq!(mode(&d.path().join("site2")), 0o755, "opened up at the end");
    }

    #[tokio::test]
    async fn copy_refuses_a_taken_name_itself_and_its_own_inside() {
        let d = tree();
        assert!(copy_in_jail(d.path(), "site/a.txt", "site/inner")
            .await
            .is_err());
        assert!(copy_in_jail(d.path(), "site", "site").await.is_err());
        assert!(copy_in_jail(d.path(), "site", "site/inner/again")
            .await
            .is_err());
        assert!(copy_in_jail(d.path(), "site/nope", "site/x").await.is_err());
        assert!(copy_in_jail(d.path(), "site/a.txt", "../a.txt")
            .await
            .is_err());
        assert!(copy_in_jail(d.path(), "../a.txt", "site/z").await.is_err());
        assert!(!d.path().join("site/inner/again").exists());
    }

    #[tokio::test]
    async fn copy_takes_a_link_as_a_link_and_never_reads_through_it() {
        let outside = tempfile::tempdir().expect("tmp");
        std::fs::create_dir(outside.path().join("secrets")).expect("mkdir");
        std::fs::write(outside.path().join("secrets/key"), "private").expect("write");
        std::fs::write(outside.path().join("passwd"), "private").expect("write");

        let d = tree();
        std::os::unix::fs::symlink(
            outside.path().join("secrets"),
            d.path().join("site/dirlink"),
        )
        .expect("ln");
        std::os::unix::fs::symlink(outside.path().join("passwd"), d.path().join("site/link"))
            .expect("ln");
        copy_in_jail(d.path(), "site", "copy").await.expect("copy");
        for l in ["copy/dirlink", "copy/link"] {
            let md = std::fs::symlink_metadata(d.path().join(l)).expect("stat");
            assert!(md.file_type().is_symlink(), "{l} must still be a link");
        }
        // Through a linked folder, either end: refused.
        assert!(copy_in_jail(d.path(), "site/dirlink/key", "site/stolen")
            .await
            .is_err());
        assert!(copy_in_jail(d.path(), "site/a.txt", "site/dirlink/planted")
            .await
            .is_err());
        assert!(!outside.path().join("secrets/planted").exists());
    }

    // ── pack ──

    #[tokio::test]
    async fn zip_packs_folders_and_files_and_leaves_links_out() {
        let outside = tempfile::tempdir().expect("tmp");
        std::fs::write(outside.path().join("passwd"), "private").expect("write");
        let d = tree();
        std::os::unix::fs::symlink(outside.path().join("passwd"), d.path().join("site/link"))
            .expect("ln");
        std::fs::write(d.path().join("top.txt"), "top").expect("write");
        let bytes = zip_in_jail(d.path(), &["site".into(), "top.txt".into()])
            .await
            .expect("zip");
        let mut ar = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("open");
        let mut names: Vec<String> = (0..ar.len())
            .map(|i| ar.by_index(i).expect("entry").name().to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "site/",
                "site/a.txt",
                "site/inner/",
                "site/inner/b.php",
                "top.txt"
            ]
        );
        let mut body = String::new();
        ar.by_name("site/inner/b.php")
            .expect("entry")
            .read_to_string(&mut body)
            .expect("read");
        assert_eq!(body, "<?php");
    }

    #[tokio::test]
    async fn zip_refuses_paths_outside_and_names_that_are_missing() {
        let d = tree();
        assert!(zip_in_jail(d.path(), &["../x".into()]).await.is_err());
        assert!(zip_in_jail(d.path(), &["site/nope".into()]).await.is_err());
        assert!(zip_in_jail(d.path(), &[]).await.is_err());
        assert!(
            zip_in_jail(d.path(), &["".into()]).await.is_err(),
            "the top folder is not offered as one download"
        );
    }

    // ── unpack ──

    #[tokio::test]
    async fn unpack_zip_creates_the_tree_and_keeps_what_was_there() {
        let d = tree();
        let z = zip_of(&[
            ("plugin/", b""),
            ("plugin/main.php", b"<?php // main"),
            ("plugin/inc/util.php", b"<?php // util"),
            ("a.txt", b"from the archive"),
        ]);
        std::fs::write(d.path().join("site/p.zip"), z).expect("write");
        let out = unpack_in_jail(d.path(), "site/p.zip", false)
            .await
            .expect("unpack");
        assert_eq!((out.files, out.skipped), (2, 1));
        assert_eq!(
            std::fs::read_to_string(d.path().join("site/plugin/inc/util.php")).expect("read"),
            "<?php // util"
        );
        assert_eq!(mode(&d.path().join("site/plugin/main.php")), 0o644);
        assert_eq!(mode(&d.path().join("site/plugin")), 0o755);
        assert_eq!(
            std::fs::read_to_string(d.path().join("site/a.txt")).expect("read"),
            "alpha",
            "an existing file is left alone"
        );
        let out = unpack_in_jail(d.path(), "site/p.zip", true)
            .await
            .expect("unpack over");
        assert_eq!((out.files, out.skipped), (3, 0));
        assert_eq!(
            std::fs::read_to_string(d.path().join("site/a.txt")).expect("read"),
            "from the archive"
        );
    }

    #[tokio::test]
    async fn unpack_tar_and_tar_gz_and_drops_the_archives_modes() {
        let d = tree();
        let t = tar_of(&[
            ("./", tar::EntryType::Directory, ""),
            ("./pack/", tar::EntryType::Directory, ""),
            ("./pack/run.sh", tar::EntryType::Regular, ""),
            ("pack/latest", tar::EntryType::Symlink, "run.sh"),
        ]);
        std::fs::write(d.path().join("site/x.tar"), &t).expect("write");
        let out = unpack_in_jail(d.path(), "site/x.tar", false)
            .await
            .expect("unpack");
        assert_eq!(out.files, 2);
        // The archive said 4777: setuid and world-writable are not kept.
        assert_eq!(mode(&d.path().join("site/pack/run.sh")), 0o755);
        assert_eq!(
            std::fs::read_link(d.path().join("site/pack/latest")).expect("link"),
            Path::new("run.sh")
        );

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&t).expect("gz");
        std::fs::create_dir(d.path().join("other")).expect("mkdir");
        std::fs::write(d.path().join("other/x.TGZ"), gz.finish().expect("gz")).expect("write");
        let out = unpack_in_jail(d.path(), "other/x.TGZ", false)
            .await
            .expect("unpack gz");
        assert_eq!(out.files, 2);
        assert!(d.path().join("other/pack/run.sh").exists());
    }

    #[tokio::test]
    async fn unpack_refuses_every_way_out_and_creates_nothing() {
        let hostile: &[&[(&str, tar::EntryType, &str)]] = &[
            &[("../escaped.txt", tar::EntryType::Regular, "")],
            &[("ok/../../escaped.txt", tar::EntryType::Regular, "")],
            &[("/tmp/escaped.txt", tar::EntryType::Regular, "")],
            &[("out", tar::EntryType::Symlink, "/etc")],
            &[("out", tar::EntryType::Symlink, "../../etc")],
            &[("deep/out", tar::EntryType::Symlink, "../../up")],
            &[("hard", tar::EntryType::Link, "/etc/passwd")],
            &[("hard", tar::EntryType::Link, "a.txt")],
            &[("dev", tar::EntryType::Char, "")],
            &[("pipe", tar::EntryType::Fifo, "")],
        ];
        for (i, entries) in hostile.iter().enumerate() {
            let d = tree();
            // A harmless entry first: it must not be created either.
            let mut all = vec![("first.txt", tar::EntryType::Regular, "")];
            all.extend_from_slice(entries);
            std::fs::write(d.path().join("site/x.tar"), tar_of(&all)).expect("write");
            let r = unpack_in_jail(d.path(), "site/x.tar", true).await;
            assert!(r.is_err(), "case {i} must be refused");
            assert!(
                !d.path().join("site/first.txt").exists(),
                "case {i}: nothing is created from a refused archive"
            );
            assert!(!d.path().join("escaped.txt").exists(), "case {i}");
        }
        let d = tree();
        let z = zip_of(&[("ok.txt", b"x"), ("../escaped.txt", b"x")]);
        std::fs::write(d.path().join("site/x.zip"), z).expect("write");
        assert!(unpack_in_jail(d.path(), "site/x.zip", true).await.is_err());
        assert!(!d.path().join("escaped.txt").exists());
        assert!(!d.path().join("site/ok.txt").exists());
    }

    #[tokio::test]
    async fn unpack_never_writes_through_a_link_already_in_the_folder() {
        let outside = tempfile::tempdir().expect("tmp");
        std::fs::write(outside.path().join("victim.txt"), "keep").expect("write");
        let d = tree();
        // The site user's own links, waiting for the archive's names.
        std::os::unix::fs::symlink(outside.path(), d.path().join("site/pack")).expect("ln");
        std::os::unix::fs::symlink(
            outside.path().join("victim.txt"),
            d.path().join("site/single.txt"),
        )
        .expect("ln");
        let t = tar_of(&[("pack/planted.txt", tar::EntryType::Regular, "")]);
        std::fs::write(d.path().join("site/x.tar"), t).expect("write");
        assert!(unpack_in_jail(d.path(), "site/x.tar", true).await.is_err());
        assert!(!outside.path().join("planted.txt").exists());

        let t = tar_of(&[("single.txt", tar::EntryType::Regular, "")]);
        std::fs::write(d.path().join("site/y.tar"), t).expect("write");
        unpack_in_jail(d.path(), "site/y.tar", true)
            .await
            .expect("the link is replaced, not followed");
        assert_eq!(
            std::fs::read_to_string(outside.path().join("victim.txt")).expect("read"),
            "keep"
        );
        assert_eq!(
            std::fs::read_to_string(d.path().join("site/single.txt")).expect("read"),
            "body"
        );
    }

    #[tokio::test]
    async fn unpack_refuses_what_is_not_an_archive() {
        let d = tree();
        assert!(unpack_in_jail(d.path(), "site/a.txt", false).await.is_err());
        std::fs::write(d.path().join("site/fake.zip"), "not a zip").expect("write");
        assert!(unpack_in_jail(d.path(), "site/fake.zip", false)
            .await
            .is_err());
        assert!(unpack_in_jail(d.path(), "../x.zip", false).await.is_err());
        assert!(is_archive_name("Backup.TAR.GZ") && is_archive_name("a.tgz"));
        assert!(!is_archive_name("a.gz") && !is_archive_name("zip"));
    }
}
