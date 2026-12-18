//! Client ↔ `MemoryServer`: every `Client` operation, success and failure, with exact statuses and server state.

#[path = "common/memory.rs"]
mod memory;

use memory::*;
use simsmb::testing::ShareConfig;
use simsmb::*;

const DATA: &[u8] = b"hello, world";

fn rw() -> CreateOptions {
    CreateOptions::new().write(true).delete(true)
}

/// A client on a fresh server with `data\a.txt` (DATA), the directory `data\dir` holding `inner.txt`, and the
/// empty directory `data\empty`.
fn setup() -> (Shared, TestClient, TreeId) {
    let server =
        server().with_file(SHARE, "a.txt", DATA).with_file(SHARE, "dir/inner.txt", b"inner").with_directory(SHARE, "empty").into_shared();
    let mut client = connect(&server, config());
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    (server, client, tree)
}

#[derive(Clone, Copy, Debug)]
enum Target {
    MissingFile,
    ExistingFile,
    ExistingDir,
    MissingParent,
    ParentIsFile,
}

impl Target {
    fn path(self) -> &'static str {
        match self {
            Self::MissingFile => "new.txt",
            Self::ExistingFile => "a.txt",
            Self::ExistingDir => "dir",
            Self::MissingParent => "nowhere/x.txt",
            Self::ParentIsFile => "a.txt/x.txt",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Any,
    File,
    Dir,
}

#[derive(Debug)]
enum Expect {
    Ok(CreateAction),
    Err(NtStatus),
}

#[test]
fn create_dispositions_on_every_kind_of_target() {
    use Disposition::*;
    use Expect::Err as E;
    use Expect::Ok as O;
    use Target::*;
    let collision = NtStatus::OBJECT_NAME_COLLISION;
    let not_found = NtStatus::OBJECT_NAME_NOT_FOUND;
    let path_not_found = NtStatus::OBJECT_PATH_NOT_FOUND;
    let invalid = NtStatus::INVALID_PARAMETER;
    let cases: Vec<(Target, Disposition, Kind, Expect)> = vec![
        (MissingFile, Open, Kind::Any, E(not_found)),
        (MissingFile, Create, Kind::File, O(CreateAction::Created)),
        (MissingFile, OpenIf, Kind::File, O(CreateAction::Created)),
        (MissingFile, Overwrite, Kind::File, E(not_found)),
        (MissingFile, OverwriteIf, Kind::File, O(CreateAction::Created)),
        (MissingFile, Supersede, Kind::File, O(CreateAction::Created)),
        (MissingFile, Create, Kind::Dir, O(CreateAction::Created)),
        (MissingFile, OpenIf, Kind::Dir, O(CreateAction::Created)),
        (MissingFile, Open, Kind::Dir, E(not_found)),
        (ExistingFile, Open, Kind::Any, O(CreateAction::Opened)),
        (ExistingFile, Open, Kind::File, O(CreateAction::Opened)),
        (ExistingFile, Create, Kind::File, E(collision)),
        (ExistingFile, OpenIf, Kind::File, O(CreateAction::Opened)),
        (ExistingFile, Overwrite, Kind::File, O(CreateAction::Overwritten)),
        (ExistingFile, OverwriteIf, Kind::File, O(CreateAction::Overwritten)),
        (ExistingFile, Supersede, Kind::File, O(CreateAction::Superseded)),
        (ExistingFile, Open, Kind::Dir, E(NtStatus::NOT_A_DIRECTORY)),
        (ExistingFile, Create, Kind::Dir, E(collision)),
        (ExistingDir, Open, Kind::Any, O(CreateAction::Opened)),
        (ExistingDir, Open, Kind::Dir, O(CreateAction::Opened)),
        (ExistingDir, OpenIf, Kind::Dir, O(CreateAction::Opened)),
        (ExistingDir, Create, Kind::Dir, E(collision)),
        (ExistingDir, Create, Kind::File, E(collision)),
        (ExistingDir, Open, Kind::File, E(NtStatus::FILE_IS_A_DIRECTORY)),
        (ExistingDir, Overwrite, Kind::Any, E(invalid)),
        (ExistingDir, Supersede, Kind::Any, E(invalid)),
        // FILE_DIRECTORY_FILE only allows CREATE, OPEN and OPEN_IF ([MS-SMB2] 3.3.5.9, [MS-FSA] 2.1.5.1).
        (MissingFile, OverwriteIf, Kind::Dir, E(invalid)),
        (MissingParent, Open, Kind::Any, E(path_not_found)),
        (MissingParent, Create, Kind::File, E(path_not_found)),
        (MissingParent, Create, Kind::Dir, E(path_not_found)),
        (ParentIsFile, Open, Kind::Any, E(path_not_found)),
        (ParentIsFile, Create, Kind::File, E(path_not_found)),
    ];
    for (target, disposition, kind, expect) in cases {
        let what = format!("{target:?} {disposition:?} {kind:?}");
        let (server, mut client, tree) = setup();
        let mut options = rw().disposition(disposition);
        options = match kind {
            Kind::Any => options,
            Kind::File => options.file(),
            Kind::Dir => options.directory(),
        };
        let result = block_on(client.create(tree, target.path(), &options));
        match (expect, result) {
            (Expect::Ok(action), Ok(open)) => {
                assert_eq!(open.create_action, action, "{what}");
                let is_dir = matches!(target, ExistingDir) || (matches!(target, MissingFile) && kind == Kind::Dir);
                assert_eq!(open.info.is_directory(), is_dir, "{what}");
                let size = match (target, action) {
                    (ExistingFile, CreateAction::Opened) => DATA.len() as u64,
                    _ => 0,
                };
                assert_eq!(open.info.size, size, "{what}");
                block_on(client.close(tree, open.file_id)).unwrap();
                let s = lock(&server);
                match (target, kind) {
                    (ExistingFile, _) => assert_eq!(s.file(SHARE, "a.txt").unwrap().len() as u64, size, "{what}"),
                    (MissingFile, Kind::Dir) => assert!(s.is_directory(SHARE, "new.txt"), "{what}"),
                    (MissingFile, _) => assert_eq!(s.file(SHARE, "new.txt").as_deref(), Some(&[][..]), "{what}"),
                    _ => {}
                }
                assert_eq!(s.open_handle_count(), 0, "{what}");
            }
            (Expect::Err(status), result) => {
                expect_status(result, Command::Create, status);
                let s = lock(&server);
                assert_eq!(s.file(SHARE, "a.txt").as_deref(), Some(DATA), "{what}: file changed");
                assert!(s.file(SHARE, "new.txt").is_none() && !s.is_directory(SHARE, "new.txt"), "{what}");
                assert_eq!(s.open_handle_count(), 0, "{what}");
                drop(s);
                assert_usable(&mut client);
            }
            (expect, result) => panic!("{what}: expected {expect:?}, got {result:?}"),
        }
    }
}

#[test]
fn invalid_names_and_arguments() {
    let (server, mut client, tree) = setup();
    let create = CreateOptions::new().write(true).disposition(Disposition::Create);
    for name in ["a*b", "a?b", "a|b", "a<b", "a>b", "a\"b", "a:b", "x\u{1}y", ".", "..", "dir/..", "a//b"] {
        expect_status(block_on(client.create(tree, name, &create)), Command::Create, NtStatus::OBJECT_NAME_INVALID);
    }
    // NUL is refused locally; nothing is sent.
    expect_kind(block_on(client.create(tree, "a\0b", &create)), "InvalidArgument");
    expect_kind(block_on(client.tree_connect("")), "InvalidArgument");
    expect_kind(block_on(client.tree_connect("a\\b")), "InvalidArgument");
    expect_kind(block_on(client.tree_connect("a/b")), "InvalidArgument");
    expect_status(block_on(client.tree_connect("missing")), Command::TreeConnect, NtStatus::BAD_NETWORK_NAME);
    let raw = CreateOptions::new().access_mask(0x0100_0000); // ACCESS_SYSTEM_SECURITY
    expect_kind(block_on(client.create(tree, "a.txt", &raw)), "InvalidArgument");
    assert_eq!(lock(&server).list(SHARE, "").unwrap().len(), 3);
    assert_usable(&mut client);
}

#[test]
fn unicode_non_bmp_and_maximum_length_names() {
    let (server, mut client, tree) = setup();
    let create = CreateOptions::new().write(true).disposition(Disposition::Create).file();
    let max_bmp: String = "é".repeat(255);
    let non_bmp = "📁 Ünïcødé 𝄞 文件.txt".to_string();
    // 127 non-BMP characters are 254 UTF-16 code units: still within the 255-unit component limit.
    let max_non_bmp: String = "😀".repeat(127);
    let dir = "Ω-dir/子目录";
    assert!(lock(&server).make_directory(SHARE, dir));
    for name in [max_bmp.clone(), non_bmp.clone(), max_non_bmp.clone(), format!("{dir}/{non_bmp}")] {
        let open = block_on(client.create(tree, &name, &create)).unwrap_or_else(|e| panic!("{name}: {e}"));
        block_on(client.write_all(tree, open.file_id, 0, name.as_bytes())).unwrap();
        block_on(client.close(tree, open.file_id)).unwrap();
        assert_eq!(lock(&server).file(SHARE, &name).as_deref(), Some(name.as_bytes()), "{name}");
        // Names are case-insensitive: the upper-case spelling opens the same file.
        let open = block_on(client.create(tree, &name.to_uppercase(), &CreateOptions::new())).unwrap();
        assert_eq!(block_on(client.read(tree, open.file_id, 0, 4096)).unwrap(), name.as_bytes());
        block_on(client.close(tree, open.file_id)).unwrap();
    }
    // One UTF-16 code unit too many ([MS-FSCC] 2.1.5.2: 255 characters per component).
    for name in ["é".repeat(256), "😀".repeat(128)] {
        expect_status(block_on(client.create(tree, &name, &create)), Command::Create, NtStatus::OBJECT_NAME_INVALID);
    }
    // The listing returns the names exactly as created.
    let root = block_on(client.create(tree, "", &CreateOptions::new().directory())).unwrap();
    let names: Vec<String> = block_on(client.query_directory(tree, root.file_id, "*")).unwrap().into_iter().map(|e| e.name).collect();
    for name in [&max_bmp, &non_bmp, &max_non_bmp] {
        assert!(names.contains(name), "{name} missing from {names:?}");
    }
    block_on(client.close(tree, root.file_id)).unwrap();
    let sub = block_on(client.create(tree, dir, &CreateOptions::new().directory())).unwrap();
    let names: Vec<String> = block_on(client.query_directory(tree, sub.file_id, "*")).unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, [non_bmp.as_str()]);
    // Non-BMP pattern matching.
    let matched = block_on(client.query_directory(tree, sub.file_id, "📁*")).unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].name, non_bmp);
}

#[test]
fn read_and_write_edge_cases() {
    let (server, mut client, tree) = setup();
    let open = block_on(client.create(tree, "a.txt", &rw())).unwrap();
    let f = open.file_id;
    let len = DATA.len() as u64;
    // Reads at and past end of file are empty; reads across it are short.
    assert_eq!(block_on(client.read(tree, f, len, 10)).unwrap(), b"");
    assert_eq!(block_on(client.read(tree, f, len + 100, 10)).unwrap(), b"");
    assert_eq!(block_on(client.read(tree, f, i64::MAX as u64 - 10, 10)).unwrap(), b"");
    assert_eq!(block_on(client.read(tree, f, 7, 100)).unwrap(), b"world");
    assert_eq!(block_on(client.read_range(tree, f, 7, 1000)).unwrap(), b"world");
    assert_eq!(block_on(client.read_range(tree, f, len + 1, 1000)).unwrap(), b"");
    // Zero-length operations.
    assert_eq!(block_on(client.read(tree, f, 0, 0)).unwrap(), b"");
    assert_eq!(block_on(client.read_range(tree, f, 0, 0)).unwrap(), b"");
    let before = block_on(client.query_info(tree, f)).unwrap();
    assert_eq!(block_on(client.write(tree, f, 3, &[])).unwrap(), 0);
    block_on(client.write_all(tree, f, 3, &[])).unwrap();
    assert_eq!(block_on(client.query_info(tree, f)).unwrap(), before);
    assert_eq!(lock(&server).file(SHARE, "a.txt").as_deref(), Some(DATA));
    // Overwrite in the middle.
    assert_eq!(block_on(client.write(tree, f, 7, b"WORLD")).unwrap(), 5);
    assert_eq!(lock(&server).file(SHARE, "a.txt").as_deref(), Some(&b"hello, WORLD"[..]));
    // Sparse write far beyond the end: the gap reads as zeros.
    let at = 3 * 65536 + 17;
    block_on(client.write_all(tree, f, at, b"tail")).unwrap();
    let content = lock(&server).file(SHARE, "a.txt").unwrap();
    assert_eq!(content.len() as u64, at + 4);
    assert!(content[DATA.len()..at as usize].iter().all(|&b| b == 0));
    assert_eq!(&content[at as usize..], b"tail");
    assert_eq!(block_on(client.read_range(tree, f, 0, content.len() + 10)).unwrap(), content);
    assert_eq!(block_on(client.query_info(tree, f)).unwrap().size, at + 4);
    // A write whose end overflows the signed 64-bit offset range is refused before anything is sent.
    expect_kind(block_on(client.write(tree, f, u64::MAX - 1, b"xyz")), "InvalidArgument");
    // Writes beyond the in-memory server's 256 MiB file limit fail with DISK_FULL.
    expect_status(block_on(client.write(tree, f, 1 << 40, b"x")), Command::Write, NtStatus::DISK_FULL);
    block_on(client.flush(tree, f)).unwrap();
    block_on(client.close(tree, f)).unwrap();
    assert_usable(&mut client);
}

#[test]
fn access_checks_on_handles() {
    let (server, mut client, tree) = setup();
    let read_only = block_on(client.create(tree, "a.txt", &CreateOptions::new())).unwrap();
    let f = read_only.file_id;
    expect_status(block_on(client.write(tree, f, 0, b"x")), Command::Write, NtStatus::ACCESS_DENIED);
    expect_status(block_on(client.flush(tree, f)), Command::Flush, NtStatus::ACCESS_DENIED);
    expect_status(block_on(client.set_end_of_file(tree, f, 1)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    let basic = BasicInfo::new().with_attributes(FileAttributes::HIDDEN);
    expect_status(block_on(client.set_basic_info(tree, f, &basic)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    expect_status(block_on(client.delete(tree, f)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    expect_status(block_on(client.rename(tree, f, "b.txt", false)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, f)).unwrap();
    let write_only = block_on(client.create(tree, "a.txt", &CreateOptions::new().read(false).write(true))).unwrap();
    expect_status(block_on(client.read(tree, write_only.file_id, 0, 4)), Command::Read, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, write_only.file_id)).unwrap();
    // Reading a directory handle as a file.
    let dir = block_on(client.create(tree, "dir", &CreateOptions::new())).unwrap();
    expect_status(block_on(client.read(tree, dir.file_id, 0, 4)), Command::Read, NtStatus::INVALID_DEVICE_REQUEST);
    expect_status(block_on(client.set_end_of_file(tree, dir.file_id, 0)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, dir.file_id)).unwrap();
    // Listing a file handle.
    let file = block_on(client.create(tree, "a.txt", &CreateOptions::new())).unwrap();
    expect_status(block_on(client.query_directory(tree, file.file_id, "*")), Command::QueryDirectory, NtStatus::INVALID_PARAMETER);
    block_on(client.close(tree, file.file_id)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "a.txt").as_deref(), Some(DATA));
    assert_usable(&mut client);
}

#[test]
fn set_end_of_file_shrinks_and_extends() {
    let (server, mut client, tree) = setup();
    let f = block_on(client.create(tree, "a.txt", &rw())).unwrap().file_id;
    block_on(client.set_end_of_file(tree, f, 5)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "a.txt").as_deref(), Some(&b"hello"[..]));
    assert_eq!(block_on(client.query_info(tree, f)).unwrap().size, 5);
    block_on(client.set_end_of_file(tree, f, 70_000)).unwrap();
    let content = lock(&server).file(SHARE, "a.txt").unwrap();
    assert_eq!(content.len(), 70_000);
    assert_eq!(&content[..5], b"hello");
    assert!(content[5..].iter().all(|&b| b == 0));
    let info = block_on(client.query_info(tree, f)).unwrap();
    assert_eq!((info.size, info.allocation_size), (70_000, 73_728));
    block_on(client.set_end_of_file(tree, f, 0)).unwrap();
    assert_eq!(block_on(client.read(tree, f, 0, 10)).unwrap(), b"");
    expect_status(block_on(client.set_end_of_file(tree, f, 1 << 40)), Command::SetInfo, NtStatus::DISK_FULL);
    let closed = block_on(client.close(tree, f)).unwrap().expect("POSTQUERY_ATTRIB");
    assert_eq!(closed.size, 0);
}

#[test]
fn basic_info_timestamps_and_attributes_round_trip() {
    let (server, mut client, tree) = setup();
    let open = block_on(client.create(tree, "a.txt", &rw())).unwrap();
    let f = open.file_id;
    // The server clock is 2024-01-01T00:00:00Z.
    let server_now = FileTime::from_system_time(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_704_067_200)).unwrap();
    assert_eq!(
        (open.info.created, open.info.written, open.info.changed, open.info.accessed),
        (server_now, server_now, server_now, server_now)
    );
    assert_eq!(open.info.attributes, FileAttributes::ARCHIVE);
    let mut info = BasicInfo::new();
    info.created = FileTime::from_raw(116_444_736_000_000_000); // 1970-01-01
    info.accessed = FileTime::from_raw(130_000_000_000_000_001);
    info.written = FileTime::from_raw(133_000_000_000_000_002);
    info.changed = FileTime::from_raw(134_000_000_000_000_003);
    info.attributes = FileAttributes::HIDDEN | FileAttributes::SYSTEM;
    block_on(client.set_basic_info(tree, f, &info)).unwrap();
    let got = block_on(client.query_info(tree, f)).unwrap();
    assert_eq!((got.created, got.accessed, got.written, got.changed), (info.created, info.accessed, info.written, info.changed));
    assert_eq!(got.attributes, FileAttributes::HIDDEN | FileAttributes::SYSTEM);
    assert_eq!(got.created.to_system_time(), Some(std::time::UNIX_EPOCH));
    // Zero values leave everything unchanged.
    block_on(client.set_basic_info(tree, f, &BasicInfo::new())).unwrap();
    assert_eq!(block_on(client.query_info(tree, f)).unwrap(), got);
    // Only LastWriteTime.
    let written = FileTime::from_raw(133_500_000_000_000_000);
    block_on(client.set_basic_info(tree, f, &BasicInfo::new().with_written(written))).unwrap();
    let again = block_on(client.query_info(tree, f)).unwrap();
    assert_eq!((again.written, again.created, again.attributes), (written, got.created, got.attributes));
    // DIRECTORY on a file is invalid.
    let bad = BasicInfo::new().with_attributes(FileAttributes::DIRECTORY);
    expect_status(block_on(client.set_basic_info(tree, f, &bad)), Command::SetInfo, NtStatus::INVALID_PARAMETER);
    // The listing and CLOSE report the same values.
    let closed = block_on(client.close(tree, f)).unwrap().unwrap();
    assert_eq!(closed, again);
    let root = block_on(client.create(tree, "", &CreateOptions::new())).unwrap();
    let entry = block_on(client.query_directory(tree, root.file_id, "A.TXT")).unwrap();
    assert_eq!(entry.len(), 1);
    let e = &entry[0];
    assert_eq!(e.name, "a.txt");
    assert_eq!(
        (e.created, e.accessed, e.written, e.changed, e.attributes, e.size),
        (again.created, again.accessed, again.written, again.changed, again.attributes, again.size)
    );
    drop(server);
}

#[test]
fn query_info_matches_server_state() {
    let (server, mut client, tree) = setup();
    for (path, dir) in [("a.txt", false), ("dir", true), ("", true), ("dir/inner.txt", false)] {
        let open = block_on(client.create(tree, path, &CreateOptions::new())).unwrap();
        let info = block_on(client.query_info(tree, open.file_id)).unwrap();
        assert_eq!(info, open.info, "{path}");
        assert_eq!(info.is_directory(), dir, "{path}");
        let size = lock(&server).file(SHARE, path).map_or(0, |c| c.len() as u64);
        assert_eq!(info.size, size, "{path}");
        assert_eq!(info.allocation_size, size.next_multiple_of(4096), "{path}");
        let expected = if dir { FileAttributes::DIRECTORY } else { FileAttributes::ARCHIVE };
        assert_eq!(info.attributes, expected, "{path}");
        block_on(client.close(tree, open.file_id)).unwrap();
    }
}

#[test]
fn delete_files_and_directories() {
    let (server, mut client, tree) = setup();
    // A non-empty directory cannot be deleted.
    let dir = block_on(client.create(tree, "dir", &rw())).unwrap();
    expect_status(block_on(client.delete(tree, dir.file_id)), Command::SetInfo, NtStatus::DIRECTORY_NOT_EMPTY);
    // DELETE_ON_CLOSE-free delete of its child, then of the directory.
    let inner = block_on(client.create(tree, "dir/inner.txt", &rw())).unwrap();
    block_on(client.delete(tree, inner.file_id)).unwrap();
    // Delete pending: the file still exists, but new opens fail.
    assert!(lock(&server).file(SHARE, "dir/inner.txt").is_some());
    expect_status(block_on(client.create(tree, "dir/inner.txt", &CreateOptions::new())), Command::Create, NtStatus::DELETE_PENDING);
    block_on(client.close(tree, inner.file_id)).unwrap();
    assert!(lock(&server).file(SHARE, "dir/inner.txt").is_none());
    block_on(client.delete(tree, dir.file_id)).unwrap();
    block_on(client.close(tree, dir.file_id)).unwrap();
    assert!(!lock(&server).is_directory(SHARE, "dir"));
    // Empty directory and plain file.
    for path in ["empty", "a.txt"] {
        let open = block_on(client.create(tree, path, &rw())).unwrap();
        block_on(client.delete(tree, open.file_id)).unwrap();
        block_on(client.close(tree, open.file_id)).unwrap();
        expect_status(block_on(client.create(tree, path, &CreateOptions::new())), Command::Create, NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    // The share root cannot be deleted.
    let root = block_on(client.create(tree, "", &rw())).unwrap();
    expect_status(block_on(client.delete(tree, root.file_id)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, root.file_id)).unwrap();
    // A read-only file cannot be deleted (STATUS_CANNOT_DELETE).
    let ro = CreateOptions::new().write(true).delete(true).disposition(Disposition::Create).attributes(FileAttributes::READONLY);
    let open = block_on(client.create(tree, "ro.txt", &ro)).unwrap();
    expect_status(block_on(client.delete(tree, open.file_id)), Command::SetInfo, NtStatus(0xC000_0121));
    block_on(client.close(tree, open.file_id)).unwrap();
    assert_eq!(lock(&server).list(SHARE, "").unwrap().iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["ro.txt"]);
}

#[test]
fn symbolic_links_open_only_as_themselves() {
    let server = server()
        .with_file(SHARE, "target/keep.txt", b"keep")
        .with_link(SHARE, "tree/dirlink", true)
        .with_link(SHARE, "tree/filelink", false)
        .with_file(SHARE, "tree/plain.txt", b"plain")
        .into_shared();
    assert!(!lock(&server).put_link(SHARE, "tree/dirlink", false), "name taken");
    assert!(!lock(&server).put_link(SHARE, "tree/plain.txt/x", false), "parent is a file");
    assert!(!lock(&server).put_link("missing", "x", false));
    let listed = lock(&server).list(SHARE, "tree").unwrap();
    assert_eq!(
        listed.iter().map(|e| (e.name.as_str(), e.is_link, e.is_directory)).collect::<Vec<_>>(),
        [("dirlink", true, false), ("filelink", true, false), ("plain.txt", false, false)]
    );
    let mut client = connect(&server, config());
    let tree = block_on(client.tree_connect(SHARE)).unwrap();

    // Listings show links as reparse points, with the symlink tag in EaSize.
    let dir = block_on(client.create(tree, "tree", &CreateOptions::new().directory())).unwrap();
    let entries = block_on(client.query_directory(tree, dir.file_id, "*")).unwrap();
    block_on(client.close(tree, dir.file_id)).unwrap();
    let attributes = |name: &str| entries.iter().find(|e| e.name == name).unwrap().attributes;
    assert_eq!(attributes("dirlink"), FileAttributes::REPARSE_POINT | FileAttributes::DIRECTORY);
    assert_eq!(attributes("filelink"), FileAttributes::REPARSE_POINT);
    assert!(attributes("dirlink").is_reparse_point() && !attributes("plain.txt").is_reparse_point());
    assert!(entries.iter().filter(|e| e.attributes.is_reparse_point()).all(|e| e.ea_size == 0xA000_000C));

    // Following a link, or a path through it, is the client's job.
    for path in ["tree/dirlink", "tree/filelink", "tree/dirlink/keep.txt"] {
        expect_status(block_on(client.create(tree, path, &CreateOptions::new())), Command::Create, NtStatus::STOPPED_ON_SYMLINK);
    }
    expect_status(
        block_on(client.create(tree, "tree/dirlink/keep.txt", &CreateOptions::new().open_reparse_point())),
        Command::Create,
        NtStatus::STOPPED_ON_SYMLINK,
    );
    // FILE_OPEN_REPARSE_POINT opens the link itself, as the kind it presents.
    let link = CreateOptions::new().read(false).delete(true).open_reparse_point();
    let open = block_on(client.create(tree, "tree/dirlink", &link)).unwrap();
    assert_eq!(open.info.attributes, FileAttributes::REPARSE_POINT | FileAttributes::DIRECTORY);
    assert!(open.info.attributes.is_directory());
    expect_status(block_on(client.query_directory(tree, open.file_id, "*")), Command::QueryDirectory, NtStatus::INVALID_PARAMETER);
    block_on(client.close(tree, open.file_id)).unwrap();
    for (path, options, status) in [
        ("tree/dirlink", link.file(), NtStatus::FILE_IS_A_DIRECTORY),
        ("tree/filelink", link.directory(), NtStatus::NOT_A_DIRECTORY),
        ("tree/filelink", link.write(true).disposition(Disposition::OverwriteIf), NtStatus::INVALID_PARAMETER),
        ("tree/filelink", link.disposition(Disposition::Create), NtStatus::OBJECT_NAME_COLLISION),
    ] {
        expect_status(block_on(client.create(tree, path, &options)), Command::Create, status);
    }
    // Ordinary items open as usual with the flag.
    let plain = block_on(client.create(tree, "tree/plain.txt", &CreateOptions::new().open_reparse_point())).unwrap();
    assert_eq!(block_on(client.read(tree, plain.file_id, 0, 100)).unwrap(), b"plain");
    block_on(client.close(tree, plain.file_id)).unwrap();

    // Renaming moves the link; a directory link is not replaced by a rename.
    let open = block_on(client.create(tree, "tree/filelink", &link)).unwrap();
    block_on(client.rename(tree, open.file_id, "tree\\moved", false)).unwrap();
    block_on(client.close(tree, open.file_id)).unwrap();
    let open = block_on(client.create(tree, "tree/plain.txt", &rw())).unwrap();
    expect_status(block_on(client.rename(tree, open.file_id, "tree\\dirlink", true)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, open.file_id)).unwrap();
    // Deleting removes the link, never anything behind it.
    for path in ["tree/dirlink", "tree/moved"] {
        let open = block_on(client.create(tree, path, &link)).unwrap();
        block_on(client.delete(tree, open.file_id)).unwrap();
        block_on(client.close(tree, open.file_id)).unwrap();
    }
    assert_eq!(lock(&server).list(SHARE, "tree").unwrap().iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["plain.txt"]);
    assert_eq!(lock(&server).file(SHARE, "target/keep.txt").as_deref(), Some(&b"keep"[..]));
    assert_eq!(lock(&server).open_handle_count(), 0);
}

#[test]
fn rename_within_and_between_directories() {
    let (server, mut client, tree) = setup();
    assert!(lock(&server).put_file(SHARE, "b.txt", b"bbb"));
    let a = block_on(client.create(tree, "a.txt", &rw())).unwrap().file_id;
    // Target exists, no replace.
    expect_status(block_on(client.rename(tree, a, "b.txt", false)), Command::SetInfo, NtStatus::OBJECT_NAME_COLLISION);
    expect_status(block_on(client.rename(tree, a, "dir", true)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    // Rename within the root, then into a subdirectory, then back with replace.
    block_on(client.rename(tree, a, "renamed.txt", false)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "renamed.txt").as_deref(), Some(DATA));
    assert!(lock(&server).file(SHARE, "a.txt").is_none());
    block_on(client.rename(tree, a, "/dir/moved.txt", false)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "dir/moved.txt").as_deref(), Some(DATA));
    // The handle follows the file.
    assert_eq!(block_on(client.read(tree, a, 0, 100)).unwrap(), DATA);
    block_on(client.rename(tree, a, "b.txt", true)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "b.txt").as_deref(), Some(DATA));
    // Into a missing directory.
    expect_status(block_on(client.rename(tree, a, "nowhere/x", false)), Command::SetInfo, NtStatus::OBJECT_PATH_NOT_FOUND);
    expect_status(block_on(client.rename(tree, a, "bad*name", false)), Command::SetInfo, NtStatus::OBJECT_NAME_INVALID);
    expect_status(block_on(client.rename(tree, a, "", false)), Command::SetInfo, NtStatus::INVALID_PARAMETER);
    // Case-only rename of the same file.
    block_on(client.rename(tree, a, "B.TXT", false)).unwrap();
    assert_eq!(lock(&server).list(SHARE, "").unwrap().iter().filter(|e| e.name == "B.TXT").count(), 1);
    block_on(client.close(tree, a)).unwrap();
    // A directory moves with its contents, but not below itself.
    let dir = block_on(client.create(tree, "dir", &rw())).unwrap().file_id;
    expect_status(block_on(client.rename(tree, dir, "dir/sub", false)), Command::SetInfo, NtStatus::INVALID_PARAMETER);
    block_on(client.rename(tree, dir, "empty/dir2", false)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "empty/dir2/inner.txt").as_deref(), Some(&b"inner"[..]));
    block_on(client.close(tree, dir)).unwrap();
}

#[test]
fn rename_onto_an_open_file_and_with_open_children() {
    let (server, mut client, tree) = setup();
    let a = block_on(client.create(tree, "a.txt", &rw())).unwrap().file_id;
    let inner = block_on(client.create(tree, "dir/inner.txt", &CreateOptions::new())).unwrap().file_id;
    // [MS-FSA] 2.1.5.14.11: replacing a file that has open handles is denied.
    expect_status(block_on(client.rename(tree, a, "dir/inner.txt", true)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    // A directory with an open handle below it cannot move.
    let dir = block_on(client.create(tree, "dir", &rw())).unwrap().file_id;
    expect_status(block_on(client.rename(tree, dir, "moved", false)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, inner)).unwrap();
    block_on(client.rename(tree, a, "dir/inner.txt", true)).unwrap();
    // The renamed handle is now itself open below the directory.
    expect_status(block_on(client.rename(tree, dir, "moved", false)), Command::SetInfo, NtStatus::ACCESS_DENIED);
    block_on(client.close(tree, a)).unwrap();
    block_on(client.rename(tree, dir, "moved", false)).unwrap();
    assert_eq!(lock(&server).file(SHARE, "moved/inner.txt").as_deref(), Some(DATA));
}

#[test]
fn sharing_violations_between_two_opens() {
    let (server, mut client, tree) = setup();
    let none = CreateOptions::new().share(false, false, false);
    let read_shared = CreateOptions::new().share(true, false, false);
    let writer = CreateOptions::new().write(true);
    let deleter = CreateOptions::new().read(false).delete(true);
    let attrs_only = CreateOptions::new().read(false);
    let sv = NtStatus::SHARING_VIOLATION;
    // (first, second, result of the second)
    let cases = [
        (none, CreateOptions::new(), Some(sv)),
        (none, attrs_only, None), // no data access: no sharing check ([MS-FSA] 2.1.5.1.2.1)
        (read_shared, CreateOptions::new(), None),
        (read_shared, writer, Some(sv)),
        (read_shared, deleter, Some(sv)),
        (CreateOptions::new(), writer, None),
        (writer, CreateOptions::new().share(true, false, true), Some(sv)), // the second must share write
        (deleter, CreateOptions::new().share(true, true, false), Some(sv)),
        (deleter, CreateOptions::new(), None),
    ];
    for (i, (first, second, expected)) in cases.into_iter().enumerate() {
        let one = block_on(client.create(tree, "a.txt", &first)).unwrap();
        let two = block_on(client.create(tree, "a.txt", &second));
        match expected {
            Some(status) => expect_status(two, Command::Create, status),
            None => {
                let two = two.unwrap_or_else(|e| panic!("case {i}: {e}"));
                block_on(client.close(tree, two.file_id)).unwrap();
            }
        }
        block_on(client.close(tree, one.file_id)).unwrap();
        assert_eq!(lock(&server).open_handle_count(), 0, "case {i}");
    }
    // A second client on another connection sees the same sharing state.
    let mut other = connect(&server, config());
    let other_tree = block_on(other.tree_connect(SHARE)).unwrap();
    let held = block_on(client.create(tree, "a.txt", &none)).unwrap();
    expect_status(block_on(other.create(other_tree, "a.txt", &CreateOptions::new())), Command::Create, sv);
    block_on(client.close(tree, held.file_id)).unwrap();
    let open = block_on(other.create(other_tree, "a.txt", &CreateOptions::new())).unwrap();
    // The other client cannot use this client's handle (different session and tree).
    expect_status(block_on(client.read(tree, open.file_id, 0, 1)), Command::Read, NtStatus::FILE_CLOSED);
    block_on(other.close(other_tree, open.file_id)).unwrap();
}

#[test]
fn read_only_share() {
    let server =
        server().with_share(ShareConfig::disk("ro").read_only(true)).with_file("ro", "f.txt", DATA).with_directory("ro", "d").into_shared();
    let mut client = connect(&server, config());
    let tree = block_on(client.tree_connect("ro")).unwrap();
    let denied = NtStatus::ACCESS_DENIED;
    let create = |d| CreateOptions::new().disposition(d);
    for (path, options) in [
        ("f.txt", CreateOptions::new().write(true)),
        ("f.txt", CreateOptions::new().delete(true)),
        ("new.txt", create(Disposition::Create)),
        ("new.txt", create(Disposition::OpenIf)),
        ("f.txt", create(Disposition::Overwrite)),
        ("f.txt", create(Disposition::OverwriteIf)),
        ("f.txt", create(Disposition::Supersede)),
        ("d/x", create(Disposition::Create).directory()),
    ] {
        expect_status(block_on(client.create(tree, path, &options)), Command::Create, denied);
    }
    let open = block_on(client.create(tree, "f.txt", &CreateOptions::new())).unwrap();
    assert_eq!(block_on(client.read(tree, open.file_id, 0, 100)).unwrap(), DATA);
    expect_status(block_on(client.write(tree, open.file_id, 0, b"x")), Command::Write, denied);
    block_on(client.close(tree, open.file_id)).unwrap();
    let missing = block_on(client.create(tree, "missing", &CreateOptions::new()));
    expect_status(missing, Command::Create, NtStatus::OBJECT_NAME_NOT_FOUND);
    assert_eq!(lock(&server).file("ro", "f.txt").as_deref(), Some(DATA));
    assert_eq!(lock(&server).list("ro", "").unwrap().len(), 2);
}

#[test]
fn query_directory_pages_and_patterns() {
    let mut server = server();
    let mut expected = Vec::new();
    for i in 0..600 {
        let name = format!("file-{i:04}-{}.{}", "x".repeat(i % 40), if i % 3 == 0 { "txt" } else { "bin" });
        server = server.with_file(SHARE, &format!("big/{name}"), &vec![0; i % 5]);
        expected.push(name);
    }
    expected.sort_by_key(|n| n.to_uppercase());
    let server = server.with_max_transact_size(4096).into_shared();
    let transport = TestTransport::new(&server);
    let log = transport.wire.clone();
    let mut client = try_connect_with(transport, config()).unwrap();
    assert_eq!(client.session().max_transact_size, 4096);
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let dir = block_on(client.create(tree, "big", &CreateOptions::new().directory())).unwrap().file_id;
    let before = log.lock().unwrap().sent.len();
    let all = block_on(client.query_directory(tree, dir, "*")).unwrap();
    let pages = log.lock().unwrap().sent.len() - before;
    let names: Vec<&str> = all.iter().map(|e| e.name.as_str()).collect();
    // `.` and `..` are never returned.
    assert_eq!(names, expected.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(all.iter().all(|e| !e.is_directory() && e.size < 5 && e.file_id != 0));
    // Many 4 KiB pages plus the final STATUS_NO_MORE_FILES.
    assert!(pages > 20, "only {pages} QUERY_DIRECTORY requests");
    // Listing again restarts the scan.
    assert_eq!(block_on(client.query_directory(tree, dir, "")).unwrap().len(), 600);
    // Every call adopts its own pattern on the same handle (SMB2_REOPEN); `?` and `??` only match `.` and `..`.
    for (pattern, count) in [("*.txt", 200), ("*.TXT", 200), ("file-000?-*", 10), ("file-0599-*", 1), ("*", 600), ("?", 0), ("??", 0)] {
        let got = block_on(client.query_directory(tree, dir, pattern)).unwrap();
        assert_eq!(got.len(), count, "{pattern}");
    }
    // Nothing matches: the server answers the first query with STATUS_NO_SUCH_FILE ([MS-FSA] 2.1.5.6.3), which the
    // client reports as an empty listing, and the connection stays usable.
    assert!(block_on(client.query_directory(tree, dir, "nothing*")).unwrap().is_empty());
    assert_eq!(block_on(client.query_directory(tree, dir, "file-0599-*")).unwrap().len(), 1);
    // Limits: exactly as many entries as allowed, then one more than allowed. The limit counts every entry the
    // server sends, including the dropped `.` and `..`.
    drop(client);
    for (limit, ok) in [(602, true), (601, false), (100, false)] {
        let config = config().with_limits(Limits::default().with_max_directory_entries(limit));
        let mut client = connect(&server, config);
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        let dir = block_on(client.create(tree, "big", &CreateOptions::new().directory())).unwrap().file_id;
        let result = block_on(client.query_directory(tree, dir, "*"));
        if ok {
            assert_eq!(result.unwrap().len(), 600);
        } else {
            expect_kind(result, "LimitExceeded");
            // A local limit leaves the connection in sync.
            assert_eq!(block_on(client.query_directory(tree, dir, "file-0000*")).unwrap().len(), 1);
        }
    }
}

#[test]
fn list_shares_with_fragmentation_and_continuation() {
    // (MaxTransactSize, extra shares, READs needed after the IOCTL: the IOCTL output is capped at MaxTransactSize
    // and at 64 KiB, the rest is read with STATUS_BUFFER_OVERFLOW continuations).
    for (transact, count, reads) in
        [(1 << 20, 3usize, false), (1 << 20, 400, false), (1 << 20, 1500, true), (4096, 400, true), (4096, 1, false), (65536, 1500, true)]
    {
        let mut server = server();
        let mut expected = vec![(SHARE.to_string(), String::new())];
        for i in 0..count {
            let name = format!("share-{i:04}");
            let remark = format!("remark {i} {}", "ü".repeat(i % 50));
            server = server.with_share(ShareConfig::disk(&name).with_remark(&remark));
            expected.push((name, remark));
        }
        expected.push(("IPC$".into(), "IPC Service".into()));
        let server = server.with_max_transact_size(transact).into_shared();
        let transport = TestTransport::new(&server);
        let log = std::sync::Arc::clone(&transport.wire);
        let mut client = try_connect_with(transport, config()).unwrap();
        let shares = block_on(client.list_shares()).unwrap_or_else(|e| panic!("{transact} {count}: {e}"));
        let wire = log.lock().unwrap().clone();
        let read_requests = wire.sent.iter().filter(|m| m[12] == 8).count();
        assert_eq!(read_requests > 0, reads, "{transact} {count}: {read_requests} READs");
        // Every READ but the last one reported STATUS_BUFFER_OVERFLOW.
        let overflow = wire.received.iter().filter(|m| m[12] == 8 && m[8..12] == [5, 0, 0, 0x80]).count();
        assert_eq!(overflow + usize::from(reads), read_requests, "{transact} {count}");
        let got: Vec<(String, String)> = shares.iter().map(|s| (s.name.clone(), s.remark.clone())).collect();
        assert_eq!(got, expected, "{transact} {count}");
        assert!(shares.last().unwrap().is_ipc() && shares[0].is_disk());
        // Everything was cleaned up: pipe closed and IPC$ disconnected.
        let s = lock(&server);
        assert_eq!((s.open_handle_count(), s.tree_connect_count()), (0, 0), "{transact} {count}");
        drop(s);
        assert_usable(&mut client);
    }
}

#[test]
fn query_directory_changes_pattern_on_one_handle() {
    // The server keeps the first search pattern of a handle unless SMB2_REOPEN is set ([MS-SMB2] 2.2.33,
    // 3.3.5.18); RESTART_SCANS alone would list everything again.
    let server = server().with_file(SHARE, "d/a.txt", b"").with_file(SHARE, "d/b.bin", b"").with_file(SHARE, "d/c.txt", b"");
    let server = server.into_shared();
    let transport = TestTransport::new(&server);
    let log = std::sync::Arc::clone(&transport.wire);
    let mut client = try_connect_with(transport, config()).unwrap();
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let dir = block_on(client.create(tree, "d", &CreateOptions::new().directory())).unwrap().file_id;
    let names = |client: &mut TestClient, pattern: &str| -> Vec<String> {
        block_on(client.query_directory(tree, dir, pattern)).unwrap().into_iter().map(|e| e.name).collect()
    };
    assert_eq!(names(&mut client, "*"), ["a.txt", "b.bin", "c.txt"]);
    assert_eq!(names(&mut client, "*.txt"), ["a.txt", "c.txt"]);
    assert_eq!(names(&mut client, "b*"), ["b.bin"]);
    assert!(names(&mut client, "z*").is_empty());
    assert_eq!(names(&mut client, ""), ["a.txt", "b.bin", "c.txt"]);
    // Every first QUERY_DIRECTORY of a call sets RESTART_SCANS | REOPEN (Flags at body offset 3), later pages none.
    let wire = log.lock().unwrap();
    let flags: Vec<u8> = wire.sent.iter().filter(|m| m[12] == 0x0E).map(|m| m[64 + 3]).collect();
    assert_eq!(flags, [0x11, 0, 0x11, 0, 0x11, 0, 0x11, 0x11, 0]);
}

#[test]
fn list_shares_reads_within_max_read_size() {
    // MaxTransactSize 8 KiB, MaxReadSize 4 KiB: the IOCTL returns 8 KiB of a ~40 KiB reply and the rest comes from
    // READs, which must not ask for more than MaxReadSize ([MS-SMB2] 3.3.5.12: STATUS_INVALID_PARAMETER otherwise).
    let mut server = server();
    for i in 0..400 {
        server = server.with_share(ShareConfig::disk(format!("share-{i:04}")).with_remark("remark"));
    }
    let server = server.with_max_transact_size(8192).with_max_read_size(4096).into_shared();
    let transport = TestTransport::new(&server);
    let log = std::sync::Arc::clone(&transport.wire);
    let mut client = try_connect_with(transport, config()).unwrap();
    assert_eq!((client.session().max_transact_size, client.session().max_read_size), (8192, 4096));
    assert_eq!(block_on(client.list_shares()).unwrap().len(), 402);
    let wire = log.lock().unwrap();
    let reads: Vec<u32> = wire.sent.iter().filter(|m| m[12] == 8).map(|m| u32::from_le_bytes(m[68..72].try_into().unwrap())).collect();
    assert!(reads.len() > 2, "{reads:?}");
    assert!(reads.iter().all(|&len| len == 4096), "{reads:?}");
    drop(wire);
    assert_usable(&mut client);
}

#[test]
fn list_shares_limits() {
    let mut server = server();
    for i in 0..50 {
        server = server.with_share(ShareConfig::disk(format!("s{i}")));
    }
    let server = server.into_shared();
    // `data`, 50 more disk shares and IPC$: exactly at the limit is fine, one below is not.
    let mut client = connect(&server, config().with_limits(Limits::default().with_max_shares(52)));
    assert_eq!(block_on(client.list_shares()).unwrap().len(), 52);
    let mut client = connect(&server, config().with_limits(Limits::default().with_max_shares(51)));
    expect_kind(block_on(client.list_shares()), "LimitExceeded");
    assert_usable(&mut client);
    let mut client = connect(&server, config().with_limits(Limits::default().with_max_shares(10)));
    expect_kind(block_on(client.list_shares()), "LimitExceeded");
    // The pipe and IPC$ were released; the connection is still in sync.
    assert_eq!(lock(&server).open_handle_count(), 0);
    assert_eq!(lock(&server).tree_connect_count(), 0);
    assert_usable(&mut client);
    let mut client = connect(&server, config().with_limits(Limits::default().with_max_rpc_stub_bytes(200)));
    expect_kind(block_on(client.list_shares()), "LimitExceeded");
    assert_usable(&mut client);
}

#[test]
fn multiple_trees_and_stale_ids() {
    let server = server().with_share(ShareConfig::disk("other")).with_file("other", "o.txt", b"other").into_shared();
    let mut client = connect(&server, config());
    let data = block_on(client.tree_connect(SHARE)).unwrap();
    let other = block_on(client.tree_connect("other")).unwrap();
    let ipc = block_on(client.tree_connect("IPC$")).unwrap();
    let again = block_on(client.tree_connect(SHARE)).unwrap();
    assert_eq!(lock(&server).tree_connect_count(), 4);
    assert_ne!(data, again);
    assert_eq!(client.tree_info(ipc).unwrap().share_type, ShareType::Pipe);
    assert_eq!(client.tree_info(data).unwrap().share_type, ShareType::Disk);
    assert!(!client.tree_info(data).unwrap().encrypted);
    // A file of one share is not visible in the other.
    let o = block_on(client.create(other, "o.txt", &CreateOptions::new())).unwrap();
    expect_status(block_on(client.create(data, "o.txt", &CreateOptions::new())), Command::Create, NtStatus::OBJECT_NAME_NOT_FOUND);
    // A FileId is bound to its tree.
    expect_status(block_on(client.read(data, o.file_id, 0, 5)), Command::Read, NtStatus::FILE_CLOSED);
    assert_eq!(block_on(client.read(other, o.file_id, 0, 5)).unwrap(), b"other");
    // Unknown pipe and disk operations on IPC$.
    expect_status(block_on(client.create(ipc, "nopipe", &CreateOptions::new())), Command::Create, NtStatus::OBJECT_NAME_NOT_FOUND);
    // Disconnecting closes the tree's handles on the server; the client forgets the TreeId.
    block_on(client.tree_disconnect(other)).unwrap();
    assert_eq!(lock(&server).open_handle_count(), 0);
    assert!(client.tree_info(other).is_none());
    for result in [
        block_on(client.read(other, o.file_id, 0, 5)).map(drop),
        block_on(client.close(other, o.file_id)).map(drop),
        block_on(client.create(other, "o.txt", &CreateOptions::new())).map(drop),
        block_on(client.tree_disconnect(other)),
        block_on(client.query_directory(other, o.file_id, "*")).map(drop),
    ] {
        expect_kind(result, "InvalidArgument");
    }
    // The other trees are unaffected.
    let f = block_on(client.create(again, "x", &CreateOptions::new().write(true).disposition(Disposition::Create))).unwrap();
    block_on(client.close(data, f.file_id)).map(drop).unwrap_err();
    block_on(client.close(again, f.file_id)).unwrap();
    block_on(client.tree_disconnect(ipc)).unwrap();
    block_on(client.tree_disconnect(data)).unwrap();
    block_on(client.tree_disconnect(again)).unwrap();
    assert_eq!(lock(&server).tree_connect_count(), 0);
    assert_usable(&mut client);
}

#[test]
fn closed_file_ids_echo_and_logoff() {
    let (server, mut client, tree) = setup();
    let open = block_on(client.create(tree, "a.txt", &rw())).unwrap();
    block_on(client.close(tree, open.file_id)).unwrap();
    let f = open.file_id;
    expect_status(block_on(client.close(tree, f)), Command::Close, NtStatus::FILE_CLOSED);
    expect_status(block_on(client.read(tree, f, 0, 1)), Command::Read, NtStatus::FILE_CLOSED);
    expect_status(block_on(client.write(tree, f, 0, b"x")), Command::Write, NtStatus::FILE_CLOSED);
    expect_status(block_on(client.flush(tree, f)), Command::Flush, NtStatus::FILE_CLOSED);
    expect_status(block_on(client.query_info(tree, f)), Command::QueryInfo, NtStatus::FILE_CLOSED);
    expect_status(block_on(client.set_end_of_file(tree, f, 0)), Command::SetInfo, NtStatus::FILE_CLOSED);
    expect_status(block_on(client.query_directory(tree, f, "*")), Command::QueryDirectory, NtStatus::FILE_CLOSED);
    let made_up = FileId::new(1, 2);
    expect_status(block_on(client.read(tree, made_up, 0, 1)), Command::Read, NtStatus::FILE_CLOSED);
    for _ in 0..3 {
        block_on(client.echo()).unwrap();
    }
    let session = client.session();
    assert_eq!(session.dialect, Dialect::Smb311);
    assert_ne!(session.session_id, 0);
    assert_eq!(session.server_guid, *b"simsmb-memserver");
    // Logoff ends the session (and its trees and opens) but returns the still-connected transport.
    let open = block_on(client.create(tree, "a.txt", &CreateOptions::new())).unwrap();
    let _ = open;
    assert_eq!(lock(&server).session_count(), 1);
    let transport = block_on(client.logoff()).unwrap();
    let s = lock(&server);
    assert_eq!((s.session_count(), s.tree_connect_count(), s.open_handle_count()), (0, 0, 0));
    assert!(s.is_connected(transport.memory().connection()));
    drop(s);
    assert_eq!(transport.wire.lock().unwrap().sent.len(), transport.sends());
    drop(transport);
    assert_eq!(lock(&server).connection_count(), 0);
}

#[test]
fn server_with_every_dialect_runs_the_operations() {
    for dialect in Dialect::ALL {
        let server = server().with_file(SHARE, "f", DATA).into_shared();
        let mut client = connect(&server, config().with_dialects([dialect]));
        assert_eq!(client.session().dialect, dialect);
        let tree = block_on(client.tree_connect(SHARE)).unwrap();
        let f = block_on(client.create(tree, "f", &rw())).unwrap().file_id;
        assert_eq!(block_on(client.read(tree, f, 0, 100)).unwrap(), DATA);
        block_on(client.rename(tree, f, "g", false)).unwrap();
        block_on(client.set_end_of_file(tree, f, 2)).unwrap();
        block_on(client.delete(tree, f)).unwrap();
        block_on(client.close(tree, f)).unwrap();
        assert!(lock(&server).list(SHARE, "").unwrap().is_empty(), "{dialect}");
        let shares = block_on(client.list_shares()).unwrap();
        assert_eq!(shares.len(), 2, "{dialect}");
        block_on(client.logoff()).unwrap();
    }
}

#[test]
fn offsets_beyond_the_largest_file_offset_are_rejected_locally() {
    let server = server().into_shared();
    let mut client = connect(&server, config());
    let tree = block_on(client.tree_connect(SHARE)).unwrap();
    let opts = CreateOptions::new().read(true).write(true).file().disposition(Disposition::OverwriteIf);
    let file = block_on(client.create(tree, "range.bin", &opts)).unwrap().file_id;
    let max = i64::MAX as u64;
    // u64::MAX would mean "append" to the server ([MS-SMB2] 2.2.21); nothing is sent for any of these.
    expect_kind(block_on(client.write(tree, file, u64::MAX, b"x")), "InvalidArgument");
    expect_kind(block_on(client.write_all(tree, file, max, b"x")), "InvalidArgument");
    expect_kind(block_on(client.read(tree, file, max, 1)), "InvalidArgument");
    expect_kind(block_on(client.read_range(tree, file, u64::MAX - 1, 4)), "InvalidArgument");
    // The boundary itself is fine, and the client was not poisoned.
    assert_eq!(block_on(client.read(tree, file, max - 1, 1)).unwrap(), b"");
    assert_usable(&mut client);
}

#[test]
fn empty_user_name_is_refused_before_anything_is_sent() {
    let server = server().into_shared();
    let config = ClientConfig::new("mem", Credentials::new("", "pw"));
    expect_kind(try_connect(&server, config), "InvalidArgument");
    assert_eq!(lock(&server).session_count(), 0);
    assert!(lock(&server).last_negotiated().is_none(), "no NEGOTIATE was sent");
}
