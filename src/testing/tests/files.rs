//! CREATE, CLOSE, READ, WRITE, QUERY_DIRECTORY, QUERY_INFO, SET_INFO, pipes and compounds.

use super::*;
use crate::smb2::create_options as opt;

const RW: u32 = access::GENERIC_READ | access::GENERIC_WRITE;

#[test]
fn create_dispositions() {
    let mut c = connect(Dialect::Smb311);
    let created = c.create("new.txt", RW, disposition::CREATE, 0).unwrap();
    assert_eq!(created.create_action, CreateAction::Created);
    assert!(created.file_attributes.contains(FileAttributes::ARCHIVE));
    c.write(created.file_id, 0, b"data").unwrap();
    c.close(created.file_id).unwrap();
    assert_eq!(c.create("new.txt", RW, disposition::CREATE, 0).unwrap_err(), NtStatus::OBJECT_NAME_COLLISION);
    let opened = c.create("NEW.TXT", RW, disposition::OPEN, 0).unwrap();
    assert_eq!((opened.create_action, opened.end_of_file), (CreateAction::Opened, 4));
    c.close(opened.file_id).unwrap();
    let r = c.create("new.txt", RW, disposition::OPEN_IF, 0).unwrap();
    assert_eq!(r.create_action, CreateAction::Opened);
    c.close(r.file_id).unwrap();
    let r = c.create("other.txt", RW, disposition::OPEN_IF, 0).unwrap();
    assert_eq!(r.create_action, CreateAction::Created);
    c.close(r.file_id).unwrap();
    let r = c.create("new.txt", RW, disposition::OVERWRITE, 0).unwrap();
    assert_eq!((r.create_action, r.end_of_file), (CreateAction::Overwritten, 0));
    c.close(r.file_id).unwrap();
    assert_eq!(c.create("missing.txt", RW, disposition::OVERWRITE, 0).unwrap_err(), NtStatus::OBJECT_NAME_NOT_FOUND);
    let r = c.create("third.txt", RW, disposition::OVERWRITE_IF, 0).unwrap();
    assert_eq!(r.create_action, CreateAction::Created);
    c.write(r.file_id, 0, b"xyz").unwrap();
    c.close(r.file_id).unwrap();
    let r = c.create("third.txt", RW, disposition::OVERWRITE_IF, 0).unwrap();
    assert_eq!(r.create_action, CreateAction::Overwritten);
    c.close(r.file_id).unwrap();
    c.server.put_file("share", "sup.txt", b"old");
    let r = c.create("sup.txt", RW, disposition::SUPERSEDE, 0).unwrap();
    assert_eq!((r.create_action, r.end_of_file), (CreateAction::Superseded, 0));
    c.close(r.file_id).unwrap();
    let r = c.create("sup2.txt", RW, disposition::SUPERSEDE, 0).unwrap();
    assert_eq!(r.create_action, CreateAction::Created);
    c.close(r.file_id).unwrap();
    // Case preserved, matched case-insensitively.
    assert_eq!(c.server.list("share", "").unwrap().iter().filter(|e| e.name == "new.txt").count(), 1);
    assert_eq!(c.server.file("share", "NeW.TxT").unwrap(), b"");
    assert_eq!(c.server.open_handle_count(), 0);
}

#[test]
fn create_errors() {
    let mut c = connect(Dialect::Smb210);
    let cases: [(&str, u32, u32, NtStatus); 14] = [
        ("dir", disposition::OPEN, opt::NON_DIRECTORY_FILE, NtStatus::FILE_IS_A_DIRECTORY),
        ("hello.txt", disposition::OPEN, opt::DIRECTORY_FILE, NtStatus::NOT_A_DIRECTORY),
        ("nope", disposition::OPEN, 0, NtStatus::OBJECT_NAME_NOT_FOUND),
        ("nope\\x", disposition::OPEN, 0, NtStatus::OBJECT_PATH_NOT_FOUND),
        ("nope\\x", disposition::CREATE, 0, NtStatus::OBJECT_PATH_NOT_FOUND),
        ("hello.txt\\x", disposition::OPEN, 0, NtStatus::OBJECT_PATH_NOT_FOUND),
        ("a:b", disposition::CREATE, 0, NtStatus::OBJECT_NAME_INVALID),
        ("a\\\\b", disposition::OPEN, 0, NtStatus::OBJECT_NAME_INVALID),
        ("dir\\..\\hello.txt", disposition::OPEN, 0, NtStatus::OBJECT_NAME_INVALID),
        ("x*", disposition::CREATE, 0, NtStatus::OBJECT_NAME_INVALID),
        ("\\hello.txt", disposition::OPEN, 0, NtStatus::INVALID_PARAMETER),
        ("d", disposition::OVERWRITE_IF, opt::DIRECTORY_FILE, NtStatus::INVALID_PARAMETER),
        ("d", disposition::OPEN, opt::DIRECTORY_FILE | opt::NON_DIRECTORY_FILE, NtStatus::INVALID_PARAMETER),
        ("dir", disposition::OVERWRITE_IF, 0, NtStatus::INVALID_PARAMETER),
    ];
    for (name, disp, options, status) in cases {
        assert_eq!(c.create(name, RW, disp, options).unwrap_err(), status, "{name:?} {disp} {options:#x}");
    }
    assert_eq!(c.create("x", RW, 6, 0).unwrap_err(), NtStatus::INVALID_PARAMETER);
    assert_eq!(c.create("x", 0x0040_0000, disposition::OPEN_IF, 0).unwrap_err(), NtStatus::ACCESS_DENIED, "reserved access bit");
    assert_eq!(c.create("x", access::ACCESS_SYSTEM_SECURITY, disposition::OPEN_IF, 0).unwrap_err(), NtStatus::PRIVILEGE_NOT_HELD);
    assert_eq!(c.create("x", RW, disposition::OPEN_IF, opt::DELETE_ON_CLOSE).unwrap_err(), NtStatus::INVALID_PARAMETER);
    assert_eq!(c.create("x", RW, disposition::OPEN_IF, opt::OPEN_BY_FILE_ID).unwrap_err(), NtStatus::NOT_SUPPORTED);
    let mut req = Client::create_req("x", RW, disposition::OPEN_IF, 0);
    req.impersonation_level = 4;
    assert_eq!(c.call(&req).status(), NtStatus(0xC000_00A5));
    // The share root.
    let root = c.create("", access::FILE_LIST_DIRECTORY, disposition::OPEN, 0).unwrap();
    assert!(root.file_attributes.is_directory());
    assert_eq!(c.create("", RW, disposition::CREATE, 0).unwrap_err(), NtStatus::OBJECT_NAME_COLLISION);
    assert_eq!(c.create("", RW, disposition::OPEN, opt::NON_DIRECTORY_FILE).unwrap_err(), NtStatus::FILE_IS_A_DIRECTORY);
    // Directories.
    let d = c.create("newdir", RW, disposition::CREATE, opt::DIRECTORY_FILE).unwrap();
    assert!(d.file_attributes.is_directory() && d.create_action == CreateAction::Created);
    assert!(c.server.is_directory("share", "NEWDIR"));
    assert_eq!(c.create("newdir", RW, disposition::CREATE, opt::DIRECTORY_FILE).unwrap_err(), NtStatus::OBJECT_NAME_COLLISION);
}

#[test]
fn access_checks() {
    let mut c = connect(Dialect::Smb311);
    let ro = c.create("hello.txt", access::FILE_READ_DATA, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.write(ro, 0, b"x"), Err(NtStatus::ACCESS_DENIED));
    assert_eq!(c.query(ro, info_type::FILE, 4, 40).status(), NtStatus::ACCESS_DENIED, "basic info needs FILE_READ_ATTRIBUTES");
    assert_eq!(c.set(ro, &FileEndOfFileInformation { end_of_file: 1 }), Err(NtStatus::ACCESS_DENIED));
    assert_eq!(c.set(ro, &FileDispositionInformation { delete_pending: true }), Err(NtStatus::ACCESS_DENIED));
    assert_eq!(c.set(ro, &FileBasicInformation::default()), Err(NtStatus::ACCESS_DENIED));
    assert_eq!(c.set(ro, &FileRenameInformation { replace_if_exists: false, file_name: "y".into() }), Err(NtStatus::ACCESS_DENIED));
    assert_eq!(c.call(&FlushRequest { file_id: ro }).status(), NtStatus::ACCESS_DENIED);
    let wo = c.create("hello.txt", access::FILE_WRITE_DATA, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.read(wo, 0, 1), Err(NtStatus::ACCESS_DENIED));
    let dir = c.create("dir", access::FILE_READ_ATTRIBUTES, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.list(dir, "*", 0, 65536), Err(NtStatus::ACCESS_DENIED));
    // Append-only access may only append.
    let ap = c.create("hello.txt", access::FILE_APPEND_DATA, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.write(ap, 0, b"x"), Err(NtStatus::ACCESS_DENIED));
    assert_eq!(c.write(ap, u64::MAX, b"!"), Ok(1));
    assert_eq!(c.server.file("share", "hello.txt").unwrap(), b"hello, world!");
    // Read-only share.
    c.tree_connect("readonly").unwrap();
    assert_eq!(c.create("r.txt", RW, disposition::OPEN, 0).unwrap_err(), NtStatus::ACCESS_DENIED);
    assert_eq!(c.create("n.txt", access::FILE_READ_DATA, disposition::CREATE, 0).unwrap_err(), NtStatus::ACCESS_DENIED);
    let r = c.create("r.txt", access::GENERIC_READ, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.read(r, 0, 100).unwrap(), b"read me");
    let r = c.create("r.txt", access::MAXIMUM_ALLOWED, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.write(r, 0, b"x"), Err(NtStatus::ACCESS_DENIED));
    // FILE_ATTRIBUTE_READONLY.
    c.tree_connect("share").unwrap();
    let mut req = Client::create_req("locked.txt", RW, disposition::CREATE, 0);
    req.file_attributes = FileAttributes::READONLY;
    let f = c.call(&req).ok::<CreateResponse>().unwrap().file_id;
    assert_eq!(c.write(f, 0, b"allowed on the creating handle"), Ok(30));
    c.close(f).unwrap();
    assert_eq!(c.create("locked.txt", RW, disposition::OPEN, 0).unwrap_err(), NtStatus::ACCESS_DENIED);
    assert_eq!(c.create("locked.txt", access::DELETE, disposition::OPEN, opt::DELETE_ON_CLOSE).unwrap_err(), NtStatus(0xC000_0121));
}

#[test]
fn sharing_violations() {
    let mut c = connect(Dialect::Smb311);
    let mut req = Client::create_req("hello.txt", access::FILE_READ_DATA, disposition::OPEN, 0);
    req.share_access = share_access::READ;
    let a = c.call(&req).ok::<CreateResponse>().unwrap().file_id;
    // Writer conflicts with share READ only.
    assert_eq!(c.create("hello.txt", access::FILE_WRITE_DATA, disposition::OPEN, 0).unwrap_err(), NtStatus::SHARING_VIOLATION);
    // A second reader that does not share read conflicts with the first reader.
    let mut no_share = Client::create_req("hello.txt", access::FILE_READ_DATA, disposition::OPEN, 0);
    no_share.share_access = 0;
    assert_eq!(c.call(&no_share).status(), NtStatus::SHARING_VIOLATION);
    // Attribute-only opens never conflict.
    let mut attr = Client::create_req("hello.txt", access::FILE_READ_ATTRIBUTES, disposition::OPEN, 0);
    attr.share_access = 0;
    let b = c.call(&attr).ok::<CreateResponse>().unwrap().file_id;
    // Compatible reader.
    let d = c.create("hello.txt", access::FILE_READ_DATA, disposition::OPEN, 0).unwrap().file_id;
    for id in [a, b, d] {
        c.close(id).unwrap();
    }
    let e = c.create("hello.txt", access::FILE_WRITE_DATA, disposition::OPEN, 0).unwrap().file_id;
    // DELETE needs FILE_SHARE_DELETE from the other opens.
    let mut excl = Client::create_req("hello.txt", access::DELETE, disposition::OPEN, 0);
    excl.share_access = share_access::READ | share_access::WRITE;
    let f = c.call(&excl).ok::<CreateResponse>().unwrap().file_id;
    let mut del = Client::create_req("hello.txt", access::FILE_READ_DATA, disposition::OPEN, 0);
    del.share_access = share_access::READ | share_access::WRITE;
    assert_eq!(c.call(&del).status(), NtStatus::SHARING_VIOLATION, "existing DELETE needs our FILE_SHARE_DELETE");
    c.close(e).unwrap();
    c.close(f).unwrap();
}

#[test]
fn delete_semantics() {
    let mut c = connect(Dialect::Smb311);
    // DELETE_ON_CLOSE removes the file when the handle closes.
    let f = c.create("hello.txt", access::DELETE | access::FILE_READ_DATA, disposition::OPEN, opt::DELETE_ON_CLOSE).unwrap().file_id;
    assert!(c.server.file("share", "hello.txt").is_some());
    let closed = c.close(f).unwrap();
    assert_eq!(closed.end_of_file, 12, "POSTQUERY_ATTRIB reports the file as it was");
    assert!(c.server.file("share", "hello.txt").is_none());
    // Disposition: delete pending until the last handle closes; new opens see DELETE_PENDING.
    c.server.put_file("share", "pending.txt", b"p");
    let a = c.open_file("pending.txt");
    let b = c.open_file("pending.txt");
    c.set(a, &FileDispositionInformation { delete_pending: true }).unwrap();
    let std = c.query(a, info_type::FILE, 5, 24).ok::<QueryInfoResponse>().unwrap();
    assert!(FileStandardInformation::decode(&std.output).unwrap().delete_pending);
    assert_eq!(c.create("pending.txt", RW, disposition::OPEN, 0).unwrap_err(), NtStatus::DELETE_PENDING);
    c.close(a).unwrap();
    assert!(c.server.file("share", "pending.txt").is_some(), "b still open");
    c.close(b).unwrap();
    assert!(c.server.file("share", "pending.txt").is_none());
    // Clearing the disposition keeps the file.
    c.server.put_file("share", "keep.txt", b"k");
    let k = c.open_file("keep.txt");
    c.set(k, &FileDispositionInformation { delete_pending: true }).unwrap();
    c.set(k, &FileDispositionInformation { delete_pending: false }).unwrap();
    c.close(k).unwrap();
    assert!(c.server.file("share", "keep.txt").is_some());
    // Directories must be empty.
    let d = c.create("dir", access::DELETE | access::FILE_LIST_DIRECTORY, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.set(d, &FileDispositionInformation { delete_pending: true }), Err(NtStatus::DIRECTORY_NOT_EMPTY));
    assert_eq!(c.create("dir", access::DELETE, disposition::OPEN, opt::DELETE_ON_CLOSE).unwrap_err(), NtStatus::DIRECTORY_NOT_EMPTY);
    let e = c.create("empty", access::DELETE, disposition::CREATE, opt::DIRECTORY_FILE | opt::DELETE_ON_CLOSE).unwrap().file_id;
    c.close(e).unwrap();
    assert!(!c.server.is_directory("share", "empty"));
    // A delete-pending directory refuses new children.
    let p = c.create("pdir", access::DELETE, disposition::CREATE, opt::DIRECTORY_FILE).unwrap().file_id;
    c.set(p, &FileDispositionInformation { delete_pending: true }).unwrap();
    assert_eq!(c.create("pdir\\child", RW, disposition::CREATE, 0).unwrap_err(), NtStatus::DELETE_PENDING);
    c.close(p).unwrap();
    // The root cannot be deleted.
    let root = c.create("", access::DELETE, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.set(root, &FileDispositionInformation { delete_pending: true }), Err(NtStatus::ACCESS_DENIED));
}

#[test]
fn read_and_write() {
    let mut c = connect(Dialect::Smb302);
    let f = c.open_file("hello.txt");
    assert_eq!(c.read(f, 0, 5).unwrap(), b"hello");
    assert_eq!(c.read(f, 7, 100).unwrap(), b"world");
    assert_eq!(c.read(f, 12, 1), Err(NtStatus::END_OF_FILE));
    assert_eq!(c.read(f, 100, 1), Err(NtStatus::END_OF_FILE));
    assert_eq!(c.read(f, 12, 0).unwrap(), b"", "zero-length read at EOF");
    let req = ReadRequest { padding: 0x50, flags: 0, length: 100, offset: 7, file_id: f, minimum_count: 6, remaining_bytes: 0 };
    assert_eq!(c.call(&req).status(), NtStatus::END_OF_FILE, "MinimumCount");
    // Extending writes zero-fill.
    assert_eq!(c.write(f, 15, b"!").unwrap(), 1);
    assert_eq!(c.server.file("share", "hello.txt").unwrap(), b"hello, world\0\0\0!");
    assert_eq!(c.write(f, u64::MAX - 1, b"xx"), Err(NtStatus::DISK_FULL));
    assert_eq!(c.write(f, 1 << 40, b"x"), Err(NtStatus::DISK_FULL));
    // Above MaxRead/MaxWrite.
    let mut c = connect_with(server().with_max_read_size(4096).with_max_write_size(4096), Dialect::Smb311, "share");
    let f = c.open_file("hello.txt");
    assert_eq!(c.read(f, 0, 4097), Err(NtStatus::INVALID_PARAMETER));
    assert_eq!(c.write(f, 0, &[0; 4097]), Err(NtStatus::INVALID_PARAMETER));
    // Directories are not readable.
    let d = c.create("dir", RW, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.read(d, 0, 1), Err(NtStatus::INVALID_DEVICE_REQUEST));
    assert_eq!(c.write(d, 0, b"x"), Err(NtStatus::INVALID_DEVICE_REQUEST));
    // Unknown handles.
    assert_eq!(c.read(FileId::new(1, 2), 0, 1), Err(NtStatus::FILE_CLOSED));
    c.close(f).unwrap();
    assert_eq!(c.close(f).unwrap_err(), NtStatus::FILE_CLOSED);
    assert_eq!(c.call(&FlushRequest { file_id: d }).status(), NtStatus::SUCCESS);
}

#[test]
fn handles_are_bound_to_their_tree() {
    let mut c = connect(Dialect::Smb311);
    let f = c.open_file("hello.txt");
    let first = c.tree_id;
    c.tree_connect("share").unwrap();
    assert_eq!(c.read(f, 0, 1), Err(NtStatus::FILE_CLOSED));
    c.tree_id = first;
    assert_eq!(c.read(f, 0, 1).unwrap(), b"h");
    c.call(&TreeDisconnectRequest);
    assert_eq!(c.server.open_handle_count(), 0, "TREE_DISCONNECT closes the tree's handles");
}

fn names(entries: &[DirectoryEntry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

#[test]
fn query_directory() {
    let mut c = connect(Dialect::Smb311);
    for n in ["b.txt", "a.txt", "C.dat", "abc"] {
        c.server.put_file("share", &format!("list\\{n}"), n.as_bytes());
    }
    let d = c.create("list", access::FILE_LIST_DIRECTORY, disposition::OPEN, opt::DIRECTORY_FILE).unwrap().file_id;
    let all = c.list(d, "*", 0, 65536).unwrap();
    assert_eq!(names(&all), [".", "..", "a.txt", "abc", "b.txt", "C.dat"]);
    assert!(all[0].is_directory() && !all[2].is_directory());
    assert_eq!(all[5].size, 5);
    assert_ne!(all[2].file_id, 0);
    assert_eq!(c.list(d, "*", 0, 65536), Err(NtStatus::NO_MORE_FILES));
    // [MS-SMB2] 3.3.5.18: SMB2_REOPEN adopts a new pattern; RESTART_SCANS alone rewinds but keeps the pattern of the
    // first query (as Windows does), and a pattern without either flag is ignored.
    let (restart, reopen) = (query_directory_flags::RESTART_SCANS, query_directory_flags::RESTART_SCANS | query_directory_flags::REOPEN);
    assert_eq!(names(&c.list(d, "*.TXT", restart, 65536).unwrap()), [".", "..", "a.txt", "abc", "b.txt", "C.dat"]);
    assert_eq!(names(&c.list(d, "*.TXT", reopen, 65536).unwrap()), ["a.txt", "b.txt"]);
    assert_eq!(names(&c.list(d, "a??", restart, 65536).unwrap()), ["a.txt", "b.txt"]);
    assert_eq!(names(&c.list(d, "a??", query_directory_flags::REOPEN, 65536).unwrap()), ["abc"]);
    assert_eq!(names(&c.list(d, "c.dat", reopen, 65536).unwrap()), ["C.dat"]);
    assert_eq!(c.list(d, "zzz", reopen, 65536), Err(NtStatus::NO_SUCH_FILE));
    assert_eq!(c.list(d, "zzz", 0, 65536), Err(NtStatus::NO_SUCH_FILE));
    // RETURN_SINGLE_ENTRY and paging by OutputBufferLength.
    let one = c.list(d, "*", reopen | query_directory_flags::RETURN_SINGLE_ENTRY, 65536).unwrap();
    assert_eq!(names(&one), ["."]);
    let mut paged = Vec::new();
    loop {
        match c.list(d, "*", 0, 120) {
            Ok(page) => {
                assert_eq!(page.len(), 1, "120 bytes hold one entry");
                paged.extend(page);
            }
            Err(status) => {
                assert_eq!(status, NtStatus::NO_MORE_FILES);
                break;
            }
        }
    }
    assert_eq!(names(&paged), ["..", "a.txt", "abc", "b.txt", "C.dat"]);
    assert_eq!(c.list(d, "*", query_directory_flags::RESTART_SCANS, 103), Err(NtStatus::INFO_LENGTH_MISMATCH));
    // Errors.
    let f = c.open_file("hello.txt");
    assert_eq!(c.list(f, "*", 0, 65536), Err(NtStatus::INVALID_PARAMETER));
    assert_eq!(c.list(d, "*", 0, (1 << 20) + 1), Err(NtStatus::INVALID_PARAMETER));
    let req = QueryDirectoryRequest {
        file_information_class: 0x0C,
        flags: 0,
        file_index: 0,
        file_id: d,
        pattern: "*".into(),
        output_buffer_length: 1000,
    };
    assert_eq!(c.call(&req).status(), NtStatus::INVALID_INFO_CLASS);
    // Other classes.
    for class in [1, 2, 3, 0x26] {
        let req = QueryDirectoryRequest {
            file_information_class: class,
            flags: 1,
            file_index: 0,
            file_id: d,
            pattern: "*".into(),
            output_buffer_length: 4096,
        };
        let out: QueryDirectoryResponse = c.call(&req).ok().unwrap();
        assert_eq!(decode_directory(class, &out.output, 100).unwrap().len(), 6);
    }
    // The root lists `.` and `..` too.
    let root = c.create("", access::FILE_LIST_DIRECTORY, disposition::OPEN, 0).unwrap().file_id;
    let entries = c.list(root, "*", 0, 65536).unwrap();
    assert_eq!(&names(&entries)[..2], [".", ".."]);
}

#[test]
fn query_info_classes() {
    let mut c = connect(Dialect::Smb311);
    let f = c.open_file("dir\\sub\\deep.bin");
    let out = |r: Resp| r.ok::<QueryInfoResponse>().unwrap().output;
    let basic = FileBasicInformation::decode(&out(c.query(f, info_type::FILE, 4, 40))).unwrap();
    assert!(basic.file_attributes.contains(FileAttributes::ARCHIVE));
    assert_eq!(basic.creation_time, c.server.now());
    let std = FileStandardInformation::decode(&out(c.query(f, info_type::FILE, 5, 24))).unwrap();
    assert_eq!((std.end_of_file, std.allocation_size, std.directory), (100, 4096, false));
    let net = FileNetworkOpenInformation::decode(&out(c.query(f, info_type::FILE, 0x22, 56))).unwrap();
    assert_eq!(net.end_of_file, 100);
    let all = FileAllInformation::decode(&out(c.query(f, info_type::FILE, 0x12, 4096))).unwrap();
    assert_eq!(all.file_name, "\\dir\\sub\\deep.bin");
    assert_eq!(all.standard.end_of_file, 100);
    // Too small for the fixed part: STATUS_INFO_LENGTH_MISMATCH; too small for the name: STATUS_BUFFER_OVERFLOW.
    assert_eq!(c.query(f, info_type::FILE, 4, 39).status(), NtStatus::INFO_LENGTH_MISMATCH);
    assert_eq!(c.query(f, info_type::FILE, 0x12, 99).status(), NtStatus::INFO_LENGTH_MISMATCH);
    let r = c.query(f, info_type::FILE, 0x12, 104);
    assert_eq!(r.status(), NtStatus::BUFFER_OVERFLOW);
    assert_eq!(r.body::<QueryInfoResponse>().output.len(), 104);
    assert_eq!(c.query(f, info_type::FILE, 0x7F, 100).status(), NtStatus::INVALID_INFO_CLASS);
    assert_eq!(c.query(f, info_type::FILE, 4, (1 << 20) + 1).status(), NtStatus::INVALID_PARAMETER);
    assert_eq!(c.query(f, 9, 4, 100).status(), NtStatus::INVALID_PARAMETER);
    assert_eq!(c.query(f, info_type::QUOTA, 0, 100).status(), NtStatus::NOT_SUPPORTED);
    for class in [6, 7, 8, 9, 14, 16, 17, 22, 35] {
        assert_eq!(c.query(f, info_type::FILE, class, 1024).status(), NtStatus::SUCCESS, "class {class}");
    }
    for class in [1, 3, 4, 5, 7, 11] {
        assert_eq!(c.query(f, info_type::FILESYSTEM, class, 1024).status(), NtStatus::SUCCESS, "fs class {class}");
    }
    let size = FileFsFullSizeInformation::decode(&out(c.query(f, info_type::FILESYSTEM, 7, 32))).unwrap();
    assert_eq!(size.bytes_per_sector * size.sectors_per_allocation_unit, 4096);
    assert_eq!(c.query(f, info_type::SECURITY, 0, 100).status(), NtStatus::SUCCESS);
    // Directories.
    let d = c.create("dir", access::GENERIC_READ, disposition::OPEN, 0).unwrap().file_id;
    let std = FileStandardInformation::decode(&out(c.query(d, info_type::FILE, 5, 24))).unwrap();
    assert!(std.directory);
}

#[test]
fn set_info_basic_and_end_of_file() {
    let mut c = connect(Dialect::Smb311);
    let f = c.open_file("hello.txt");
    let t = FileTime::from_raw(133_000_000_000_000_000);
    let info = FileBasicInformation { last_write_time: t, file_attributes: FileAttributes::HIDDEN, ..Default::default() };
    c.set(f, &info).unwrap();
    let basic = FileBasicInformation::decode(&c.query(f, info_type::FILE, 4, 40).body::<QueryInfoResponse>().output).unwrap();
    assert_eq!((basic.last_write_time, basic.file_attributes), (t, FileAttributes::HIDDEN));
    assert_ne!(basic.creation_time, t, "zero leaves a time unchanged");
    let keep = FileBasicInformation { last_write_time: FileTime::from_raw(u64::MAX), ..Default::default() };
    c.set(f, &keep).unwrap();
    let basic = FileBasicInformation::decode(&c.query(f, info_type::FILE, 4, 40).body::<QueryInfoResponse>().output).unwrap();
    assert_eq!(basic.last_write_time, t, "-1 leaves a time unchanged");
    let dir_attr = FileBasicInformation { file_attributes: FileAttributes::DIRECTORY, ..Default::default() };
    assert_eq!(c.set(f, &dir_attr), Err(NtStatus::INVALID_PARAMETER));
    let short =
        SetInfoRequest { info_type: info_type::FILE, file_info_class: 4, additional_information: 0, file_id: f, buffer: vec![0; 39] };
    assert_eq!(c.call(&short).status(), NtStatus::INFO_LENGTH_MISMATCH);
    // End of file.
    c.set(f, &FileEndOfFileInformation { end_of_file: 5 }).unwrap();
    assert_eq!(c.server.file("share", "hello.txt").unwrap(), b"hello");
    c.set(f, &FileEndOfFileInformation { end_of_file: 7 }).unwrap();
    assert_eq!(c.server.file("share", "hello.txt").unwrap(), b"hello\0\0");
    assert_eq!(c.set(f, &FileEndOfFileInformation { end_of_file: 1 << 40 }), Err(NtStatus::DISK_FULL));
    let d = c.create("dir", RW, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(c.set(d, &FileEndOfFileInformation { end_of_file: 1 }), Err(NtStatus::INVALID_PARAMETER));
    let unknown =
        SetInfoRequest { info_type: info_type::FILE, file_info_class: 0x7F, additional_information: 0, file_id: f, buffer: vec![0; 8] };
    assert_eq!(c.call(&unknown).status(), NtStatus::INVALID_INFO_CLASS);
    let security = SetInfoRequest { info_type: info_type::SECURITY, ..unknown };
    assert_eq!(c.call(&security).status(), NtStatus::NOT_SUPPORTED);
}

#[test]
fn rename() {
    let mut c = connect(Dialect::Smb311);
    let rename =
        |c: &mut Client, id, name: &str, replace| c.set(id, &FileRenameInformation { replace_if_exists: replace, file_name: name.into() });
    let f = c.open_file("hello.txt");
    rename(&mut c, f, "renamed.txt", false).unwrap();
    assert_eq!(c.server.file("share", "renamed.txt").unwrap(), b"hello, world");
    assert!(c.server.file("share", "hello.txt").is_none());
    // Case-only rename.
    rename(&mut c, f, "RENAMED.txt", false).unwrap();
    assert_eq!(c.server.list("share", "").unwrap().iter().filter(|e| e.name == "RENAMED.txt").count(), 1);
    // Cross-directory move.
    rename(&mut c, f, "dir\\sub\\moved.txt", false).unwrap();
    assert!(c.server.file("share", "dir\\sub\\moved.txt").is_some());
    // The handle follows the file.
    assert_eq!(c.read(f, 0, 5).unwrap(), b"hello");
    // Collisions.
    c.server.put_file("share", "other.txt", b"other");
    assert_eq!(rename(&mut c, f, "other.txt", false), Err(NtStatus::OBJECT_NAME_COLLISION));
    rename(&mut c, f, "other.txt", true).unwrap();
    assert_eq!(c.server.file("share", "other.txt").unwrap(), b"hello, world");
    assert_eq!(rename(&mut c, f, "dir", true), Err(NtStatus::ACCESS_DENIED), "cannot replace a directory");
    c.server.put_file("share", "busy.txt", b"b");
    let busy = c.open_file("busy.txt");
    assert_eq!(rename(&mut c, f, "busy.txt", true), Err(NtStatus::ACCESS_DENIED), "target is open");
    c.close(busy).unwrap();
    assert_eq!(rename(&mut c, f, "nope\\x", false), Err(NtStatus::OBJECT_PATH_NOT_FOUND));
    assert_eq!(rename(&mut c, f, "a:b", false), Err(NtStatus::OBJECT_NAME_INVALID));
    assert_eq!(rename(&mut c, f, "", false), Err(NtStatus::INVALID_PARAMETER));
    rename(&mut c, f, "\\lead.txt", false).unwrap();
    assert!(c.server.file("share", "lead.txt").is_some());
    c.close(f).unwrap();
    // Directories: no moves into themselves; open handles below block the move.
    let d = c.create("dir", access::DELETE | access::FILE_LIST_DIRECTORY, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(rename(&mut c, d, "dir\\sub\\inner", false), Err(NtStatus::INVALID_PARAMETER));
    let inner = c.open_file("dir\\sub\\deep.bin");
    assert_eq!(rename(&mut c, d, "dir2", false), Err(NtStatus::ACCESS_DENIED));
    c.close(inner).unwrap();
    rename(&mut c, d, "dir2", false).unwrap();
    assert!(c.server.file("share", "dir2\\sub\\deep.bin").is_some());
    let root = c.create("", access::DELETE, disposition::OPEN, 0).unwrap().file_id;
    assert_eq!(rename(&mut c, root, "x", false), Err(NtStatus::INVALID_PARAMETER));
    // A RootDirectory handle is invalid for network renames.
    let mut buf = FileRenameInformation { replace_if_exists: false, file_name: "z".into() }.encode().unwrap();
    buf[8] = 1;
    let f = c.open_file("lead.txt");
    let req = SetInfoRequest { info_type: info_type::FILE, file_info_class: 0x0A, additional_information: 0, file_id: f, buffer: buf };
    assert_eq!(c.call(&req).status(), NtStatus::INVALID_PARAMETER);
}

/// Runs NetrShareEnum through the srvsvc pipe with FSCTL_PIPE_TRANSCEIVE and READ, as the client does.
#[test]
fn srvsvc_share_enumeration() {
    let mut c = connect_with(server(), Dialect::Smb311, "IPC$");
    assert_eq!(c.create("lsarpc", RW, disposition::OPEN, 0).unwrap_err(), NtStatus::OBJECT_NAME_NOT_FOUND);
    let pipe = c.create("srvsvc", RW, disposition::OPEN, 0).unwrap().file_id;
    let mut rpc = crate::rpc::SrvsvcClient::new("MEMSRV", 100, 1 << 20).unwrap();
    // BIND via WRITE + READ.
    let bind = rpc.bind().unwrap();
    assert_eq!(c.write(pipe, 0, &bind).unwrap() as usize, bind.len());
    let mut action = rpc.receive(&c.read(pipe, 0, 4280).unwrap()).unwrap();
    assert_eq!(c.read(pipe, 0, 10), Err(NtStatus(0xC000_00D9)), "pipe empty");
    // Request via transceive with a small MaxOutputResponse: BUFFER_OVERFLOW, then READ the rest.
    let shares = loop {
        match action {
            crate::rpc::Action::Send(pdus) => {
                let pdu = pdus.into_iter().next().unwrap();
                let r = c.ioctl(FSCTL_PIPE_TRANSCEIVE, pipe, pdu, 64);
                assert_eq!(r.status(), NtStatus::BUFFER_OVERFLOW);
                let body: IoctlResponse = r.body();
                assert_eq!(body.output.len(), 64);
                action = rpc.receive(&body.output).unwrap();
                // A second transceive while data is pending is STATUS_PIPE_BUSY.
                assert_eq!(c.ioctl(FSCTL_PIPE_TRANSCEIVE, pipe, vec![0; 16], 64).status(), NtStatus(0xC000_00AE));
            }
            crate::rpc::Action::Receive => {
                let resp = c.call(&ReadRequest {
                    padding: 0x50,
                    flags: 0,
                    length: 32,
                    offset: 0,
                    file_id: pipe,
                    minimum_count: 0,
                    remaining_bytes: 0,
                });
                assert!(matches!(resp.status(), NtStatus::SUCCESS | NtStatus::BUFFER_OVERFLOW));
                action = rpc.receive(&resp.body::<ReadResponse>().data).unwrap();
            }
            crate::rpc::Action::Done(shares) => break shares,
        }
    };
    let names: Vec<&str> = shares.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["share", "secure", "readonly", "IPC$"]);
    assert_eq!(shares[0].remark, "test share");
    assert!(shares[3].is_ipc() && shares[3].is_special());
    // Pipe info and unsupported operations.
    assert_eq!(c.query(pipe, info_type::FILE, 5, 24).status(), NtStatus::SUCCESS);
    assert_eq!(c.query(pipe, info_type::FILE, 4, 40).status(), NtStatus::NOT_SUPPORTED);
    assert_eq!(c.list(pipe, "*", 0, 1000), Err(NtStatus::INVALID_PARAMETER));
    let mut not_a_request = bind.clone();
    not_a_request[2] = 2; // PTYPE response: clients never send it
    assert_eq!(c.write(pipe, 0, &not_a_request), Err(NtStatus::INVALID_PARAMETER));
    c.close(pipe).unwrap();
}

#[test]
fn ioctl_errors() {
    let mut c = connect(Dialect::Smb311);
    let f = c.open_file("hello.txt");
    assert_eq!(c.ioctl(FSCTL_PIPE_TRANSCEIVE, f, vec![1], 100).status(), NtStatus::INVALID_DEVICE_REQUEST);
    assert_eq!(c.ioctl(0x0006_0194, FileId::ANY, vec![0; 4], 100).status(), NtStatus::FS_DRIVER_REQUIRED);
    assert_eq!(c.ioctl(0x0009_00A8, f, vec![], 100).status(), NtStatus::INVALID_DEVICE_REQUEST);
    assert_eq!(c.ioctl(0x0009_00A8, f, vec![], (1 << 20) + 1).status(), NtStatus::INVALID_PARAMETER);
    let req = IoctlRequest {
        ctl_code: FSCTL_PIPE_TRANSCEIVE,
        file_id: f,
        input: vec![],
        max_input_response: 0,
        max_output_response: 0,
        flags: 0,
    };
    assert_eq!(c.call(&req).status(), NtStatus::NOT_SUPPORTED, "not an FSCTL");
    for cmd in [Command::Lock, Command::ChangeNotify] {
        let mut h = c.header(cmd, 1);
        h.flags = HeaderFlags::empty();
        let mut msg = encode_message(&h, &EchoRequest).unwrap();
        msg[12..14].copy_from_slice(&cmd.code().to_le_bytes());
        let msg = c.protect(msg);
        assert_eq!(c.roundtrip(&msg).status(), NtStatus::NOT_SUPPORTED);
    }
    // An unknown command code gets STATUS_INVALID_PARAMETER with the code echoed.
    let h = c.header(Command::Echo, 1);
    let mut msg = encode_message(&h, &EchoRequest).unwrap();
    msg[12..14].copy_from_slice(&0x0042u16.to_le_bytes());
    let msg = c.protect(msg);
    let out = c.send_raw(&msg);
    assert_eq!(&out[0][12..14], &[0x42, 0]);
    assert_eq!(u32::from_le_bytes(out[0][8..12].try_into().unwrap()), NtStatus::INVALID_PARAMETER.0);
    // CANCEL gets no response and consumes no MessageId.
    let mut h = c.header(Command::Cancel, 1);
    c.next_mid -= 1;
    h.flags = HeaderFlags::empty();
    let msg = encode_message(&h, &CancelRequest).unwrap();
    assert!(c.send_raw(&msg).is_empty());
    assert_eq!(c.call(&EchoRequest).status(), NtStatus::SUCCESS);
}

/// Build a compound chain from already encoded requests: 8-byte aligned, NextCommand set, optionally signed each.
fn compound(c: &mut Client, mut parts: Vec<Vec<u8>>, related: bool) -> Vec<u8> {
    let n = parts.len();
    let mut out = Vec::new();
    for (i, p) in parts.iter_mut().enumerate() {
        if related && i > 0 {
            p[16] |= 0x04;
        }
        if i + 1 < n {
            p.resize(p.len().next_multiple_of(8), 0);
            let len = p.len() as u32;
            p[20..24].copy_from_slice(&len.to_le_bytes());
        }
        if c.sign && !c.encrypt {
            let keys = c.keys.as_ref().unwrap();
            crate::crypto::sign(c.signing, keys.signing_key(), p, Role::Client, false).unwrap();
        }
        out.extend_from_slice(p);
    }
    if c.encrypt {
        let sign = std::mem::replace(&mut c.sign, false);
        out = c.protect(out);
        c.sign = sign;
    }
    out
}

fn split(msg: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let next = u32::from_le_bytes(msg[pos + 20..pos + 24].try_into().unwrap()) as usize;
        let end = if next == 0 { msg.len() } else { pos + next };
        out.push(msg[pos..end].to_vec());
        if next == 0 {
            return out;
        }
        pos = end;
    }
}

#[test]
fn related_compound_create_read_close() {
    for encrypted in [false, true] {
        let srv = server().with_encrypt_data(encrypted);
        let mut c = connect_with(srv, Dialect::Smb311, "share");
        let create = c.plain(&Client::create_req("hello.txt", RW, disposition::OPEN, 0));
        let read = c.plain(&ReadRequest {
            padding: 0x50,
            flags: 0,
            length: 5,
            offset: 0,
            file_id: FileId::ANY,
            minimum_count: 0,
            remaining_bytes: 0,
        });
        let close = c.plain(&CloseRequest { flags: 0, file_id: FileId::ANY });
        let msg = compound(&mut c, vec![create, read, close], true);
        let out = c.send_raw(&msg);
        assert_eq!(out.len(), 1);
        let plain = if encrypted {
            assert!(out[0].starts_with(b"\xFDSMB"));
            let key = c.keys.as_ref().unwrap().opening_key(Role::Client).unwrap();
            crate::crypto::decrypt(key, &out[0], c.session_id).unwrap()
        } else {
            out[0].clone()
        };
        let parts = split(&plain);
        assert_eq!(parts.len(), 3);
        for (i, p) in parts.iter().enumerate() {
            let h = Header::decode(&{
                let mut z = p.clone();
                z[20..24].fill(0);
                z
            })
            .unwrap();
            assert_eq!(h.status, NtStatus::SUCCESS, "element {i}");
            assert_eq!(h.flags.contains(HeaderFlags::RELATED_OPERATIONS), i > 0);
            if !encrypted {
                crate::crypto::verify(c.signing, c.keys.as_ref().unwrap().signing_key(), p, Role::Server, false).unwrap();
            }
        }
        let mut read = parts[1].clone();
        read[20..24].fill(0);
        assert_eq!(decode_body::<ReadResponse>(&read).unwrap().data, b"hello");
        assert_eq!(c.server.open_handle_count(), 0);
    }
}

#[test]
fn related_compound_propagates_the_first_failure() {
    let mut c = connect(Dialect::Smb210);
    let create = c.plain(&Client::create_req("missing.txt", RW, disposition::OPEN, 0));
    let close = c.plain(&CloseRequest { flags: 0, file_id: FileId::ANY });
    let msg = compound(&mut c, vec![create, close], true);
    let parts = split(&c.send_raw(&msg)[0]);
    let status = |p: &Vec<u8>| NtStatus(u32::from_le_bytes(p[8..12].try_into().unwrap()));
    assert_eq!(status(&parts[0]), NtStatus::OBJECT_NAME_NOT_FOUND);
    assert_eq!(status(&parts[1]), NtStatus::OBJECT_NAME_NOT_FOUND);
    // Unrelated compound: independent requests.
    let a = c.plain(&EchoRequest);
    let b = c.plain(&CloseRequest { flags: 0, file_id: FileId::ANY });
    let msg = compound(&mut c, vec![a, b], false);
    let parts = split(&c.send_raw(&msg)[0]);
    assert_eq!((status(&parts[0]), status(&parts[1])), (NtStatus::SUCCESS, NtStatus::FILE_CLOSED));
    // A chain that starts with a related request is invalid.
    let a = c.plain(&EchoRequest);
    let mut a2 = a.clone();
    a2[16] |= 0x04;
    let msg = c.protect(a2);
    assert_eq!(c.roundtrip(&msg).status(), NtStatus::INVALID_PARAMETER);
    // Misaligned NextCommand disconnects.
    let mut a = c.plain(&EchoRequest);
    let b = c.plain(&EchoRequest);
    let bad = a.len() as u32 + 1;
    a[20..24].copy_from_slice(&bad.to_le_bytes());
    a.push(0);
    a.extend_from_slice(&b);
    assert!(c.send_raw(&a).is_empty());
}
