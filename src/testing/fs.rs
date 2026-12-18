//! In-memory file tree of one disk share: case-insensitive, case-preserving names ([MS-FSCC] 2.1.5), `\`
//! separators, and the name validation rules of [MS-FSCC] 2.1.5.2 / 2.1.4.

use crate::NtStatus;
use crate::smb2::{FileAttributes, FileTime};
use std::collections::{BTreeMap, HashMap};

/// Index of a node; doubles as the FileId / IndexNumber reported to clients.
pub(crate) type NodeId = u64;

/// Longest path component accepted ([MS-FSCC] 2.1.5.2: 255 characters), counted in UTF-16 code units as on the wire
/// (a non-BMP character takes two).
const MAX_COMPONENT: usize = 255;

#[derive(Debug)]
pub(crate) enum Kind {
    File(Vec<u8>),
    /// Children keyed by [`fold`]ed name.
    Dir(BTreeMap<String, NodeId>),
    /// A symbolic link (a reparse point) to a directory or a file elsewhere. Its target is not modelled: a path
    /// through it stops with STATUS_STOPPED_ON_SYMLINK, as on Windows, where the client resolves links.
    Link {
        /// Whether it links to a directory (FILE_ATTRIBUTE_DIRECTORY).
        directory: bool,
    },
}

#[derive(Debug)]
pub(crate) struct Node {
    pub(crate) name: String,
    pub(crate) parent: Option<NodeId>,
    pub(crate) kind: Kind,
    /// Attributes without FILE_ATTRIBUTE_DIRECTORY (added by [`Node::attributes`]).
    pub(crate) attributes: FileAttributes,
    pub(crate) created: FileTime,
    pub(crate) accessed: FileTime,
    pub(crate) written: FileTime,
    pub(crate) changed: FileTime,
    /// Set by FileDispositionInformation or a closed DELETE_ON_CLOSE open; the node is removed with its last open.
    pub(crate) delete_pending: bool,
}

impl Node {
    pub(crate) const fn is_dir(&self) -> bool {
        matches!(self.kind, Kind::Dir(_))
    }

    pub(crate) const fn is_link(&self) -> bool {
        matches!(self.kind, Kind::Link { .. })
    }

    /// A directory, or a link that presents itself as one.
    pub(crate) const fn has_directory_attribute(&self) -> bool {
        matches!(self.kind, Kind::Dir(_) | Kind::Link { directory: true })
    }

    pub(crate) fn size(&self) -> u64 {
        match &self.kind {
            Kind::File(data) => data.len() as u64,
            Kind::Dir(_) | Kind::Link { .. } => 0,
        }
    }

    /// AllocationSize: the size rounded up to 4 KiB clusters.
    pub(crate) fn allocation(&self) -> u64 {
        self.size().next_multiple_of(4096)
    }

    /// Attributes as reported on the wire ([MS-FSCC] 2.6): DIRECTORY for directories, NORMAL when nothing else is set.
    pub(crate) fn attributes(&self) -> FileAttributes {
        let mut a = self.attributes;
        if self.is_link() {
            a |= FileAttributes::REPARSE_POINT;
        }
        if self.has_directory_attribute() {
            a |= FileAttributes::DIRECTORY;
        } else if a.is_empty() {
            a = FileAttributes::NORMAL;
        }
        a
    }

    pub(crate) fn has_children(&self) -> bool {
        matches!(&self.kind, Kind::Dir(children) if !children.is_empty())
    }
}

/// Case-folding key for names: each character mapped by its simple (1:1) uppercase mapping, like the Windows upcase
/// table; characters whose uppercase form is longer stay as they are.
pub(crate) fn fold(name: &str) -> String {
    name.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// Split a share-relative path into validated components. The empty path is the share root.
///
/// [MS-FSCC] 2.1.5.2: components are non-empty, at most 255 characters, and contain no control characters or any of
/// `" * / : < > ? |`; `.` and `..` are not file names. A leading `\` is rejected by the caller with
/// STATUS_INVALID_PARAMETER ([MS-SMB2] 3.3.5.9).
pub(crate) fn split_path(path: &str) -> Result<Vec<&str>, NtStatus> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    path.split('\\').map(|c| if valid_component(c) { Ok(c) } else { Err(NtStatus::OBJECT_NAME_INVALID) }).collect()
}

fn valid_component(c: &str) -> bool {
    !c.is_empty()
        && c != "."
        && c != ".."
        && c.encode_utf16().count() <= MAX_COMPONENT
        && !c.chars().any(|ch| (ch as u32) < 0x20 || matches!(ch, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '|'))
}

/// Where a path leads: the parent directory and, for a non-root path, the final name and the node it names (if any).
#[derive(Debug)]
pub(crate) struct Resolved<'a> {
    pub(crate) parent: NodeId,
    pub(crate) name: Option<&'a str>,
    pub(crate) node: Option<NodeId>,
}

/// One share's tree.
#[derive(Debug)]
pub(crate) struct FsTree {
    nodes: HashMap<NodeId, Node>,
    next: NodeId,
    root: NodeId,
}

impl FsTree {
    pub(crate) fn new(now: FileTime) -> Self {
        let mut tree = Self { nodes: HashMap::new(), next: 1, root: 0 };
        tree.root = tree.insert(String::new(), None, Kind::Dir(BTreeMap::new()), FileAttributes::empty(), now);
        tree
    }

    pub(crate) const fn root(&self) -> NodeId {
        self.root
    }

    pub(crate) fn get(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id)
    }

    pub(crate) fn get_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.get_mut(&id)
    }

    fn insert(&mut self, name: String, parent: Option<NodeId>, kind: Kind, attributes: FileAttributes, now: FileTime) -> NodeId {
        let id = self.next;
        self.next += 1;
        let node = Node { name, parent, kind, attributes, created: now, accessed: now, written: now, changed: now, delete_pending: false };
        self.nodes.insert(id, node);
        id
    }

    /// Child of directory `dir` named `name` (case-insensitively).
    pub(crate) fn child(&self, dir: NodeId, name: &str) -> Option<NodeId> {
        match &self.nodes.get(&dir)?.kind {
            Kind::Dir(children) => children.get(&fold(name)).copied(),
            Kind::File(_) | Kind::Link { .. } => None,
        }
    }

    /// Children of `dir` in case-insensitive name order.
    pub(crate) fn children(&self, dir: NodeId) -> Vec<NodeId> {
        match self.nodes.get(&dir).map(|n| &n.kind) {
            Some(Kind::Dir(children)) => children.values().copied().collect(),
            _ => Vec::new(),
        }
    }

    /// Walk `components`. A missing or non-directory intermediate component is STATUS_OBJECT_PATH_NOT_FOUND
    /// ([MS-FSA] 2.1.5.1), a link STATUS_STOPPED_ON_SYMLINK ([MS-SMB2] 3.3.5.9); the last component may be absent.
    pub(crate) fn resolve<'a>(&self, components: &[&'a str]) -> Result<Resolved<'a>, NtStatus> {
        let Some((last, dirs)) = components.split_last() else {
            return Ok(Resolved { parent: self.root, name: None, node: Some(self.root) });
        };
        let mut dir = self.root;
        for c in dirs {
            let next = self.child(dir, c).and_then(|id| Some((id, self.nodes.get(&id)?)));
            dir = match next {
                Some((_, node)) if node.is_link() => return Err(NtStatus::STOPPED_ON_SYMLINK),
                Some((id, node)) if node.is_dir() => id,
                _ => return Err(NtStatus::OBJECT_PATH_NOT_FOUND),
            };
        }
        Ok(Resolved { parent: dir, name: Some(last), node: self.child(dir, last) })
    }

    /// Look up a path given as a `\`- or `/`-separated string (inspection API).
    pub(crate) fn lookup(&self, path: &str) -> Option<NodeId> {
        let path = path.replace('/', "\\");
        let path = path.trim_matches('\\');
        let components = split_path(path).ok()?;
        self.resolve(&components).ok()?.node
    }

    /// Create a child of directory `parent`. The caller has checked that the name is free.
    pub(crate) fn create(&mut self, parent: NodeId, name: &str, dir: bool, attributes: FileAttributes, now: FileTime) -> Option<NodeId> {
        let kind = if dir { Kind::Dir(BTreeMap::new()) } else { Kind::File(Vec::new()) };
        if !self.nodes.get(&parent).is_some_and(Node::is_dir) {
            return None;
        }
        let id = self.insert(name.to_owned(), Some(parent), kind, attributes, now);
        if let Some(Kind::Dir(children)) = self.nodes.get_mut(&parent).map(|n| &mut n.kind) {
            children.insert(fold(name), id);
        }
        Some(id)
    }

    /// Create a symbolic link in directory `parent` (test setup). The caller has checked that the name is free.
    pub(crate) fn create_link(&mut self, parent: NodeId, name: &str, directory: bool, now: FileTime) -> Option<NodeId> {
        if !self.nodes.get(&parent).is_some_and(Node::is_dir) {
            return None;
        }
        let id = self.insert(name.to_owned(), Some(parent), Kind::Link { directory }, FileAttributes::empty(), now);
        if let Some(Kind::Dir(children)) = self.nodes.get_mut(&parent).map(|n| &mut n.kind) {
            children.insert(fold(name), id);
        }
        Some(id)
    }

    fn detach(&mut self, id: NodeId) {
        let Some((parent, key)) = self.nodes.get(&id).and_then(|n| Some((n.parent?, fold(&n.name)))) else { return };
        if let Some(Kind::Dir(children)) = self.nodes.get_mut(&parent).map(|n| &mut n.kind) {
            children.remove(&key);
        }
    }

    /// Remove a file or an empty directory. The root is never removed.
    pub(crate) fn remove(&mut self, id: NodeId) -> bool {
        if id == self.root || self.nodes.get(&id).is_none_or(Node::has_children) {
            return false;
        }
        self.detach(id);
        self.nodes.remove(&id).is_some()
    }

    /// Move `id` into directory `parent` as `name`, replacing nothing (the caller removed any target).
    pub(crate) fn rename(&mut self, id: NodeId, parent: NodeId, name: &str) {
        self.detach(id);
        if let Some(node) = self.nodes.get_mut(&id) {
            node.name = name.to_owned();
            node.parent = Some(parent);
        }
        if let Some(Kind::Dir(children)) = self.nodes.get_mut(&parent).map(|n| &mut n.kind) {
            children.insert(fold(name), id);
        }
    }

    /// `true` if `ancestor` is `id` or one of its parents.
    pub(crate) fn is_ancestor(&self, ancestor: NodeId, mut id: NodeId) -> bool {
        loop {
            if id == ancestor {
                return true;
            }
            match self.nodes.get(&id).and_then(|n| n.parent) {
                Some(parent) => id = parent,
                None => return false,
            }
        }
    }

    /// Share-relative path with a leading `\` (the root is `\`), as in FileNameInformation ([MS-FSCC] 2.4.28).
    pub(crate) fn path_of(&self, mut id: NodeId) -> String {
        let mut parts = Vec::new();
        while let Some(node) = self.nodes.get(&id) {
            let Some(parent) = node.parent else { break };
            parts.push(node.name.as_str());
            id = parent;
        }
        parts.reverse();
        format!("\\{}", parts.join("\\"))
    }

    /// Create every missing directory of `path` and return the last one (test setup).
    pub(crate) fn mkdirs(&mut self, components: &[&str], now: FileTime) -> Option<NodeId> {
        let mut dir = self.root;
        for c in components {
            dir = match self.child(dir, c) {
                Some(id) if self.nodes.get(&id)?.is_dir() => id,
                Some(_) => return None,
                None => self.create(dir, c, true, FileAttributes::empty(), now)?,
            };
        }
        Some(dir)
    }
}

/// Case-insensitive wildcard match of `name` against `pattern` with `*` (any run) and `?` (one character), plus the
/// DOS forms `<` (like `*`), `>` (like `?`) and `"` (like `.`) of [MS-FSA] 2.1.4.4, simplified.
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = fold(pattern).chars().map(|c| if c == '"' { '.' } else { c }).collect();
    let n: Vec<char> = fold(name).chars().collect();
    // Iterative glob with single backtrack point: linear in practice, no recursion on peer data.
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        match p.get(pi) {
            Some('*' | '<') => {
                star = Some(pi);
                mark = ni;
                pi += 1;
            }
            Some(&c) if c == '?' || c == '>' || c == n[ni] => {
                pi += 1;
                ni += 1;
            }
            _ => match star {
                Some(s) => {
                    pi = s + 1;
                    mark += 1;
                    ni = mark;
                }
                None => return false,
            },
        }
    }
    p[pi.min(p.len())..].iter().all(|&c| matches!(c, '*' | '<' | '>'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(matches("*", "anything.txt"));
        assert!(matches("*", ""));
        assert!(matches("*.TXT", "a.txt"));
        assert!(matches("a?c", "ABC"));
        assert!(!matches("a?c", "abbc"));
        assert!(matches("a*b*c", "aXXbYYc"));
        assert!(!matches("a*b*c", "aXXbYY"));
        assert!(matches("exact", "EXACT"));
        assert!(!matches("exact", "exactly"));
        assert!(matches("*\"txt", "a.txt"));
    }

    #[test]
    fn names_and_paths() {
        assert_eq!(split_path("").unwrap(), Vec::<&str>::new());
        assert_eq!(split_path("a\\b").unwrap(), ["a", "b"]);
        for bad in ["a\\\\b", "a\\", "..", "a\\.", "a:b", "a*", "x\u{1}", &"n".repeat(256)] {
            assert_eq!(split_path(bad), Err(NtStatus::OBJECT_NAME_INVALID), "{bad:?}");
        }
        let mut t = FsTree::new(FileTime::ZERO);
        let d = t.mkdirs(&["Dir", "Sub"], FileTime::ZERO).unwrap();
        let f = t.create(d, "File.TXT", false, FileAttributes::empty(), FileTime::ZERO).unwrap();
        assert_eq!(t.lookup("dir/sub/file.txt"), Some(f));
        assert_eq!(t.path_of(f), "\\Dir\\Sub\\File.TXT");
        assert!(matches!(t.resolve(&["dir", "file.txt", "x"]), Err(NtStatus::OBJECT_PATH_NOT_FOUND)));
        assert!(!t.remove(d), "non-empty directory");
        let root = t.root();
        t.rename(f, root, "moved");
        assert_eq!(t.path_of(f), "\\moved");
        assert!(t.remove(f) && t.remove(d));
        assert!(!t.remove(root));
        let link = t.create_link(root, "Link", true, FileTime::ZERO).unwrap();
        let node = t.get(link).unwrap();
        assert!(node.is_link() && !node.is_dir() && node.has_directory_attribute() && !node.has_children());
        assert_eq!(node.attributes(), FileAttributes::REPARSE_POINT | FileAttributes::DIRECTORY);
        assert_eq!(t.lookup("link"), Some(link));
        assert!(matches!(t.resolve(&["link", "x"]), Err(NtStatus::STOPPED_ON_SYMLINK)));
        let file_link = t.create_link(root, "f", false, FileTime::ZERO).unwrap();
        assert_eq!(t.get(file_link).unwrap().attributes(), FileAttributes::REPARSE_POINT);
        assert!(t.create_link(file_link, "x", false, FileTime::ZERO).is_none());
        assert!(t.remove(link) && t.remove(file_link));
    }
}
