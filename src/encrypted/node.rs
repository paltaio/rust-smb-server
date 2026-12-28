//! The state of the files and directories that handles of the backend have
//! open. Every handle holds the node of its file, and every handle of one
//! file holds the same node.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::RwLock;

use super::block::FileCipher;
use super::header::Header;
use super::locks::lock;
use crate::backend::RenameOutcome;
use crate::path::{SmbPath, rebase, same_path, starts_with};

/// What identifies a file in the table: the inner backend's file id when it
/// reports one, else the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum NodeKey {
    Index(u64),
    Path(u64),
}

/// How the inner backend compares names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NameMatch {
    Exact,
    Folded,
}

impl NameMatch {
    fn is_exact(self) -> bool {
        self == Self::Exact
    }
}

/// Whether an open created its entry or found it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    Opened,
    Created,
}

/// The path as a table key: its components joined with `\`, and folded with
/// `str::to_lowercase` unless names compare exactly.
pub(super) fn path_key(path: &SmbPath, names: NameMatch) -> String {
    let joined = path.display_backslash();
    if names.is_exact() {
        joined
    } else {
        joined.to_lowercase()
    }
}

/// True if the directory with the key `key` is the one with the key `dir` or
/// lies below it. Keys are made by `path_key` with exact names.
pub(super) fn is_at_or_below(key: &str, dir: &str) -> bool {
    dir.is_empty()
        || key
            .strip_prefix(dir)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}

/// What the backend knows of the header of a stored file.
pub(super) enum HeaderState {
    /// The file may have a header that is not read yet.
    Unknown,
    /// The file has no header: it is new or truncated to zero.
    Absent,
    /// The header read from the file, and the cipher of its key.
    Present(Header, Box<FileCipher>),
}

/// Which state a header is in.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeaderKind {
    Unknown,
    Absent,
    Present,
}

#[cfg(test)]
impl HeaderState {
    pub(super) fn kind(&self) -> HeaderKind {
        match self {
            Self::Unknown => HeaderKind::Unknown,
            Self::Absent => HeaderKind::Absent,
            Self::Present(..) => HeaderKind::Present,
        }
    }
}

/// The state of a file behind its lock.
pub(super) struct FileMeta {
    pub(super) header: HeaderState,
}

enum NodeKind {
    Directory,
    File(RwLock<FileMeta>),
}

/// A file or directory with open handles.
pub(super) struct Node {
    table: Arc<NodeTable>,
    /// The inner file id, 0 when the inner backend reports none.
    file_index: u64,
    /// The stored path as of the last rename through the backend.
    path: Mutex<SmbPath>,
    /// Path keys are folded unless names compare exactly.
    names: NameMatch,
    kind: NodeKind,
    /// The file was unlinked or replaced; the node is out of the table.
    detached: AtomicBool,
}

/// The file or directory an open reached.
pub(super) struct Found<'a> {
    pub(super) path: &'a SmbPath,
    pub(super) file_index: u64,
    pub(super) directory: bool,
    pub(super) origin: Origin,
    pub(super) names: NameMatch,
}

/// A path has one branch per component. The children are exactly the
/// prefixes with open nodes below this path. Flat storage keeps both lookup
/// and cleanup iterative even for a deep tree.
#[derive(Default)]
struct Branch {
    parent: Option<(u64, Arc<str>)>,
    children: HashMap<Arc<str>, u64>,
    directory: Option<u64>,
    here: usize,
}

struct Entry {
    node: Weak<Node>,
    branch: Option<u64>,
    directory: bool,
}

#[derive(Default)]
struct Entries {
    nodes: HashMap<NodeKey, Entry>,
    branches: HashMap<u64, Branch>,
    next: u64,
}

impl Entries {
    // Fold ASCII components in place. Other names use the same Unicode
    // conversion as path_key.
    fn component<'a>(name: &'a str, names: NameMatch, buf: &'a mut [u8]) -> Cow<'a, str> {
        if names.is_exact() {
            Cow::Borrowed(name)
        } else if name.len() <= buf.len() && name.is_ascii() {
            let bytes = &mut buf[..name.len()];
            bytes.copy_from_slice(name.as_bytes());
            bytes.make_ascii_lowercase();
            Cow::Borrowed(str::from_utf8(bytes).expect("ASCII component"))
        } else {
            Cow::Owned(name.to_lowercase())
        }
    }

    fn find(&self, path: &SmbPath, names: NameMatch) -> Option<u64> {
        let mut id = 0;
        let mut ascii = [0; 255];
        for component in path.components() {
            let name = Self::component(component, names, &mut ascii);
            id = *self.branches.get(&id)?.children.get(name.as_ref())?;
        }
        self.branches.contains_key(&id).then_some(id)
    }

    fn insert(&mut self, node: &Arc<Node>, path: &SmbPath) {
        let mut id = 0;
        self.branches.entry(id).or_default();
        let mut ascii = [0; 255];
        for component in path.components() {
            let name = Self::component(component, node.names, &mut ascii);
            if let Some(&child) = self.branches[&id].children.get(name.as_ref()) {
                id = child;
                continue;
            }
            self.next += 1;
            let child = self.next;
            let name = Arc::<str>::from(name);
            self.branches
                .get_mut(&id)
                .expect("parent branch")
                .children
                .insert(Arc::clone(&name), child);
            self.branches.insert(
                child,
                Branch {
                    parent: Some((id, name)),
                    ..Branch::default()
                },
            );
            id = child;
        }
        let branch = self.branches.get_mut(&id).expect("open path");
        branch.here += 1;
        if node.is_directory() {
            branch.directory = Some(node.file_index);
        }
        self.nodes.insert(
            NodeKey::new(node.file_index, id),
            Entry {
                node: Arc::downgrade(node),
                branch: Some(id),
                directory: node.is_directory(),
            },
        );
    }

    fn remove(&mut self, key: NodeKey) -> Weak<Node> {
        let entry = self.nodes.remove(&key).expect("listed node");
        let Some(id) = entry.branch else {
            return entry.node;
        };
        let branch = self.branches.get_mut(&id).expect("listed path");
        branch.here -= 1;
        if entry.directory {
            branch.directory = None;
        }
        self.prune(id);
        entry.node
    }

    fn prune(&mut self, mut id: u64) {
        while self.branches[&id].here == 0 && self.branches[&id].children.is_empty() {
            let branch = self.branches.remove(&id).expect("empty branch");
            let Some((parent, name)) = branch.parent else {
                break;
            };
            self.branches
                .get_mut(&parent)
                .expect("parent branch")
                .children
                .remove(&name);
            id = parent;
        }
    }

    fn replaces_tree(&self, id: u64, found: &Found<'_>) -> bool {
        let branch = &self.branches[&id];
        let replaces = found.origin == Origin::Created || !found.directory;
        branch
            .directory
            .is_some_and(|old| replaces || old != found.file_index)
            || (replaces && !branch.children.is_empty())
    }

    fn detach_tree(&mut self, id: u64) {
        let victims: Vec<_> = self
            .nodes
            .iter()
            .filter_map(|(&key, entry)| {
                let branch = entry.branch?;
                ((branch == id && entry.directory) || self.below(branch, id)).then_some(key)
            })
            .collect();
        for key in victims {
            if let Some(node) = self.remove(key).upgrade() {
                node.detached.store(true, Ordering::Release);
            }
        }
    }

    fn below(&self, mut id: u64, ancestor: u64) -> bool {
        while let Some((parent, _)) = &self.branches[&id].parent {
            if *parent == ancestor {
                return true;
            }
            id = *parent;
        }
        false
    }
}

/// An entry does not keep its node alive.
#[derive(Default)]
pub(super) struct NodeTable {
    entries: Mutex<Entries>,
}

impl NodeTable {
    pub(super) fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Folded paths can name several live entries. A rename or unlink by
    /// path cannot tell which file lock to retire. The last handle does.
    pub(super) fn live_file(self: &Arc<Self>, found: &Found<'_>) -> Arc<Node> {
        let mut entries = lock(&self.entries);
        let key = NodeKey::Index(found.file_index);
        if let Some(node) = entries
            .nodes
            .get(&key)
            .and_then(|entry| entry.node.upgrade())
        {
            return node;
        }
        let node = Arc::new(Node::new(self, found));
        entries.nodes.insert(
            key,
            Entry {
                node: Arc::downgrade(&node),
                branch: None,
                directory: false,
            },
        );
        node
    }

    /// Returns the open node and whether this open replaced a directory tree.
    pub(super) fn attach(self: &Arc<Self>, found: &Found<'_>) -> (Arc<Node>, bool) {
        let mut entries = lock(&self.entries);
        let id = entries.find(found.path, found.names);
        let replaced = if let Some(id) = id
            && entries.replaces_tree(id, found)
        {
            entries.detach_tree(id);
            true
        } else {
            false
        };
        let key = if found.file_index == 0 {
            id.map(NodeKey::Path)
        } else {
            Some(NodeKey::Index(found.file_index))
        };
        if let Some(key) = key
            && let Some(entry) = entries.nodes.get(&key)
        {
            if let Some(node) = entry.node.upgrade() {
                if found.origin == Origin::Opened && node.is_directory() == found.directory {
                    return (node, replaced);
                }
                node.detached.store(true, Ordering::Release);
            }
            entries.remove(key);
        }
        let node = Arc::new(Node::new(self, found));
        entries.insert(&node, found.path);
        (node, replaced)
    }

    /// Detaches the nodes of the file at `path` after it is unlinked.
    pub(super) fn unlinked(&self, path: &SmbPath, names: NameMatch) {
        for node in self.live() {
            let at = node.path();
            if same_path(&at, path, names.is_exact()) {
                node.detach(&at);
            }
        }
    }

    /// The tree lock excludes opens and unlinks during a rename. Remove all
    /// source and destination entries before indexing the new paths.
    pub(super) fn renamed(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        names: NameMatch,
        outcome: RenameOutcome,
    ) {
        let exact = names.is_exact();
        let replaced = outcome == RenameOutcome::Moved && !same_path(from, to, exact);
        let mut moves = Vec::new();
        for node in self.live() {
            let at = node.path();
            if let Some(new_path) = rebase(&at, from, to, exact) {
                if node.file_index == 0 && outcome == RenameOutcome::KeptDestination {
                    node.detach(&at);
                } else {
                    node.unlist(&at);
                    moves.push((node, new_path));
                }
            } else if replaced && starts_with(&at, to, exact) {
                node.detach(&at);
            }
        }
        for (node, path) in moves {
            lock(&self.entries).insert(&node, &path);
            node.set_path(path);
        }
    }

    fn live(&self) -> Vec<Arc<Node>> {
        let mut entries = lock(&self.entries);
        let mut live = Vec::with_capacity(entries.nodes.len());
        let mut expired = Vec::new();
        for (&key, entry) in &entries.nodes {
            if entry.branch.is_none() {
                continue;
            }
            if let Some(node) = entry.node.upgrade() {
                live.push(node);
            } else {
                expired.push(key);
            }
        }
        // A last handle can be waiting to unlist a rename destination.
        for key in expired {
            entries.remove(key);
        }
        live
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        lock(&self.entries).nodes.len()
    }
}

impl NodeKey {
    fn new(file_index: u64, branch: u64) -> Self {
        if file_index != 0 {
            Self::Index(file_index)
        } else {
            Self::Path(branch)
        }
    }
}

impl Node {
    fn new(table: &Arc<NodeTable>, found: &Found<'_>) -> Self {
        let kind = if found.directory {
            NodeKind::Directory
        } else {
            let header = match found.origin {
                Origin::Created => HeaderState::Absent,
                Origin::Opened => HeaderState::Unknown,
            };
            NodeKind::File(RwLock::new(FileMeta { header }))
        };
        Self {
            table: Arc::clone(table),
            file_index: found.file_index,
            path: Mutex::new(found.path.clone()),
            names: found.names,
            kind,
            detached: AtomicBool::new(false),
        }
    }

    pub(super) fn is_directory(&self) -> bool {
        matches!(self.kind, NodeKind::Directory)
    }

    /// The lock and state of a file; `None` for a directory.
    pub(super) fn file(&self) -> Option<&RwLock<FileMeta>> {
        match &self.kind {
            NodeKind::File(file) => Some(file),
            NodeKind::Directory => None,
        }
    }

    /// The header of the file is gone: truncated to zero, or replaced by an
    /// open that created the file.
    pub(super) async fn forget_header(&self) {
        if let Some(file) = self.file() {
            file.write().await.header = HeaderState::Absent;
        }
    }

    pub(super) fn path(&self) -> SmbPath {
        lock(&self.path).clone()
    }

    fn set_path(&self, path: SmbPath) {
        *lock(&self.path) = path;
    }

    /// Takes the node out of the table, for a file that was unlinked or
    /// replaced. Handles that hold it keep working on it.
    fn detach(&self, at: &SmbPath) {
        self.detached.store(true, Ordering::Release);
        self.unlist(at);
    }

    /// Removes the entry of this node, if the entry is still this node's.
    fn unlist(&self, at: &SmbPath) {
        let mut entries = lock(&self.table.entries);
        let key = if self.file_index == 0 {
            let Some(id) = entries.find(at, self.names) else {
                return;
            };
            NodeKey::Path(id)
        } else {
            NodeKey::Index(self.file_index)
        };
        if entries
            .nodes
            .get(&key)
            .is_some_and(|entry| ptr::eq(entry.node.as_ptr(), self))
        {
            entries.remove(key);
        }
    }

    pub(super) fn is_attached_at(&self, path: &SmbPath) -> bool {
        *lock(&self.path) == *path && !self.is_detached()
    }

    /// The node left the table, because its file was unlinked or replaced.
    pub(super) fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire)
    }

    /// The header state of a file; `None` for a directory.
    #[cfg(test)]
    pub(super) async fn header(&self) -> Option<HeaderKind> {
        Some(self.file()?.read().await.header.kind())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        // Replacement can release the last reference under the table lock.
        if !self.is_detached() {
            let path = std::mem::take(&mut *lock(&self.path));
            self.unlist(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::RenameOutcome::Moved;
    use crate::tests::util::path;

    fn found(at: &SmbPath, file_index: u64) -> Found<'_> {
        Found {
            path: at,
            file_index,
            directory: false,
            origin: Origin::Opened,
            names: NameMatch::Folded,
        }
    }

    fn open(table: &Arc<NodeTable>, name: &str, file_index: u64) -> Arc<Node> {
        table.attach(&found(&path(name), file_index)).0
    }

    #[test]
    fn path_keys_fold_unless_names_compare_exactly() {
        let at = path("Dir\\File.TXT");
        assert_eq!(path_key(&at, NameMatch::Exact), "Dir\\File.TXT");
        assert_eq!(path_key(&at, NameMatch::Folded), "dir\\file.txt");
        assert_eq!(path_key(&SmbPath::root(), NameMatch::Folded), "");
    }

    #[test]
    fn paths_that_differ_in_case_are_one_file_when_names_fold() {
        let table = NodeTable::new();
        let first = open(&table, "a", 0);
        let again = open(&table, "A", 0);
        let other = open(&table, "b", 0);
        assert!(Arc::ptr_eq(&first, &again), "paths fold");
        assert!(!Arc::ptr_eq(&first, &other));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn exact_names_are_not_folded() {
        let table = NodeTable::new();
        let exact = |name: &str| {
            let at = path(name);
            table
                .attach(&Found {
                    names: NameMatch::Exact,
                    ..found(&at, 0)
                })
                .0
        };
        assert!(!Arc::ptr_eq(&exact("a"), &exact("A")));
    }

    #[test]
    fn a_file_id_names_the_file_whatever_its_path() {
        let table = NodeTable::new();
        let first = open(&table, "a", 7);
        let linked = open(&table, "b", 7);
        let other = open(&table, "a", 8);
        assert!(Arc::ptr_eq(&first, &linked));
        assert!(!Arc::ptr_eq(&first, &other));
        assert_eq!(table.len(), 2);
    }

    #[tokio::test]
    async fn a_new_node_starts_with_its_header_unknown_and_a_created_one_without() {
        let table = NodeTable::new();
        let at = path("f");
        let (opened, _) = table.attach(&found(&at, 0));
        assert_eq!(opened.header().await, Some(HeaderKind::Unknown));
        let (created, _) = table.attach(&Found {
            origin: Origin::Created,
            ..found(&at, 0)
        });
        assert_eq!(created.header().await, Some(HeaderKind::Absent));
        let (dir, _) = table.attach(&Found {
            directory: true,
            ..found(&path("d"), 0)
        });
        assert_eq!(dir.header().await, None);
        assert!(dir.is_directory() && dir.file().is_none());
    }

    #[test]
    fn a_create_replaces_the_node_it_finds_and_detaches_it() {
        for file_index in [0, 7] {
            let table = NodeTable::new();
            let old = open(&table, "f", file_index);
            let at = path("f");
            let (new, _) = table.attach(&Found {
                origin: Origin::Created,
                ..found(&at, file_index)
            });
            assert!(!Arc::ptr_eq(&old, &new));
            assert!(old.is_detached() && !new.is_detached());
            assert!(Arc::ptr_eq(&open(&table, "f", file_index), &new));
            assert_eq!(table.len(), 1);
        }
    }

    #[test]
    fn opening_a_file_in_place_of_a_directory_detaches_its_tree() {
        let table = NodeTable::new();
        let (dir, _) = table.attach(&Found {
            directory: true,
            ..found(&path("Docs"), 1)
        });
        let child = open(&table, r"Docs\Sub\file", 2);
        let sibling = open(&table, r"Docs2\file", 3);
        let file = open(&table, "docs", 4);
        assert!(dir.is_detached() && child.is_detached());
        assert!(!sibling.is_detached() && !file.is_detached());
    }

    #[test]
    fn opening_a_file_without_an_id_detaches_the_directory_and_its_children() {
        let table = NodeTable::new();
        let (dir, _) = table.attach(&Found {
            directory: true,
            ..found(&path("Docs"), 0)
        });
        let child = open(&table, r"Docs\Sub\file", 0);
        let file = open(&table, "docs", 0);
        assert!(dir.is_detached());
        assert!(child.is_detached());
        assert!(!file.is_detached());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn replacing_a_renamed_parent_detaches_children_after_the_parent_closes() {
        let table = NodeTable::new();
        let (dir, _) = table.attach(&Found {
            directory: true,
            ..found(&path("Docs"), 7)
        });
        let child = open(&table, r"Docs\Sub\file", 0);
        let other = open(&table, r"Docs\Sub\other", 8);
        table.renamed(&path("docs"), &path("Next"), NameMatch::Folded, Moved);
        drop(dir);
        drop(other);
        let original = open(&table, "Docs", 0);
        assert!(!child.is_detached());
        let file = open(&table, "NEXT", 0);
        assert!(child.is_detached());
        assert_eq!(table.len(), 2);
        drop((original, file, child));
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn the_path_index_tracks_renames_replacements_and_last_closes() {
        for names in [NameMatch::Exact, NameMatch::Folded] {
            let table = NodeTable::new();
            let attach = |name: &str, index, directory| {
                table.attach(&Found {
                    names,
                    directory,
                    ..found(&path(name), index)
                })
            };
            let (dir, _) = attach("Docs", 1, true);
            let (child, _) = attach(r"Docs\Sub\file", 0, false);
            let (again, _) = attach(r"Docs\Sub\file", 0, false);
            let (target, _) = attach("Next", 2, true);
            assert!(Arc::ptr_eq(&child, &again));
            {
                let entries = lock(&table.entries);
                assert_eq!(entries.branches.len(), 5);
                assert_eq!(
                    entries.find(&path("docs"), names).is_none(),
                    names.is_exact()
                );
            }

            table.renamed(&path("Docs"), &path("Next"), names, Moved);
            assert!(target.is_detached());
            drop((target, again));
            {
                let entries = lock(&table.entries);
                assert_eq!(entries.branches.len(), 4);
                assert!(entries.find(&path("Docs"), names).is_none());
                let id = entries.find(&path("Next"), names).unwrap();
                assert_eq!(entries.branches[&id].directory, Some(1));
                assert_eq!(entries.branches[&id].children.len(), 1);
            }
            let (new, replaced) = attach("Next", 3, true);
            assert!(replaced && dir.is_detached() && child.is_detached());
            drop((dir, child));
            assert_eq!(lock(&table.entries).branches.len(), 2);
            drop(new);
            assert!(lock(&table.entries).branches.is_empty());
            assert_eq!(table.len(), 0);
        }
    }

    #[test]
    fn a_directory_where_a_file_was_gets_a_node_of_its_own() {
        let table = NodeTable::new();
        let file = open(&table, "x", 0);
        let at = path("x");
        let (dir, _) = table.attach(&Found {
            directory: true,
            ..found(&at, 0)
        });
        assert!(!Arc::ptr_eq(&file, &dir));
        assert!(file.is_detached() && dir.is_directory());
    }

    #[test]
    fn a_dropped_node_leaves_the_table() {
        let table = NodeTable::new();
        let by_path = open(&table, "a", 0);
        let by_index = open(&table, "b", 5);
        assert_eq!(table.len(), 2);
        drop(by_path);
        assert_eq!(table.len(), 1);
        drop(by_index);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn a_node_that_was_replaced_leaves_the_entry_of_its_successor() {
        let table = NodeTable::new();
        let old = open(&table, "f", 0);
        let at = path("f");
        let (new, _) = table.attach(&Found {
            origin: Origin::Created,
            ..found(&at, 0)
        });
        drop(old);
        assert_eq!(table.len(), 1);
        assert!(Arc::ptr_eq(&open(&table, "f", 0), &new));
    }

    #[test]
    fn an_unlink_detaches_the_nodes_at_the_path() {
        let table = NodeTable::new();
        let by_path = open(&table, "f", 0);
        let by_index = open(&table, "g", 9);
        let kept = open(&table, "h", 0);
        table.unlinked(&path("F"), NameMatch::Folded);
        table.unlinked(&path("g"), NameMatch::Exact);
        assert!(by_path.is_detached() && by_index.is_detached());
        assert!(!kept.is_detached());
        assert_eq!(table.len(), 1);
        assert!(!Arc::ptr_eq(&open(&table, "f", 0), &by_path));
    }

    #[test]
    fn exact_names_unlink_only_the_exact_path() {
        let table = NodeTable::new();
        let node = open(&table, "f", 0);
        table.unlinked(&path("F"), NameMatch::Exact);
        assert!(!node.is_detached());
    }

    #[test]
    fn a_rename_moves_the_nodes_at_and_below_the_source() {
        let table = NodeTable::new();
        let directory = |name| {
            let (node, replaced) = table.attach(&Found {
                directory: true,
                ..found(&path(name), 0)
            });
            assert!(!replaced);
            node
        };
        let dir = directory("d");
        let below = open(&table, "d\\x\\f", 0);
        let indexed = open(&table, "d\\g", 4);
        let outside = open(&table, "e\\f", 0);
        table.renamed(&path("d"), &path("n"), NameMatch::Folded, Moved);
        assert_eq!(dir.path(), path("n"));
        assert_eq!(below.path(), path("n\\x\\f"));
        assert_eq!(indexed.path(), path("n\\g"));
        assert_eq!(outside.path(), path("e\\f"));
        assert!(Arc::ptr_eq(&directory("n"), &dir));
        assert!(Arc::ptr_eq(&open(&table, "N\\X\\F", 0), &below));
        assert!(Arc::ptr_eq(&open(&table, "anything", 4), &indexed));
        assert!(Arc::ptr_eq(&open(&table, "e\\f", 0), &outside));
        assert_eq!(table.len(), 4);
        assert!(
            ![&dir, &below, &indexed, &outside]
                .iter()
                .any(|node| node.is_detached())
        );
    }

    #[test]
    fn a_rename_leaves_the_nodes_of_names_that_only_start_like_the_source() {
        let table = NodeTable::new();
        let below = open(&table, "d\\f", 0);
        let near = open(&table, "dx\\f", 0);
        table.renamed(&path("d"), &path("n"), NameMatch::Folded, Moved);
        assert_eq!(below.path(), path("n\\f"));
        assert_eq!(near.path(), path("dx\\f"));
        assert!(Arc::ptr_eq(&open(&table, "dx\\f", 0), &near));
    }

    #[test]
    fn a_rename_detaches_the_nodes_of_the_file_it_replaces() {
        for (file_index_source, file_index_target) in [(0, 0), (1, 2)] {
            let table = NodeTable::new();
            let source = open(&table, "a", file_index_source);
            let target = open(&table, "b", file_index_target);
            table.renamed(&path("a"), &path("b"), NameMatch::Folded, Moved);
            assert!(target.is_detached());
            assert!(!source.is_detached());
            assert_eq!(source.path(), path("b"));
            assert!(Arc::ptr_eq(&open(&table, "b", file_index_source), &source));
            assert_eq!(table.len(), 1);
        }
    }

    #[test]
    fn keeping_the_destination_preserves_its_node_and_drops_the_source_path() {
        let table = NodeTable::new();
        let source = open(&table, "a", 0);
        let target = open(&table, "b", 0);
        table.renamed(
            &path("a"),
            &path("b"),
            NameMatch::Exact,
            RenameOutcome::KeptDestination,
        );
        assert!(source.is_detached());
        assert!(Arc::ptr_eq(&open(&table, "b", 0), &target));
    }

    #[test]
    fn a_rename_that_only_changes_case_keeps_the_node_and_takes_the_new_spelling() {
        let table = NodeTable::new();
        let node = open(&table, "report", 0);
        table.renamed(&path("report"), &path("REPORT"), NameMatch::Folded, Moved);
        assert!(!node.is_detached());
        assert_eq!(node.path(), path("REPORT"));
        assert!(Arc::ptr_eq(&open(&table, "Report", 0), &node));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn exact_names_that_differ_in_case_are_two_files_in_a_rename() {
        let table = NodeTable::new();
        let exact = |name: &str| {
            let at = path(name);
            table
                .attach(&Found {
                    names: NameMatch::Exact,
                    ..found(&at, 0)
                })
                .0
        };
        let lower = exact("a");
        let upper = exact("A");
        table.renamed(&path("a"), &path("A"), NameMatch::Exact, Moved);
        assert!(upper.is_detached());
        assert!(!lower.is_detached());
        assert_eq!(lower.path(), path("A"));
    }

    #[test]
    fn a_node_dropped_after_a_rename_removes_its_new_entry() {
        let table = NodeTable::new();
        let node = open(&table, "a", 0);
        table.renamed(&path("a"), &path("b"), NameMatch::Folded, Moved);
        drop(node);
        assert_eq!(table.len(), 0);
    }
}
