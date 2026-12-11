use crate::scan::{DiffAction, DiffItem, MirrorPlan};
use std::collections::{BTreeMap, HashSet};
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewTab {
    Overview,
    Deletions,
    Copies,
    Warnings,
}

impl ReviewTab {
    pub fn next(&self) -> Self {
        match self {
            Self::Overview => Self::Deletions,
            Self::Deletions => Self::Copies,
            Self::Copies => Self::Warnings,
            Self::Warnings => Self::Overview,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubtreeKind {
    AllNew,
    AllMove,
    AllDelete,
    AllUpdate,
    Mixed,
    WarningsOnly,
    Unchanged,
}

impl SubtreeKind {
    pub fn badge(&self) -> &'static str {
        match self {
            Self::AllNew => "ALL NEW",
            Self::AllMove => "MOVE",
            Self::AllDelete => "DEL DIR",
            Self::AllUpdate => "ALL UPD",
            Self::Mixed => "MIXED",
            Self::WarningsOnly => "WARNING",
            Self::Unchanged => "OK",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileLeaf {
    pub rel_path: String,
    pub name: String,
    pub action: DiffAction,
    pub src_size: u64,
    pub dst_size: u64,
    pub src_mtime: Option<SystemTime>,
    pub dst_mtime: Option<SystemTime>,
    pub moved_from: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DirNode {
    /// Full relative path of this directory ("" for synthetic root)
    pub rel_path: String,
    pub name: String,
    pub dir_self_action: Option<DiffAction>,
    pub dir_moved_from: Option<String>,
    pub subdirs: BTreeMap<String, DirNode>,
    pub files: Vec<FileLeaf>,

    // Rolled-up subtree aggregates
    pub new_files: u64,
    pub new_bytes: u64,
    pub update_files: u64,
    pub update_bytes: u64,
    pub update_dst_bytes: u64,
    pub dest_newer_files: u64,
    pub moved_files: u64,
    pub moved_bytes: u64,
    pub delete_files: u64,
    pub delete_bytes: u64,
    pub unchanged_files: u64,
    pub unchanged_bytes: u64,
    pub warning_count: u64,
    pub nested_subdir_count: u64,
}

impl DirNode {
    pub fn has_changes(&self) -> bool {
        self.new_files > 0
            || self.update_files > 0
            || self.moved_files > 0
            || self.delete_files > 0
            || self.warning_count > 0
            || matches!(
                self.dir_self_action,
                Some(
                    DiffAction::DeleteDir
                        | DiffAction::CopyNew
                        | DiffAction::MoveDir
                        | DiffAction::SkipProtected
                        | DiffAction::SkipCloudOnly
                )
            )
    }

    pub fn has_deletions_or_regressions(&self) -> bool {
        self.delete_files > 0
            || self.dest_newer_files > 0
            || matches!(self.dir_self_action, Some(DiffAction::DeleteDir))
    }

    pub fn has_copies(&self) -> bool {
        self.new_files > 0 || self.update_files > 0 || self.moved_files > 0
    }

    pub fn net_bytes(&self) -> i128 {
        (self.new_bytes as i128 + self.update_bytes as i128)
            - (self.update_dst_bytes as i128 + self.delete_bytes as i128)
    }

    pub fn subtree_kind(&self) -> SubtreeKind {
        let has_new = self.new_files > 0;
        let has_upd = self.update_files > 0;
        let has_mov = self.moved_files > 0 || matches!(self.dir_self_action, Some(DiffAction::MoveDir));
        let has_del = self.delete_files > 0 || matches!(self.dir_self_action, Some(DiffAction::DeleteDir));
        let has_unch = self.unchanged_files > 0;
        let has_warn = self.warning_count > 0;

        if has_del && !has_new && !has_upd && !has_mov && !has_unch && !has_warn {
            SubtreeKind::AllDelete
        } else if has_mov && !has_new && !has_upd && !has_del && !has_unch && !has_warn {
            SubtreeKind::AllMove
        } else if has_new && !has_del && !has_upd && !has_mov && !has_unch && !has_warn {
            SubtreeKind::AllNew
        } else if has_upd && !has_del && !has_new && !has_mov && !has_unch && !has_warn {
            SubtreeKind::AllUpdate
        } else if !has_new && !has_upd && !has_mov && !has_del && !has_warn {
            SubtreeKind::Unchanged
        } else if !has_new && !has_upd && !has_mov && !has_del && has_warn {
            SubtreeKind::WarningsOnly
        } else {
            SubtreeKind::Mixed
        }
    }

    /// Top 3 largest notable files anywhere inside this subtree (for Inspector pane)
    pub fn top_notable_files(&self, limit: usize) -> Vec<FileLeaf> {
        let mut all = Vec::new();
        self.collect_notable(&mut all);
        all.sort_by(|a, b| {
            let sa = a.dst_size.max(a.src_size);
            let sb = b.dst_size.max(b.src_size);
            sb.cmp(&sa)
        });
        all.truncate(limit);
        all
    }

    fn collect_notable(&self, out: &mut Vec<FileLeaf>) {
        for f in &self.files {
            if f.action != DiffAction::Unchanged {
                out.push(f.clone());
            }
        }
        for sub in self.subdirs.values() {
            sub.collect_notable(out);
        }
    }
}

/// A flattened visible row ready for TUI rendering.
#[derive(Debug, Clone)]
pub enum FlatRow {
    Dir {
        key: String,
        display_path: String,
        depth: usize,
        expanded: bool,
        kind: SubtreeKind,
        new_files: u64,
        new_bytes: u64,
        update_files: u64,
        update_bytes: u64,
        dest_newer_files: u64,
        moved_files: u64,
        moved_bytes: u64,
        dir_moved_from: Option<String>,
        delete_files: u64,
        delete_bytes: u64,
        unchanged_files: u64,
        unchanged_bytes: u64,
        warning_count: u64,
        nested_subdirs: u64,
        net_bytes: i128,
        dir_self_action: Option<DiffAction>,
    },
    File {
        key: String,
        depth: usize,
        leaf: FileLeaf,
    },
}

impl FlatRow {
    pub fn key(&self) -> &str {
        match self {
            FlatRow::Dir { key, .. } => key,
            FlatRow::File { key, .. } => key,
        }
    }

    pub fn is_dir(&self) -> bool {
        matches!(self, FlatRow::Dir { .. })
    }
}

#[derive(Debug, Clone)]
pub struct DiffTree {
    pub root: DirNode,
    pub hidden_unchanged_dirs: u64,
    pub hidden_unchanged_files: u64,
    pub hidden_unchanged_bytes: u64,
}

impl DiffTree {
    pub fn from_plan(plan: &MirrorPlan) -> Self {
        let mut root = DirNode {
            rel_path: String::new(),
            name: String::new(),
            ..Default::default()
        };

        for item in &plan.items {
            insert_item(&mut root, item);
        }

        compute_rollups(&mut root);

        let mut hidden_unchanged_dirs = 0u64;
        let mut hidden_unchanged_files = 0u64;
        let mut hidden_unchanged_bytes = 0u64;
        for sub in root.subdirs.values() {
            if !sub.has_changes() {
                hidden_unchanged_dirs += 1;
                hidden_unchanged_files += sub.unchanged_files;
                hidden_unchanged_bytes += sub.unchanged_bytes;
            }
        }

        Self {
            root,
            hidden_unchanged_dirs,
            hidden_unchanged_files,
            hidden_unchanged_bytes,
        }
    }

    pub fn find_dir(&self, rel_path: &str) -> Option<&DirNode> {
        if rel_path.is_empty() {
            return Some(&self.root);
        }
        let mut cur = &self.root;
        for part in rel_path.split('/').filter(|p| !p.is_empty()) {
            cur = cur.subdirs.get(part)?;
        }
        Some(cur)
    }

    /// Build the maximally collapsed flat list of visible rows for the active tab,
    /// applying:
    ///   1. Unchanged subtree pruning (unless `show_unchanged` is true)
    ///   2. Homogeneous subtree rollup (folders start collapsed to highest ancestor)
    ///   3. Single-child path compaction (e.g., `2026-10-Kyoto/RAW/Selects/`)
    ///   4. Optional substring filter
    pub fn flatten(
        &self,
        tab: ReviewTab,
        expanded: &HashSet<String>,
        show_unchanged: bool,
        filter: &str,
        sort_deletions_by_size: bool,
    ) -> Vec<FlatRow> {
        let filter_lc = filter.trim().to_lowercase();
        let mut rows = Vec::new();

        // Collect visible top-level subdirectories
        let mut top_dirs: Vec<&DirNode> = self
            .root
            .subdirs
            .values()
            .filter(|d| dir_matches_tab(d, tab, show_unchanged))
            .collect();

        // Sort top-level dirs: in Deletions tab, largest deleted bytes first;
        // in Overview, put folders with deletions / dest-newer warnings near top for safety visibility!
        if tab == ReviewTab::Deletions && sort_deletions_by_size {
            top_dirs.sort_by(|a, b| {
                b.delete_bytes
                    .cmp(&a.delete_bytes)
                    .then_with(|| b.dest_newer_files.cmp(&a.dest_newer_files))
                    .then_with(|| a.rel_path.cmp(&b.rel_path))
            });
        } else if tab == ReviewTab::Overview {
            top_dirs.sort_by(|a, b| {
                let rank = |d: &DirNode| -> u8 {
                    if d.delete_files > 0 || matches!(d.dir_self_action, Some(DiffAction::DeleteDir)) {
                        0
                    } else if d.dest_newer_files > 0 || d.warning_count > 0 {
                        1
                    } else if d.has_changes() {
                        2
                    } else {
                        3
                    }
                };
                rank(a)
                    .cmp(&rank(b))
                    .then_with(|| a.rel_path.cmp(&b.rel_path))
            });
        }

        for dir in top_dirs {
            emit_dir_compacted(
                dir,
                0,
                tab,
                expanded,
                show_unchanged,
                &filter_lc,
                sort_deletions_by_size,
                &mut rows,
            );
        }

        // Root-level files (files directly inside SRC/DST root, not inside any subfolder)
        let mut root_files: Vec<&FileLeaf> = self
            .root
            .files
            .iter()
            .filter(|f| file_matches_tab(f, tab, show_unchanged))
            .filter(|f| filter_lc.is_empty() || f.rel_path.to_lowercase().contains(&filter_lc))
            .collect();
        if tab == ReviewTab::Deletions && sort_deletions_by_size {
            root_files.sort_by(|a, b| b.dst_size.cmp(&a.dst_size));
        }
        for f in root_files {
            rows.push(FlatRow::File {
                key: format!("file:{}", f.rel_path),
                depth: 0,
                leaf: f.clone(),
            });
        }

        rows
    }
}

fn insert_item(root: &mut DirNode, item: &DiffItem) {
    let parts: Vec<&str> = item.rel_path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return;
    }

    if item.is_dir {
        let mut cur = root;
        let mut acc = String::new();
        for part in parts {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            let rel_clone = acc.clone();
            cur = cur
                .subdirs
                .entry(part.to_string())
                .or_insert_with(|| DirNode {
                    rel_path: rel_clone,
                    name: part.to_string(),
                    ..Default::default()
                });
        }
        cur.dir_self_action = Some(item.action.clone());
        if item.moved_from.is_some() {
            cur.dir_moved_from = item.moved_from.clone();
        }
    } else {
        let (dir_parts, file_name) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
        let mut cur = root;
        let mut acc = String::new();
        for part in dir_parts {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            let rel_clone = acc.clone();
            cur = cur
                .subdirs
                .entry(part.to_string())
                .or_insert_with(|| DirNode {
                    rel_path: rel_clone,
                    name: part.to_string(),
                    ..Default::default()
                });
        }
        cur.files.push(FileLeaf {
            rel_path: item.rel_path.clone(),
            name: file_name.to_string(),
            action: item.action.clone(),
            src_size: item.src_size,
            dst_size: item.dst_size,
            src_mtime: item.src_mtime,
            dst_mtime: item.dst_mtime,
            moved_from: item.moved_from.clone(),
            detail: item.detail.clone(),
        });
    }
}

fn compute_rollups(node: &mut DirNode) {
    let mut nested = 0u64;
    for sub in node.subdirs.values_mut() {
        compute_rollups(sub);
        node.new_files += sub.new_files;
        node.new_bytes += sub.new_bytes;
        node.update_files += sub.update_files;
        node.update_bytes += sub.update_bytes;
        node.update_dst_bytes += sub.update_dst_bytes;
        node.dest_newer_files += sub.dest_newer_files;
        node.moved_files += sub.moved_files;
        node.moved_bytes += sub.moved_bytes;
        node.delete_files += sub.delete_files;
        node.delete_bytes += sub.delete_bytes;
        node.unchanged_files += sub.unchanged_files;
        node.unchanged_bytes += sub.unchanged_bytes;
        node.warning_count += sub.warning_count;
        nested += 1 + sub.nested_subdir_count;
    }
    node.nested_subdir_count = nested;

    if matches!(
        node.dir_self_action,
        Some(DiffAction::SkipProtected | DiffAction::SkipCloudOnly)
    ) {
        node.warning_count += 1;
    }

    for f in &node.files {
        match f.action {
            DiffAction::CopyNew => {
                node.new_files += 1;
                node.new_bytes += f.src_size;
            }
            DiffAction::UpdateNewer => {
                node.update_files += 1;
                node.update_bytes += f.src_size;
                node.update_dst_bytes += f.dst_size;
            }
            DiffAction::UpdateDestNewer => {
                node.update_files += 1;
                node.update_bytes += f.src_size;
                node.update_dst_bytes += f.dst_size;
                node.dest_newer_files += 1;
                node.warning_count += 1;
            }
            DiffAction::MoveFile => {
                node.moved_files += 1;
                node.moved_bytes += f.src_size;
            }
            DiffAction::DeleteFile => {
                node.delete_files += 1;
                node.delete_bytes += f.dst_size;
            }
            DiffAction::Unchanged => {
                node.unchanged_files += 1;
                node.unchanged_bytes += f.src_size;
            }
            DiffAction::SkipProtected
            | DiffAction::SkipSymlink
            | DiffAction::SkipCloudOnly
            | DiffAction::SkipInvalidName
            | DiffAction::SkipCaseCollision => {
                node.warning_count += 1;
            }
            _ => {}
        }
    }
}

fn dir_matches_tab(d: &DirNode, tab: ReviewTab, show_unchanged: bool) -> bool {
    match tab {
        ReviewTab::Overview => show_unchanged || d.has_changes(),
        ReviewTab::Deletions => d.has_deletions_or_regressions(),
        ReviewTab::Copies => d.has_copies(),
        ReviewTab::Warnings => d.warning_count > 0,
    }
}

fn file_matches_tab(f: &FileLeaf, tab: ReviewTab, show_unchanged: bool) -> bool {
    match tab {
        ReviewTab::Overview => show_unchanged || f.action != DiffAction::Unchanged,
        ReviewTab::Deletions => {
            matches!(f.action, DiffAction::DeleteFile | DiffAction::UpdateDestNewer)
        }
        ReviewTab::Copies => matches!(
            f.action,
            DiffAction::CopyNew
                | DiffAction::UpdateNewer
                | DiffAction::UpdateDestNewer
                | DiffAction::MoveFile
        ),
        ReviewTab::Warnings => matches!(
            f.action,
            DiffAction::UpdateDestNewer
                | DiffAction::SkipProtected
                | DiffAction::SkipSymlink
                | DiffAction::SkipCloudOnly
                | DiffAction::SkipInvalidName
                | DiffAction::SkipCaseCollision
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_dir_compacted(
    start: &DirNode,
    depth: usize,
    tab: ReviewTab,
    expanded: &HashSet<String>,
    show_unchanged: bool,
    filter_lc: &str,
    sort_deletions_by_size: bool,
    out: &mut Vec<FlatRow>,
) {
    // Rule 3: Single-child path compaction.
    // While current folder has 0 matching direct files and exactly 1 matching child subdir,
    // compact them into "A/B/C/" so there are zero wasted wrapper rows!
    let mut cur = start;
    let mut display_parts = vec![cur.name.as_str()];

    loop {
        let direct_files_count = cur
            .files
            .iter()
            .filter(|f| file_matches_tab(f, tab, show_unchanged))
            .count();
        if direct_files_count > 0 {
            break;
        }
        let matching_subs: Vec<&DirNode> = cur
            .subdirs
            .values()
            .filter(|s| dir_matches_tab(s, tab, show_unchanged))
            .collect();
        if matching_subs.len() == 1 {
            // Do not compact across a DeleteDir or MoveDir boundary so the moved/deleted root is shown clearly
            if matches!(
                cur.dir_self_action,
                Some(DiffAction::DeleteDir | DiffAction::MoveDir)
            ) {
                break;
            }
            cur = matching_subs[0];
            display_parts.push(cur.name.as_str());
        } else {
            break;
        }
    }

    let display_path = format!("{}/", display_parts.join("/"));
    let key = cur.rel_path.clone();

    // If a substring filter is active, check if this subtree matches at all
    if !filter_lc.is_empty() && !subtree_matches_filter(cur, tab, show_unchanged, filter_lc) {
        return;
    }

    let is_expanded = expanded.contains(&key) || !filter_lc.is_empty();

    out.push(FlatRow::Dir {
        key: key.clone(),
        display_path,
        depth,
        expanded: is_expanded,
        kind: cur.subtree_kind(),
        new_files: cur.new_files,
        new_bytes: cur.new_bytes,
        update_files: cur.update_files,
        update_bytes: cur.update_bytes,
        dest_newer_files: cur.dest_newer_files,
        moved_files: cur.moved_files,
        moved_bytes: cur.moved_bytes,
        dir_moved_from: cur.dir_moved_from.clone(),
        delete_files: cur.delete_files,
        delete_bytes: cur.delete_bytes,
        unchanged_files: cur.unchanged_files,
        unchanged_bytes: cur.unchanged_bytes,
        warning_count: cur.warning_count,
        nested_subdirs: cur.nested_subdir_count,
        net_bytes: cur.net_bytes(),
        dir_self_action: cur.dir_self_action.clone(),
    });

    if !is_expanded {
        return;
    }

    // Emit matching child subdirs (still collapsed by default until individually expanded!)
    let mut subs: Vec<&DirNode> = cur
        .subdirs
        .values()
        .filter(|s| dir_matches_tab(s, tab, show_unchanged))
        .collect();
    if tab == ReviewTab::Deletions && sort_deletions_by_size {
        subs.sort_by(|a, b| b.delete_bytes.cmp(&a.delete_bytes));
    }
    for sub in subs {
        emit_dir_compacted(
            sub,
            depth + 1,
            tab,
            expanded,
            show_unchanged,
            filter_lc,
            sort_deletions_by_size,
            out,
        );
    }

    // Emit matching direct files inside this expanded folder
    let mut files: Vec<&FileLeaf> = cur
        .files
        .iter()
        .filter(|f| file_matches_tab(f, tab, show_unchanged))
        .filter(|f| filter_lc.is_empty() || f.rel_path.to_lowercase().contains(filter_lc))
        .collect();

    if tab == ReviewTab::Deletions && sort_deletions_by_size {
        files.sort_by(|a, b| b.dst_size.cmp(&a.dst_size));
    } else {
        files.sort_by(|a, b| a.name.cmp(&b.name));
    }

    for f in files {
        out.push(FlatRow::File {
            key: format!("file:{}", f.rel_path),
            depth: depth + 1,
            leaf: f.clone(),
        });
    }
}

fn subtree_matches_filter(
    node: &DirNode,
    tab: ReviewTab,
    show_unchanged: bool,
    filter_lc: &str,
) -> bool {
    if node.rel_path.to_lowercase().contains(filter_lc) {
        return true;
    }
    if node.files.iter().any(|f| {
        file_matches_tab(f, tab, show_unchanged) && f.rel_path.to_lowercase().contains(filter_lc)
    }) {
        return true;
    }
    node.subdirs.values().any(|s| {
        dir_matches_tab(s, tab, show_unchanged)
            && subtree_matches_filter(s, tab, show_unchanged, filter_lc)
    })
}
