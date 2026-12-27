//! Version-family planning for the Git-style workspace organizer.
//!
//! Groups documents by canonical stem, orders versions, detects parallel branches
//! with three-way merge, warns about folded unique clauses, and renders the
//! redacted `_版本演进记录.md` history document.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

use ca_diff::merge3::{merge3_text, MergeKind, MergeOptions};

use crate::draft_retain_merge::{jump_to_unique_parts, DraftRetainItem, DraftRevision};
use crate::lineage_history::{
    build_lineage_graph, ExplicitParentRef, LineageObservation, LineageRelation,
};
use crate::proof_bundle::MaskingPolicy;

use super::space_undo::apply_organizer_mask;
use super::types::{
    AssociationEdge, AssociationEdgeKind, DraftGroupPlan, DraftGroupSummary, DraftVersionNode,
    ExtractedDocument, PlannedVersionMove,
};

/// One document with the ordering keys derived for its version group.
#[derive(Clone, Copy)]
struct OrderedVersion<'a> {
    /// Borrowed source document.
    doc: &'a ExtractedDocument,
    /// Effective chronological timestamp in milliseconds.
    effective_ts_ms: i64,
    /// Numeric ordinal parsed from the filename version hint.
    ordinal: u32,
}

/// Plan folded draft groups for every canonical stem with at least two versions.
pub(crate) fn plan_version_groups(
    docs: &[ExtractedDocument],
    edges: &[AssociationEdge],
    policy: Option<&MaskingPolicy>,
) -> Vec<DraftGroupPlan> {
    let mut grouped: BTreeMap<String, Vec<&ExtractedDocument>> = BTreeMap::new();
    for doc in docs {
        grouped
            .entry(doc.canonical_group_key.clone())
            .or_default()
            .push(doc);
    }
    grouped
        .into_iter()
        .filter(|(_, group_docs)| group_docs.len() >= 2)
        .filter_map(|(group_key, group_docs)| {
            plan_single_group(&group_key, &group_docs, edges, policy)
        })
        .collect()
}

/// Build the fold plan and history document for one multi-version group.
fn plan_single_group(
    group_key: &str,
    group_docs: &[&ExtractedDocument],
    edges: &[AssociationEdge],
    policy: Option<&MaskingPolicy>,
) -> Option<DraftGroupPlan> {
    if group_docs.len() < 2 {
        return None;
    }
    let mut ordered: Vec<OrderedVersion<'_>> = group_docs
        .iter()
        .map(|doc| {
            let doc = *doc;
            OrderedVersion {
                doc,
                effective_ts_ms: effective_ts_ms(doc),
                ordinal: version_ordinal_from_hint(doc.version_hint.as_deref()),
            }
        })
        .collect();
    ordered.sort_by(|left, right| {
        (
            left.effective_ts_ms,
            left.ordinal,
            left.doc.rel_path.as_str(),
        )
            .cmp(&(
                right.effective_ts_ms,
                right.ordinal,
                right.doc.rel_path.as_str(),
            ))
    });
    let head = *ordered.last()?;
    let head_index = ordered.len() - 1;
    let group_name = group_key.rsplit('/').next().unwrap_or(group_key);
    let folded_dir_rel_path = match group_key.rsplit_once('/').map(|(parent, _)| parent) {
        Some(parent) if !parent.is_empty() => format!("{parent}/_历史版本_{group_name}"),
        _ => format!("_历史版本_{group_name}"),
    };
    let history_doc_rel_path = format!("{folded_dir_rel_path}/_版本演进记录.md");

    // Earliest version is the lineage root; each later version names its predecessor.
    let mut observations = Vec::with_capacity(ordered.len());
    for (index, version) in ordered.iter().enumerate() {
        let explicit_parents = if index == 0 {
            Vec::new()
        } else {
            let parent = &ordered[index - 1];
            vec![ExplicitParentRef {
                object_id: parent.doc.rel_path.clone(),
                revision: parent.doc.revision.clone(),
            }]
        };
        observations.push(LineageObservation {
            observation_id: format!("{group_key}#{index}"),
            object_id: version.doc.rel_path.clone(),
            logical_path: version.doc.rel_path.clone(),
            revision: version.doc.revision.clone(),
            observed_at_ms: version.effective_ts_ms,
            explicit_parents,
        });
    }
    let graph = build_lineage_graph(&observations);
    let node_to_index: BTreeMap<&str, usize> = observations
        .iter()
        .enumerate()
        .map(|(index, observation)| (observation.observation_id.as_str(), index))
        .collect();
    let mut parent_rel_paths: Vec<Vec<String>> = vec![Vec::new(); ordered.len()];
    let mut diverging_indices: BTreeSet<usize> = BTreeSet::new();
    let mut lineage_fork = false;
    for edge in &graph.edges {
        let (Some(&source), Some(&target)) = (
            node_to_index.get(edge.source_node_id.as_str()),
            node_to_index.get(edge.target_node_id.as_str()),
        ) else {
            continue;
        };
        match edge.relation {
            LineageRelation::Rewrite | LineageRelation::Move | LineageRelation::Merge => {
                let parent = ordered[source].doc.rel_path.clone();
                if !parent_rel_paths[target].contains(&parent) {
                    parent_rel_paths[target].push(parent);
                }
            }
            LineageRelation::Fork => {
                lineage_fork = true;
                diverging_indices.insert(source);
                diverging_indices.insert(target);
            }
            LineageRelation::Copy => {}
        }
    }
    for index in 1..ordered.len() {
        if parent_rel_paths[index].is_empty() {
            parent_rel_paths[index].push(ordered[index - 1].doc.rel_path.clone());
        }
    }

    // Parallel-branch detection against the oldest version as merge base.
    let merge_options = MergeOptions::default();
    let mut total_conflicts = 0u32;
    let base_text = &ordered[0].doc.text;
    for i in 1..ordered.len() {
        for j in (i + 1)..ordered.len() {
            let (left_text, right_text) = (&ordered[i].doc.text, &ordered[j].doc.text);
            if left_text.is_empty() || right_text.is_empty() {
                continue;
            }
            let result = merge3_text(left_text, base_text, right_text, &merge_options);
            total_conflicts = total_conflicts.saturating_add(result.conflicts);
            let has_kind = |kind| result.regions.iter().any(|region| region.kind == kind);
            if result.conflicts > 0
                || (has_kind(MergeKind::LeftChange) && has_kind(MergeKind::RightChange))
            {
                diverging_indices.insert(i);
                diverging_indices.insert(j);
            }
        }
    }
    let parallel_branches_detected = lineage_fork || !diverging_indices.is_empty();

    let mut branch_ids = vec!["main".to_string(); ordered.len()];
    for (label_index, &version_index) in diverging_indices.iter().enumerate() {
        branch_ids[version_index] = branch_label(label_index);
    }
    let branch_list: Vec<String> = diverging_indices
        .iter()
        .map(|index| branch_ids[*index].clone())
        .collect();

    let revisions: Vec<DraftRevision> = ordered
        .iter()
        .map(|version| {
            let path = version.doc.rel_path.as_str();
            DraftRevision::new(
                path,
                path,
                path,
                version.doc.text.as_bytes(),
                version.effective_ts_ms,
            )
        })
        .collect();
    let retain_item = DraftRetainItem::new(group_key.to_string(), "git-style-organizer", revisions);
    let mut versions = Vec::with_capacity(ordered.len());
    let mut unique_clause_warnings = Vec::new();
    for (index, version) in ordered.iter().enumerate() {
        let doc = version.doc;
        let is_head = index == head_index;
        let unique_clauses: Vec<String> = jump_to_unique_parts(&retain_item, &doc.rel_path)
            .into_iter()
            .map(|part| part.text)
            .collect();
        if !is_head {
            for clause in &unique_clauses {
                let raw_warning = format!(
                    "unique clause preserved only in folded version {}: {}",
                    doc.rel_path, clause
                );
                unique_clause_warnings.push(apply_organizer_mask(policy, &raw_warning));
            }
        }
        versions.push(DraftVersionNode {
            rel_path: doc.rel_path.clone(),
            size_bytes: doc.size_bytes,
            modified_nanos: doc.modified_nanos,
            embedded_ts_ms: doc.embedded_ts_ms,
            revision: doc.revision.clone(),
            branch_id: branch_ids[index].clone(),
            parent_rel_paths: parent_rel_paths[index].clone(),
            is_head,
            unique_clauses,
        });
    }

    let (protected_moves, protection_warnings) =
        plan_reference_protection(&ordered, head_index, &folded_dir_rel_path, edges, policy);
    unique_clause_warnings.extend(protection_warnings);

    let moves: Vec<PlannedVersionMove> = ordered[..head_index]
        .iter()
        .filter(|version| !protected_moves.contains(version.doc.rel_path.as_str()))
        .map(|version| PlannedVersionMove {
            from_rel_path: version.doc.rel_path.clone(),
            to_rel_path: format!("{folded_dir_rel_path}/{}", file_name(&version.doc.rel_path)),
            revision: version.doc.revision.clone(),
        })
        .collect();
    let summary = DraftGroupSummary {
        group_id: group_key.to_string(),
        group_name: group_name.to_string(),
        head_rel_path: head.doc.rel_path.clone(),
        folded_dir_rel_path,
        history_doc_rel_path,
        versions,
        parallel_branches_detected,
        unique_clause_warnings,
        merge3_conflicts: total_conflicts,
    };
    let history_markdown = render_history(&summary, &ordered, &branch_list);
    Some(DraftGroupPlan {
        summary,
        history_markdown,
        moves,
    })
}

/// Whether an association edge kind represents a textual/relative reference
/// that can be affected when one side crosses a directory boundary.
fn is_reference_edge_kind(kind: AssociationEdgeKind) -> bool {
    matches!(
        kind,
        AssociationEdgeKind::ExcelExternalLink | AssociationEdgeKind::TitleMention
    )
}

/// Return the slash-normalized parent directory of a relative path.
fn parent_dir(rel_path: &str) -> &str {
    rel_path
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("")
}

/// Emit protection warnings for cross-document references touching this group
/// and determine which non-head versions must stay co-located instead of moving
/// into the folded directory.
fn plan_reference_protection(
    ordered: &[OrderedVersion<'_>],
    head_index: usize,
    folded_dir_rel_path: &str,
    edges: &[AssociationEdge],
    policy: Option<&MaskingPolicy>,
) -> (BTreeSet<String>, Vec<String>) {
    let group_rel_paths: BTreeSet<String> = ordered
        .iter()
        .map(|version| version.doc.rel_path.clone())
        .collect();
    let non_head_rel_paths: BTreeSet<String> = ordered[..head_index]
        .iter()
        .map(|version| version.doc.rel_path.clone())
        .collect();
    let mut warnings = BTreeSet::new();
    for edge in edges {
        if !is_reference_edge_kind(edge.kind) {
            continue;
        }
        let from_in_group = group_rel_paths.contains(&edge.from_rel_path);
        let to_in_group = group_rel_paths.contains(&edge.to_rel_path);
        if !from_in_group && !to_in_group {
            continue;
        }
        let raw_warning = format!(
            "protected relative reference: {} -> {} ({})",
            edge.from_rel_path, edge.to_rel_path, edge.evidence
        );
        warnings.insert(apply_organizer_mask(policy, &raw_warning));
    }

    // Relative Excel links break when a workbook moves into `_历史版本_<group>/`
    // while its linked counterpart stays outside that folder. Title mentions are
    // name-based and keep folding as before.
    let excel_edges: Vec<&AssociationEdge> = edges
        .iter()
        .filter(|edge| edge.kind == AssociationEdgeKind::ExcelExternalLink)
        .filter(|edge| {
            group_rel_paths.contains(&edge.from_rel_path)
                || group_rel_paths.contains(&edge.to_rel_path)
        })
        .collect();
    let mut protected_moves: BTreeSet<String> = BTreeSet::new();
    let mut changed = true;
    while changed {
        changed = false;
        for edge in &excel_edges {
            for (endpoint, counterpart) in [
                (edge.from_rel_path.as_str(), edge.to_rel_path.as_str()),
                (edge.to_rel_path.as_str(), edge.from_rel_path.as_str()),
            ] {
                if !non_head_rel_paths.contains(endpoint) || protected_moves.contains(endpoint) {
                    continue;
                }
                if parent_dir(endpoint) == folded_dir_rel_path {
                    continue;
                }
                let counterpart_moves_co_located = non_head_rel_paths.contains(counterpart)
                    && !protected_moves.contains(counterpart);
                let counterpart_already_folded = parent_dir(counterpart) == folded_dir_rel_path;
                if !counterpart_moves_co_located && !counterpart_already_folded {
                    protected_moves.insert(endpoint.to_string());
                    changed = true;
                }
            }
        }
    }
    (protected_moves, warnings.into_iter().collect())
}

/// Compute the effective version timestamp in milliseconds.
fn effective_ts_ms(doc: &ExtractedDocument) -> i64 {
    doc.embedded_ts_ms
        .unwrap_or_else(|| i64::try_from(doc.modified_nanos / 1_000_000).unwrap_or(i64::MAX))
}

/// Parse the numeric ordinal implied by a filename version hint.
fn version_ordinal_from_hint(hint: Option<&str>) -> u32 {
    let lower = hint.unwrap_or_default().trim().to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with("draft") {
        return 0;
    }
    if lower.starts_with("final") {
        return u32::MAX - 1;
    }
    let Some(rest) = lower
        .strip_prefix('v')
        .or_else(|| lower.strip_prefix("rev"))
    else {
        return u32::MAX;
    };
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u32>().unwrap_or(u32::MAX)
}

/// Build a deterministic branch label (`branch-a`, `branch-b`, ...).
fn branch_label(mut index: usize) -> String {
    let mut letters = String::new();
    loop {
        letters.insert(0, char::from(b'a' + (index % 26) as u8));
        if index < 26 {
            return format!("branch-{letters}");
        }
        index = index / 26 - 1;
    }
}

/// Return the final path segment of a slash-normalized relative path.
fn file_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

/// Render the redacted `_版本演进记录.md` history document.
fn render_history(
    summary: &DraftGroupSummary,
    ordered: &[OrderedVersion<'_>],
    branch_list: &[String],
) -> String {
    let mut markdown = format!(
        "# 版本演进记录：{}\n\n- 分组: {}\n- 当前版本 (head): {}\n- 折叠目录: {}\n\n## 版本时间线\n",
        summary.group_name,
        summary.group_id,
        summary.head_rel_path,
        summary.folded_dir_rel_path
    );
    for (version, node) in ordered.iter().zip(&summary.versions) {
        let marker = if node.is_head { "head" } else { "folded" };
        markdown.push_str(&format!(
            "- [{marker}] {} | 时间戳(ms): {} | 分支: {} | 修订: {}\n",
            node.rel_path, version.effective_ts_ms, node.branch_id, node.revision
        ));
    }
    if summary.parallel_branches_detected {
        markdown.push_str(&format!(
            "\n## 平行分支\n\n**PARALLEL BRANCHES DETECTED**\n- 分支列表: {}\n- merge3_conflicts: {}\n",
            branch_list.join(", "),
            summary.merge3_conflicts
        ));
    }
    markdown.push_str("\n## jump_to_unique 保留提示\n");
    if summary.unique_clause_warnings.is_empty() {
        markdown.push_str("- 无非 head 独有条款\n");
    }
    markdown.extend(
        summary
            .unique_clause_warnings
            .iter()
            .map(|w| format!("- {w}\n")),
    );
    markdown
}
