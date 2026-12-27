//! Layered revision lineage and multi-dimensional deduped history query
//! (local retrieval/lineage lane).
//!
//! Two cooperating halves:
//!
//! * **Lineage graph** ([`build_lineage_graph`]): links observed revisions
//!   into a graph by decreasing trust priority —
//!   [`LineageEvidenceLayer::ExplicitParentRevision`] (declared parent
//!   object+revision), [`LineageEvidenceLayer::StableObjectIdentity`] (same
//!   `object_id` across observations),
//!   [`LineageEvidenceLayer::ContentIdenticalCopy`] (distinct objects whose
//!   [`ContentRevision`] digests are identical), and
//!   [`LineageEvidenceLayer::CandidateHeuristic`] (never auto-connects: a
//!   shared basename/path without a matching object id or explicit parent is
//!   recorded as [`LineageGap::ReusedPathDifferentObject`] instead).
//!   Forks/copies that later diverge keep independent branches (no
//!   conflation), merges are preserved through multi-parent explicit links,
//!   and any missing intermediate revision link blocks origin inference with
//!   [`OriginVerdict::UnknownDueToMissingIntermediate`] plus an explicit
//!   [`LineageGap::MissingIntermediateRevision`].
//! * **History query** ([`query_change_history`]): a deduped, multi-dimensional
//!   view over [`HistoryEventRecord`] deliveries. Repeated deliveries are
//!   deduplicated by `event_id` (first appearance wins, sequence preserved)
//!   before any filter applies; the half-open [`TimeWindow`] `[start, end)`
//!   includes its start and excludes its end; and
//!   [`AccessOutcome::MissingOriginal`] is counted separately from
//!   [`AccessOutcome::Unauthorized`].

use diff_core::ContentRevision;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

// ---------------------------------------------------------------------------
// Layered lineage graph
// ---------------------------------------------------------------------------

/// Trust priority of a lineage link, strongest first.
///
/// The ordering of the variants *is* the trust ordering:
/// `ExplicitParentRevision` > `StableObjectIdentity` > `ContentIdenticalCopy`
/// \> `CandidateHeuristic`. [`build_lineage_graph`] only auto-links on the
/// first three layers; [`LineageEvidenceLayer::CandidateHeuristic`] evidence
/// (shared path/basename alone) is never connected and is instead recorded as
/// a discontinuity gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageEvidenceLayer {
    /// A declared parent object id + content revision, e.g. carried by VCS
    /// metadata or an explicit export manifest. Strongest evidence.
    ExplicitParentRevision,
    /// The same `object_id` observed across two revisions of one object.
    StableObjectIdentity,
    /// Two distinct object ids observed with byte-identical
    /// [`ContentRevision`] digests (forked/identical copies).
    ContentIdenticalCopy,
    /// Weakest evidence: only a shared path/basename matches, with neither a
    /// matching object id, an explicit parent link, nor identical content.
    /// Never auto-connected; recorded as [`LineageGap::ReusedPathDifferentObject`].
    CandidateHeuristic,
}

/// Kind of a lineage relation edge in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageRelation {
    /// One object's revision directly supersedes another at the same path.
    Rewrite,
    /// The same object observed at a different path (a move).
    Move,
    /// Two distinct objects that are byte-identical copies of each other.
    Copy,
    /// Two byte-identical copies that were each later edited: the copy pair
    /// forked into two independent rewrite branches.
    Fork,
    /// One object directly descends from two or more explicit parents (a merge).
    Merge,
}

/// One observed revision of one object: a graph node.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RevisionNode {
    /// Stable identifier of this observation (unique per graph).
    pub node_id: String,
    /// Identifier of the object this revision belongs to.
    pub object_id: String,
    /// Path the object occupied when this revision was observed.
    pub logical_path: String,
    /// Content revision (digest) of this observation.
    pub revision: ContentRevision,
    /// Observation time in milliseconds since the Unix epoch.
    pub observed_at_ms: i64,
}

/// One lineage relation edge between two [`RevisionNode`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    /// Node the relation points away from (the source of the evidence).
    pub source_node_id: String,
    /// Node the relation points toward (the target of the evidence).
    pub target_node_id: String,
    /// What kind of relation the edge records.
    pub relation: LineageRelation,
    /// Trust layer the edge was inferred from.
    pub layer: LineageEvidenceLayer,
}

/// A discontinuity in the lineage evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineageGap {
    /// An explicit parent link pointed at an object id + revision that was
    /// never observed, so the chain through that link cannot be completed.
    /// Origins behind this gap are never inferred.
    MissingIntermediateRevision {
        /// Node whose explicit parent link could not be resolved.
        child_node_id: String,
        /// Object id of the unobserved parent.
        missing_object_id: String,
        /// Content revision of the unobserved parent.
        missing_revision: ContentRevision,
    },
    /// Two distinct objects shared a path/basename without any stronger
    /// evidence (object id, explicit parent, or identical content): the
    /// deleted-and-recreated case. The graph refuses to connect them.
    ReusedPathDifferentObject {
        /// The shared path.
        path: String,
        /// Object id of the earlier node at this path.
        earlier_object_id: String,
        /// Node id of the earlier node.
        earlier_node_id: String,
        /// Object id of the later node at this path.
        later_object_id: String,
        /// Node id of the later node.
        later_node_id: String,
    },
}

/// Verdict of the origin question for one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OriginVerdict {
    /// The causal ancestry was walked to its first observed revision without
    /// crossing any missing-intermediate gap. "Traced" means *first observed
    /// revision in this graph*, not an absolute origin claim.
    Traced,
    /// An intermediate revision link is missing somewhere in the causal
    /// ancestry, so no ultimate origin may be inferred.
    UnknownDueToMissingIntermediate,
}

/// Output of [`build_lineage_graph`]: nodes, relation edges, and gaps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageGraph {
    /// All observation nodes, in input order.
    pub nodes: Vec<RevisionNode>,
    /// All inferred relation edges, deterministic order.
    pub edges: Vec<LineageEdge>,
    /// All recorded discontinuities.
    pub gaps: Vec<LineageGap>,
}

/// One explicit parent reference used while building a lineage graph.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExplicitParentRef {
    /// Object id of the declared parent.
    pub object_id: String,
    /// Content revision of the declared parent.
    pub revision: ContentRevision,
}

/// One observation handed to [`build_lineage_graph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageObservation {
    /// Unique observation id; becomes the [`RevisionNode::node_id`].
    pub observation_id: String,
    /// Identifier of the observed object.
    pub object_id: String,
    /// Path the object occupied.
    pub logical_path: String,
    /// Content revision (digest) of this observation.
    pub revision: ContentRevision,
    /// Observation time in milliseconds since the Unix epoch.
    pub observed_at_ms: i64,
    /// Explicitly declared parents (zero, one, or many). Unresolvable
    /// references become [`LineageGap::MissingIntermediateRevision`].
    pub explicit_parents: Vec<ExplicitParentRef>,
}

/// Build the lineage graph from raw observations.
///
/// # Linking rules (by trust layer)
///
/// 1. [`LineageEvidenceLayer::ExplicitParentRevision`] — each declared parent
///    that resolves to a known node yields an edge (relation `Move` when the
///    path changed, `Rewrite` otherwise, `Merge` when a node declares two or
///    more resolved parents). An unresolvable declared parent records
///    [`LineageGap::MissingIntermediateRevision`] and blocks the node's origin.
/// 2. [`LineageEvidenceLayer::StableObjectIdentity`] — observations of the
///    same `object_id` are chained in observation-time order (`Rewrite` at the
///    same path, `Move` when the path changed), unless an explicit edge already
///    connects the pair.
/// 3. [`LineageEvidenceLayer::ContentIdenticalCopy`] — nodes of distinct
///    objects with identical [`ContentRevision`] digests and no stronger
///    existing link are connected with a `Copy` edge. When *both* endpoints of
///    a `Copy` edge each have a causal child, the edge is upgraded to `Fork`:
///    the two identical copies diverged into independent branches. Branch
///    ancestry never conflates: `Copy`/`Fork` edges are evidence, not causal
///    links.
/// 4. [`LineageEvidenceLayer::CandidateHeuristic`] — two distinct objects that
///    share a path but have no stronger evidence between any of their nodes
///    record [`LineageGap::ReusedPathDifferentObject`] and are **never**
///    auto-connected.
///
/// # Gaps and origins
///
/// [`LineageGraph::origin_verdict`] returns
/// [`OriginVerdict::UnknownDueToMissingIntermediate`] for a node whenever any
/// node in its causal ancestry declares an explicit parent that could not be
/// resolved; otherwise it returns [`OriginVerdict::Traced`] (to the first
/// observed revision, never beyond).
pub fn build_lineage_graph(observations: &[LineageObservation]) -> LineageGraph {
    let mut nodes: Vec<RevisionNode> = Vec::with_capacity(observations.len());
    for observation in observations {
        nodes.push(RevisionNode {
            node_id: observation.observation_id.clone(),
            object_id: observation.object_id.clone(),
            logical_path: observation.logical_path.clone(),
            revision: observation.revision.clone(),
            observed_at_ms: observation.observed_at_ms,
        });
    }

    let mut edges: Vec<LineageEdge> = Vec::new();
    let mut gaps: Vec<LineageGap> = Vec::new();

    let linked = |edges: &[LineageEdge], a: &str, b: &str| {
        edges.iter().any(|edge| {
            (edge.source_node_id == a && edge.target_node_id == b)
                || (edge.source_node_id == b && edge.target_node_id == a)
        })
    };

    // Layer 1: explicit parent links (strongest trust).
    for (observation_index, observation) in observations.iter().enumerate() {
        let mut resolved_parents = 0usize;
        for parent in &observation.explicit_parents {
            // Bind to the nearest *preceding* observation carrying the declared
            // `(object_id, revision)` pair: never `self`, never a future
            // observation (which could invert causality or create a cycle),
            // and preference goes to the latest matching predecessor (so a
            // content reversion `A -> B -> A` resolves to the later `A`).
            let resolved = observations
                .iter()
                .enumerate()
                .filter(|(candidate_index, candidate)| {
                    candidate.observation_id != observation.observation_id
                        && (candidate.observed_at_ms, *candidate_index)
                            < (observation.observed_at_ms, observation_index)
                        && candidate.object_id == parent.object_id
                        && candidate.revision == parent.revision
                })
                .max_by_key(|(candidate_index, candidate)| {
                    (candidate.observed_at_ms, *candidate_index)
                })
                .map(|(_, candidate)| candidate);
            match resolved {
                Some(parent_node) => {
                    resolved_parents += 1;
                    if linked(
                        &edges,
                        &parent_node.observation_id,
                        &observation.observation_id,
                    ) {
                        continue;
                    }
                    let relation = if observation.explicit_parents.len() > 1 && resolved_parents > 1
                    {
                        LineageRelation::Merge
                    } else if parent_node.logical_path == observation.logical_path {
                        LineageRelation::Rewrite
                    } else {
                        LineageRelation::Move
                    };
                    edges.push(LineageEdge {
                        source_node_id: parent_node.observation_id.clone(),
                        target_node_id: observation.observation_id.clone(),
                        relation,
                        layer: LineageEvidenceLayer::ExplicitParentRevision,
                    });
                }
                None => {
                    gaps.push(LineageGap::MissingIntermediateRevision {
                        child_node_id: observation.observation_id.clone(),
                        missing_object_id: parent.object_id.clone(),
                        missing_revision: parent.revision.clone(),
                    });
                }
            }
        }
    }

    // Layer 2: stable object identity chains (deterministic: sorted by
    // observation time, ties broken by input order via a stable sort).
    let mut by_object: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, observation) in observations.iter().enumerate() {
        by_object
            .entry(observation.object_id.as_str())
            .or_default()
            .push(index);
    }
    for indices in by_object.values_mut() {
        indices.sort_by_key(|&index| observations[index].observed_at_ms);
    }
    for indices in by_object.values() {
        for window in indices.windows(2) {
            let earlier = &observations[window[0]];
            let later = &observations[window[1]];
            if linked(&edges, &earlier.observation_id, &later.observation_id) {
                continue;
            }
            let relation = if earlier.logical_path == later.logical_path {
                LineageRelation::Rewrite
            } else {
                LineageRelation::Move
            };
            edges.push(LineageEdge {
                source_node_id: earlier.observation_id.clone(),
                target_node_id: later.observation_id.clone(),
                relation,
                layer: LineageEvidenceLayer::StableObjectIdentity,
            });
        }
    }

    // Layer 3: content-identical copies (and fork upgrades).
    let mut by_revision: BTreeMap<&ContentRevision, Vec<usize>> = BTreeMap::new();
    for (index, observation) in observations.iter().enumerate() {
        by_revision
            .entry(&observation.revision)
            .or_default()
            .push(index);
    }
    let copy_pairs: Vec<(usize, usize)> = by_revision
        .values()
        .flat_map(|indices| {
            (0..indices.len())
                .flat_map(move |i| ((i + 1)..indices.len()).map(move |j| (indices[i], indices[j])))
        })
        .collect();
    for (first, second) in &copy_pairs {
        let earlier_node = &observations[*first];
        let later_node = &observations[*second];
        if earlier_node.object_id == later_node.object_id {
            // Same object re-observed, not a copy between distinct objects.
            continue;
        }
        if linked(
            &edges,
            &earlier_node.observation_id,
            &later_node.observation_id,
        ) {
            continue;
        }
        edges.push(LineageEdge {
            source_node_id: earlier_node.observation_id.clone(),
            target_node_id: later_node.observation_id.clone(),
            relation: LineageRelation::Copy,
            layer: LineageEvidenceLayer::ContentIdenticalCopy,
        });
    }
    // Fork upgrade: a copy edge whose endpoints each have a causal child
    // represents two identical copies that later diverged into independent
    // rewrites.
    let has_causal_child = |edges: &[LineageEdge], node_id: &str| {
        edges.iter().any(|edge| {
            edge.source_node_id == node_id
                && matches!(
                    edge.relation,
                    LineageRelation::Rewrite | LineageRelation::Move | LineageRelation::Merge
                )
        })
    };
    let to_fork: Vec<usize> = edges
        .iter()
        .enumerate()
        .filter_map(|(idx, edge)| {
            if edge.relation == LineageRelation::Copy
                && has_causal_child(&edges, &edge.source_node_id)
                && has_causal_child(&edges, &edge.target_node_id)
            {
                Some(idx)
            } else {
                None
            }
        })
        .collect();
    for idx in to_fork {
        edges[idx].relation = LineageRelation::Fork;
    }

    // Layer 4 (refusal): path reuse by distinct objects with no stronger
    // evidence is recorded as a gap, never auto-connected.
    let mut by_path: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, observation) in observations.iter().enumerate() {
        by_path
            .entry(observation.logical_path.as_str())
            .or_default()
            .push(index);
    }
    for (path, indices) in &by_path {
        for window in indices.windows(2) {
            let earlier_node = &observations[window[0]];
            let later_node = &observations[window[1]];
            if earlier_node.object_id == later_node.object_id {
                continue;
            }
            // Any stronger evidence (explicit parent, stable identity chain,
            // or identical content) *connecting the two competing objects*
            // makes the reuse legitimate rather than a refusal case. Edges
            // merely touching an endpoint's own object chain do not.
            let connects_pair = |edge: &LineageEdge| {
                let source = observations
                    .iter()
                    .find(|o| o.observation_id == edge.source_node_id)
                    .expect("edge source refers to a known observation");
                let target = observations
                    .iter()
                    .find(|o| o.observation_id == edge.target_node_id)
                    .expect("edge target refers to a known observation");
                (source.object_id == earlier_node.object_id
                    && target.object_id == later_node.object_id)
                    || (source.object_id == later_node.object_id
                        && target.object_id == earlier_node.object_id)
            };
            let stronger_evidence = edges.iter().any(connects_pair);
            if stronger_evidence {
                continue;
            }
            gaps.push(LineageGap::ReusedPathDifferentObject {
                path: (*path).to_string(),
                earlier_object_id: earlier_node.object_id.clone(),
                earlier_node_id: earlier_node.observation_id.clone(),
                later_object_id: later_node.object_id.clone(),
                later_node_id: later_node.observation_id.clone(),
            });
        }
    }
    // Stable gap order: reuse gaps follow the by_path iteration; missing
    // intermediate gaps were emitted first in layer order.

    LineageGraph { nodes, edges, gaps }
}

impl LineageGraph {
    /// Look up one node by id.
    #[must_use]
    pub fn node(&self, node_id: &str) -> Option<&RevisionNode> {
        self.nodes.iter().find(|node| node.node_id == node_id)
    }

    /// Causal parents of a node (only `Rewrite`/`Move`/`Merge` edges count).
    #[must_use]
    pub fn causal_parents(&self, node_id: &str) -> Vec<String> {
        self.edges
            .iter()
            .filter(|edge| {
                edge.target_node_id == node_id
                    && matches!(
                        edge.relation,
                        LineageRelation::Rewrite | LineageRelation::Move | LineageRelation::Merge
                    )
            })
            .map(|edge| edge.source_node_id.clone())
            .collect()
    }

    /// Causal ancestors of a node, nearest-first breadth-first, deduplicated.
    /// `Copy`/`Fork` edges are evidence, not causal links, so they are excluded.
    #[must_use]
    pub fn causal_ancestors(&self, node_id: &str) -> Vec<String> {
        let mut seen: BTreeMap<String, ()> = BTreeMap::new();
        seen.insert(node_id.to_string(), ());
        let mut frontier: VecDeque<String> = VecDeque::new();
        frontier.push_back(node_id.to_string());
        let mut out: Vec<String> = Vec::new();
        while let Some(current) = frontier.pop_front() {
            for parent in self.causal_parents(&current) {
                if seen.insert(parent.clone(), ()).is_none() {
                    frontier.push_back(parent.clone());
                    out.push(parent);
                }
            }
        }
        out
    }

    /// Whether a causal chain below `node_id` crosses a
    /// [`LineageGap::MissingIntermediateRevision`] (the node itself or any
    /// causal ancestor). One breadth-first pass over causal edges only.
    fn crosses_missing_gap(&self, node_id: &str) -> bool {
        let mut visited: BTreeMap<String, ()> = BTreeMap::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(node_id.to_string());
        while let Some(current) = queue.pop_front() {
            if self.gaps.iter().any(|gap| {
                matches!(
                    gap,
                    LineageGap::MissingIntermediateRevision { child_node_id, .. }
                        if *child_node_id == current
                )
            }) {
                return true;
            }
            if visited.insert(current.clone(), ()).is_some() {
                continue;
            }
            for parent in self.causal_parents(&current) {
                queue.push_back(parent);
            }
        }
        false
    }

    /// Origin verdict for one node:
    /// [`OriginVerdict::UnknownDueToMissingIntermediate`] when the node or any
    /// causal ancestor carries a missing-intermediate gap; otherwise
    /// [`OriginVerdict::Traced`].
    #[must_use]
    pub fn origin_verdict(&self, node_id: &str) -> OriginVerdict {
        if self.crosses_missing_gap(node_id) {
            OriginVerdict::UnknownDueToMissingIntermediate
        } else {
            OriginVerdict::Traced
        }
    }

    /// All edges touching a node (either direction), in edge order.
    #[must_use]
    pub fn edges_touching(&self, node_id: &str) -> Vec<&LineageEdge> {
        self.edges
            .iter()
            .filter(|edge| edge.source_node_id == node_id || edge.target_node_id == node_id)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Multi-dimensional deduped history query
// ---------------------------------------------------------------------------

/// Kinds of lifecycle change a history event records.
///
/// Distinct from `diff_core::ChangeKind` (a comparison-position kind); this
/// is the value-lifecycle kind used by the history replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// The object first appeared.
    Added,
    /// The object's value changed between revisions.
    Modified,
    /// The object disappeared.
    Deleted,
    /// A deleted object came back (possibly with a different value).
    Reintroduced,
}

/// How the value material behind a history event was accessed.
///
/// [`AccessOutcome::MissingOriginal`] and [`AccessOutcome::Unauthorized`] are
/// distinct gap kinds and are always counted separately by
/// [`query_change_history`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessOutcome {
    /// The event's values were read from authorized, present originals.
    Authorized,
    /// The original object is gone; no original value material exists.
    MissingOriginal,
    /// The caller is not authorized to see the event's value material.
    Unauthorized,
}

/// Review state of a history event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    /// Not yet reviewed.
    Pending,
    /// Reviewed and accepted.
    Reviewed,
    /// Reviewed and rejected.
    Rejected,
}

/// Approximate span of three 30-day months in milliseconds.
pub const THREE_MONTH_SPAN_MS: i64 = 90 * 24 * 60 * 60 * 1000;

/// Half-open millisecond window `[start_inclusive_ms, end_exclusive_ms)`.
///
/// The start is included, the end is excluded. A relative "3-month" window is
/// expressed as [`TimeWindow::three_month_ending_at`] with
/// [`THREE_MONTH_SPAN_MS`]; arbitrary windows use [`TimeWindow::half_open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimeWindow {
    /// First millisecond of the window, inclusive.
    pub start_inclusive_ms: i64,
    /// Millisecond just past the last included millisecond, exclusive.
    pub end_exclusive_ms: i64,
}

/// Source jump locator for one value change: where to jump in the source
/// object to see the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceJumpLocator {
    /// Object the locator points into.
    pub object_id: String,
    /// Content revision the locator was computed against.
    pub revision_id: ContentRevision,
    /// First byte of the located span, inclusive, zero-based.
    pub byte_start: u64,
    /// Byte just past the last byte of the located span, exclusive.
    pub byte_end: u64,
    /// 1-based display line of the span start, when known.
    pub line: Option<u64>,
}

/// One delivered history event record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEventRecord {
    /// Globally unique event id; repeated deliveries of the same id are
    /// deduplicated (first appearance wins).
    pub event_id: String,
    /// Authorization scope the event belongs to.
    pub scope_id: String,
    /// Logical path of the affected object.
    pub logical_path: String,
    /// Field or key name the event concerns, when known.
    pub field_name: Option<String>,
    /// Lifecycle kind of the change.
    pub kind: ChangeKind,
    /// Value before the change, when retained and authorized.
    pub old_value: Option<String>,
    /// Value after the change, when retained and authorized.
    pub new_value: Option<String>,
    /// Version of the rule set that produced the event.
    pub rule_version: String,
    /// Review state of the event.
    pub review_status: ReviewStatus,
    /// Observation time in milliseconds since the Unix epoch.
    pub observed_at_ms: i64,
    /// How the event's value material was accessed.
    pub access: AccessOutcome,
    /// Source jump locators for the change.
    pub locators: Vec<SourceJumpLocator>,
}

/// Filters for [`query_change_history`]; all fields optional, combined with AND.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryQueryFilter {
    /// Only events in this authorization scope.
    pub scope_id: Option<String>,
    /// Only events whose observation time falls in this half-open window.
    pub window: Option<TimeWindow>,
    /// Only events concerning this field/key name.
    pub field_name: Option<String>,
    /// Only events of this lifecycle kind.
    pub kind: Option<ChangeKind>,
    /// Only events whose old value equals this value.
    pub old_value: Option<String>,
    /// Only events whose new value equals this value.
    pub new_value: Option<String>,
    /// Only events produced by this rule version.
    pub rule_version: Option<String>,
    /// Only events in this review state.
    pub review_status: Option<ReviewStatus>,
}

/// Exact per-kind counts of a [`query_change_history`] result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryKindCounts {
    /// Number of `Added` events in the result.
    pub added: usize,
    /// Number of `Modified` events in the result.
    pub modified: usize,
    /// Number of `Deleted` events in the result.
    pub deleted: usize,
    /// Number of `Reintroduced` events in the result.
    pub reintroduced: usize,
}

/// Result of [`query_change_history`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryQueryResult {
    /// Deduplicated, filtered events in first-appearance sequence order.
    pub events: Vec<HistoryEventRecord>,
    /// Exact per-kind counts over [`HistoryQueryResult::events`].
    pub counts: HistoryKindCounts,
    /// Number of duplicate deliveries suppressed by `event_id` dedup.
    pub suppressed_duplicate_deliveries: usize,
    /// Number of returned events whose access outcome is
    /// [`AccessOutcome::MissingOriginal`].
    pub missing_original_count: usize,
    /// Number of returned events whose access outcome is
    /// [`AccessOutcome::Unauthorized`].
    pub unauthorized_count: usize,
}

/// Query delivered history events with dedup, half-open window, and AND filters.
///
/// # Ordering of operations
///
/// 1. **Dedup first**: records sharing an `event_id` are collapsed to their
///    first appearance; later deliveries are counted in
///    [`HistoryQueryResult::suppressed_duplicate_deliveries`] and never
///    displace the first-appearance record. Sequence order of distinct event
///    ids is preserved.
/// 2. **Filter second**: every provided filter applies (AND). The
///    [`TimeWindow`] is half-open `[start, end)`: an event exactly at the
///    start is included, an event exactly at the end is excluded.
///
/// # Access separation
///
/// [`AccessOutcome::MissingOriginal`] and [`AccessOutcome::Unauthorized`] are
/// counted separately in [`HistoryQueryResult::missing_original_count`] and
/// [`HistoryQueryResult::unauthorized_count`]. Returned events keep their
/// `access` flag so consumers can render the two gap kinds differently; the
/// delivering system is responsible for never attaching value text to
/// [`AccessOutcome::Unauthorized`] records.
#[must_use]
pub fn query_change_history(
    records: &[HistoryEventRecord],
    filter: &HistoryQueryFilter,
) -> HistoryQueryResult {
    // Dedup by event_id first: first appearance wins, sequence preserved.
    let mut seen_ids: BTreeMap<&str, ()> = BTreeMap::new();
    let mut deduped: Vec<&HistoryEventRecord> = Vec::new();
    let mut suppressed = 0usize;
    for record in records {
        if seen_ids.insert(record.event_id.as_str(), ()).is_none() {
            deduped.push(record);
        } else {
            suppressed += 1;
        }
    }
    // Filter second (AND), with half-open window semantics.
    let mut events: Vec<HistoryEventRecord> = Vec::new();
    for record in deduped {
        if let Some(scope_id) = &filter.scope_id {
            if &record.scope_id != scope_id {
                continue;
            }
        }
        if let Some(window) = &filter.window {
            if !window.contains(record.observed_at_ms) {
                continue;
            }
        }
        if let Some(field_name) = &filter.field_name {
            if record.field_name.as_deref() != Some(field_name.as_str()) {
                continue;
            }
        }
        if let Some(kind) = filter.kind {
            if record.kind != kind {
                continue;
            }
        }
        if let Some(old_value) = &filter.old_value {
            if record.old_value.as_deref() != Some(old_value.as_str()) {
                continue;
            }
        }
        if let Some(new_value) = &filter.new_value {
            if record.new_value.as_deref() != Some(new_value.as_str()) {
                continue;
            }
        }
        if let Some(rule_version) = &filter.rule_version {
            if record.rule_version != *rule_version {
                continue;
            }
        }
        if let Some(review_status) = filter.review_status {
            if record.review_status != review_status {
                continue;
            }
        }
        events.push(record.clone());
    }
    // Exact per-kind counts.
    let mut counts = HistoryKindCounts::default();
    for event in &events {
        match event.kind {
            ChangeKind::Added => counts.added += 1,
            ChangeKind::Modified => counts.modified += 1,
            ChangeKind::Deleted => counts.deleted += 1,
            ChangeKind::Reintroduced => counts.reintroduced += 1,
        }
    }
    // Access separation counts.
    let mut missing_original_count = 0usize;
    let mut unauthorized_count = 0usize;
    for event in &events {
        match event.access {
            AccessOutcome::Authorized => {}
            AccessOutcome::MissingOriginal => missing_original_count += 1,
            AccessOutcome::Unauthorized => unauthorized_count += 1,
        }
    }
    HistoryQueryResult {
        events,
        counts,
        suppressed_duplicate_deliveries: suppressed,
        missing_original_count,
        unauthorized_count,
    }
}

impl TimeWindow {
    /// Build a half-open window `[start_inclusive_ms, end_exclusive_ms)`.
    #[must_use]
    pub fn half_open(start_inclusive_ms: i64, end_exclusive_ms: i64) -> Self {
        Self {
            start_inclusive_ms,
            end_exclusive_ms,
        }
    }

    /// Build the relative three-month window `[anchor - THREE_MONTH_SPAN_MS, anchor)`.
    ///
    /// The anchor is the exclusive end. [`THREE_MONTH_SPAN_MS`] approximates
    /// three 30-day months; callers needing calendar months compute the span
    /// themselves and use [`TimeWindow::half_open`].
    #[must_use]
    pub fn three_month_ending_at(anchor_ms: i64) -> Self {
        Self {
            start_inclusive_ms: anchor_ms.saturating_sub(THREE_MONTH_SPAN_MS),
            end_exclusive_ms: anchor_ms,
        }
    }

    /// Whether `timestamp_ms` falls in `[start_inclusive_ms, end_exclusive_ms)`.
    #[must_use]
    pub fn contains(&self, timestamp_ms: i64) -> bool {
        self.start_inclusive_ms <= timestamp_ms && timestamp_ms < self.end_exclusive_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(id: &str) -> ContentRevision {
        ContentRevision(format!("blake3:{id}"))
    }

    fn obs_with_parents(
        observation_id: &str,
        object_id: &str,
        path: &str,
        revision: &str,
        observed_at_ms: i64,
        parents: &[(&str, &str)],
    ) -> LineageObservation {
        LineageObservation {
            observation_id: observation_id.to_string(),
            object_id: object_id.to_string(),
            logical_path: path.to_string(),
            revision: rev(revision),
            observed_at_ms,
            explicit_parents: parents
                .iter()
                .map(|(object_id, revision)| ExplicitParentRef {
                    object_id: (*object_id).to_string(),
                    revision: rev(revision),
                })
                .collect(),
        }
    }

    /// Content reversion `A(rev1) -> B(rev2) -> A'(rev1)` must resolve a
    /// later explicit parent reference to the nearest preceding `A'`, not the
    /// earliest `A` and never to a future observation.
    #[test]
    fn explicit_parent_resolves_nearest_preceding_reversion_not_earliest() {
        let graph = build_lineage_graph(&[
            obs_with_parents("a1", "obj-a", "p/a.txt", "rev1", 1, &[]),
            obs_with_parents("b1", "obj-a", "p/b.txt", "rev2", 2, &[("obj-a", "rev1")]),
            obs_with_parents("a2", "obj-a", "p/a.txt", "rev1", 3, &[("obj-a", "rev2")]),
            obs_with_parents("c1", "obj-a", "p/c.txt", "rev1", 4, &[("obj-a", "rev1")]),
        ]);
        assert_eq!(graph.causal_parents("b1"), vec!["a1".to_string()]);
        assert_eq!(graph.causal_parents("a2"), vec!["b1".to_string()]);
        assert_eq!(
            graph.causal_parents("c1"),
            vec!["a2".to_string()],
            "C must bind to the nearest preceding A (t=3), not the earliest A (t=1)"
        );
        assert_eq!(
            graph.causal_ancestors("c1"),
            vec!["a2".to_string(), "b1".to_string(), "a1".to_string()]
        );
        // No edge ever points out of C toward a future node.
        assert!(graph.edges.iter().all(|edge| edge.source_node_id != "c1"));

        // A declared parent that only exists *later* in time is not linked
        // backwards (which would invert causality); it stays an explicit gap.
        let future_only = build_lineage_graph(&[
            obs_with_parents(
                "early",
                "obj-early",
                "p/e.txt",
                "e1",
                10,
                &[("obj-late", "late")],
            ),
            obs_with_parents("late", "obj-late", "p/l.txt", "late", 20, &[]),
        ]);
        assert!(future_only.causal_parents("early").is_empty());
        assert!(future_only
            .edges
            .iter()
            .all(|edge| edge.target_node_id != "early"));
        assert!(future_only.gaps.iter().any(|gap| matches!(
            gap,
            LineageGap::MissingIntermediateRevision { child_node_id, missing_object_id, .. }
                if child_node_id == "early" && missing_object_id == "obj-late"
        )));
    }

    /// `causal_ancestors` traverses strictly nearest-first breadth-first: all
    /// hop-1 parents precede every hop-2 ancestor and so on.
    #[test]
    fn causal_ancestors_traverses_strictly_breadth_first() {
        let graph = build_lineage_graph(&[
            obs_with_parents("s", "obj-s", "p/s.txt", "s1", 1, &[]),
            obs_with_parents("r", "obj-r", "p/r.txt", "r1", 2, &[("obj-s", "s1")]),
            obs_with_parents("q", "obj-q", "p/q.txt", "q1", 3, &[("obj-s", "s1")]),
            obs_with_parents("p2", "obj-p2", "p/p2.txt", "p2r", 4, &[("obj-r", "r1")]),
            obs_with_parents("p1", "obj-p1", "p/p1.txt", "p1r", 5, &[("obj-q", "q1")]),
            obs_with_parents(
                "leaf",
                "obj-leaf",
                "p/leaf.txt",
                "l1",
                6,
                &[("obj-p1", "p1r"), ("obj-p2", "p2r")],
            ),
        ]);
        assert_eq!(
            graph.causal_parents("leaf"),
            vec!["p1".to_string(), "p2".to_string()]
        );
        assert_eq!(
            graph.causal_ancestors("leaf"),
            vec![
                "p1".to_string(),
                "p2".to_string(),
                "q".to_string(),
                "r".to_string(),
                "s".to_string(),
            ],
            "hop-1 parents must precede hop-2 ancestors (BFS, not DFS)"
        );
    }
}
