use freedom_consensus::{block_hash, proposer_for_height_round};
use freedom_network::{
    build_swarm, decode_message, make_proposal, make_sync_request, make_timeout, make_validator_set_vote, publish,
    NetworkMessage, SyncResponse, SyncWireRequest, SyncWireResponse,
};
use freedom_primitives::{address_from_public_key, hash_bytes, CHAIN_ID, GENESIS_SUPPLY, Hash, NETWORK_NAME};
use freedom_runtime::{build_next_block, execute_block, initialize, initialize_with_genesis_commitment, Mempool, ValidatorProtocol};
use freedom_storage::ChainStore;
use freedom_types::{Genesis, GenesisCommitmentManifest, Validator};
use libp2p::{swarm::SwarmEvent, Multiaddr};
use libp2p::futures::StreamExt;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Instant;
use tokio::time::{interval, Duration};

const ROUND_TIMEOUT_SECS: u64 = 5;
const SYNC_INTERVAL_SECS: u64 = 10;
const DEFAULT_SNAPSHOT_INTERVAL: u64 = 1000;
const MAX_PENDING_SYNC_REQUESTS: usize = 2;
const MAX_PENDING_SNAPSHOT_REQUESTS: usize = 2;
/// At most two prepared sync responses (blocks or snapshots) may be queued globally.
const MAX_PENDING_SYNC_RESPONSES: usize = 2;
/// At most one prepared snapshot response may be queued globally.
const MAX_PENDING_SNAPSHOT_RESPONSES: usize = 1;
const MAX_PEER_SYNC_REQUESTS_PER_WINDOW: usize = 8;
const PEER_SYNC_REQUEST_WINDOW: Duration = Duration::from_secs(10);
const MAX_PEER_SNAPSHOT_REQUESTS_PER_WINDOW: usize = 1;
const PEER_SNAPSHOT_REQUEST_WINDOW: Duration = Duration::from_secs(30);

fn admit_peer_request(
    requests: &mut HashMap<libp2p::PeerId, VecDeque<Instant>>,
    peer: libp2p::PeerId,
    now: Instant,
    limit: usize,
    window: Duration,
) -> bool {
    let recent = requests.entry(peer).or_default();
    while recent.front()
        .map(|timestamp| now.duration_since(*timestamp) >= window)
        .unwrap_or(false)
    {
        recent.pop_front();
    }
    if recent.len() >= limit {
        return false;
    }
    recent.push_back(now);
    true
}

fn available_sync_request_slots(pending_count: usize) -> usize {
    MAX_PENDING_SYNC_REQUESTS.saturating_sub(pending_count)
}

fn snapshot_request_slot_available(pending_count: usize) -> bool {
    pending_count < MAX_PENDING_SNAPSHOT_REQUESTS
}

fn sync_response_slot_available(pending_count: usize) -> bool {
    pending_count < MAX_PENDING_SYNC_RESPONSES
}

fn snapshot_response_slot_available(pending_snapshot_count: usize) -> bool {
    pending_snapshot_count < MAX_PENDING_SNAPSHOT_RESPONSES
}

fn sync_response_byte_budget_available(pending_bytes: usize, next_response_bytes: usize) -> bool {
    pending_bytes
        .checked_add(next_response_bytes)
        .map(|total| total <= freedom_network::MAX_SYNC_RESPONSE_BYTES)
        .unwrap_or(false)
}

fn request_id(validator_id: Hash, from_height: u64) -> Hash {
    hash_bytes(&[
        b"FREEDOM-SYNC-V1".as_slice(),
        validator_id.as_slice(),
        from_height.to_le_bytes().as_slice(),
    ].concat())
}

/// Build a peer response's validator-set transition history from canonical
/// block headers and the snapshot's historical set entries. The snapshot is
/// only a source of candidate set data: every set is bound to the certificate
/// committed in its canonical transition block and re-verified by the receiver.
fn build_snapshot_validator_set_transitions(
    store: &ChainStore,
    snapshot: &freedom_storage::StateSnapshot,
    target_epoch: u64,
) -> Result<Vec<freedom_network::SnapshotValidatorSetTransition>, String> {
    if target_epoch > snapshot.state.epoch {
        return Err("target validator epoch exceeds snapshot state epoch".into());
    }
    if snapshot.height == 0 {
        return Err("genesis has no remote validator transition history".into());
    }

    let mut transitions = Vec::new();
    for height in 1..=snapshot.height {
        let block = store
            .get_block(height)
            .map_err(|e| format!("cannot read transition history block {height}: {e}"))?
            .ok_or_else(|| format!("transition history block {height} is missing"))?;
        let Some(certificate) = block.header.epoch_transition_certificate else {
            continue;
        };
        if certificate.to_epoch > target_epoch {
            continue;
        }
        let expected_to = certificate.from_epoch
            .checked_add(1)
            .ok_or_else(|| "transition epoch overflows".to_string())?;
        if certificate.to_epoch != expected_to {
            return Err(format!("non-consecutive transition certificate at block {height}"));
        }
        let new_validator_set = snapshot
            .state
            .validator_set_history_entries
            .get(&certificate.to_epoch)
            .cloned()
            .or_else(|| {
                (certificate.to_epoch == snapshot.state.epoch)
                    .then(|| snapshot.state.active_validator_set.clone())
            })
            .ok_or_else(|| format!("snapshot lacks validator set for epoch {}", certificate.to_epoch))?;
        if new_validator_set.is_empty()
            || freedom_consensus::validator_set_hash(&new_validator_set) != certificate.new_set_hash
        {
            return Err(format!("validator set does not match transition certificate for epoch {}", certificate.to_epoch));
        }
        transitions.push(freedom_network::SnapshotValidatorSetTransition {
            certificate,
            new_validator_set,
        });
        if transitions.len() > 4096 {
            return Err("validator-set transition history exceeds maximum count".into());
        }
    }
    Ok(transitions)
}

fn select_sync_peer(peers: &[libp2p::PeerId], cursor: &mut usize) -> Option<libp2p::PeerId> {
    if peers.is_empty() {
        *cursor = 0;
        return None;
    }
    *cursor %= peers.len();
    let peer = peers[*cursor];
    *cursor = (*cursor + 1) % peers.len();
    Some(peer)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SyncMisbehaviorEvidence {
    peer: libp2p::PeerId,
    from_height: u64,
    request_id: Hash,
    batch_fingerprint: Hash,
    reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SnapshotMisbehaviorEvidence {
    peer: libp2p::PeerId,
    height: u64,
    request_id: Hash,
    snapshot_fingerprint: Hash,
    reason: String,
}

const PEER_MISBEHAVIOR_THRESHOLD: u32 = 3;
const PEER_SCORE_COOLDOWN_ROUNDS: u64 = 3;
const PEER_SCORE_DECAY_INTERVAL: u64 = 10;
const PEER_EVIDENCE_LIMIT: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum PeerEvidenceKind {
    SyncConflict,
    SnapshotConflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum PeerEvidenceSeverity {
    Normal,
    Elevated,
    Critical,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PeerReputationEvidence {
    peer: libp2p::PeerId,
    height: u64,
    request_id: Hash,
    fingerprint: Hash,
    kind: PeerEvidenceKind,
    severity: PeerEvidenceSeverity,
    reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PeerReputation {
    score: u32,
    cooldown_until_height: u64,
    last_decay_height: u64,
    evidence: Vec<PeerReputationEvidence>,
    #[serde(default)]
    dedup_index: BTreeSet<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerReputationPolicy {
    misbehavior_threshold: u32,
    cooldown_rounds: u64,
    decay_interval: u64,
    evidence_limit: usize,
    sync_conflict_weight: u32,
    snapshot_conflict_weight: u32,
    normal_severity_multiplier: u32,
    elevated_severity_multiplier: u32,
    critical_severity_multiplier: u32,
}

const PEER_REPUTATION_POLICY: PeerReputationPolicy = PeerReputationPolicy {
    misbehavior_threshold: PEER_MISBEHAVIOR_THRESHOLD,
    cooldown_rounds: PEER_SCORE_COOLDOWN_ROUNDS,
    decay_interval: PEER_SCORE_DECAY_INTERVAL,
    evidence_limit: PEER_EVIDENCE_LIMIT,
    sync_conflict_weight: 1,
    snapshot_conflict_weight: 1,
    normal_severity_multiplier: 1,
    elevated_severity_multiplier: 2,
    critical_severity_multiplier: 3,
};

fn peer_evidence_weight(kind: &PeerEvidenceKind, severity: PeerEvidenceSeverity) -> u32 {
    let base = match kind {
        PeerEvidenceKind::SyncConflict => PEER_REPUTATION_POLICY.sync_conflict_weight,
        PeerEvidenceKind::SnapshotConflict => PEER_REPUTATION_POLICY.snapshot_conflict_weight,
    };
    let multiplier = match severity {
        PeerEvidenceSeverity::Normal => PEER_REPUTATION_POLICY.normal_severity_multiplier,
        PeerEvidenceSeverity::Elevated => PEER_REPUTATION_POLICY.elevated_severity_multiplier,
        PeerEvidenceSeverity::Critical => PEER_REPUTATION_POLICY.critical_severity_multiplier,
    };
    base.saturating_mul(multiplier)
}

fn peer_evidence_id(evidence: &PeerReputationEvidence) -> Hash {
    let bytes = serde_json::to_vec(&(
        b"freedom/peer-reputation/evidence/v1".as_slice(),
        evidence.peer,
        evidence.height,
        evidence.request_id,
        evidence.fingerprint,
        &evidence.kind,
    )).expect("peer reputation evidence serialization must succeed");
    hash_bytes(&bytes)
}

fn rebuild_peer_reputation_dedup_index(
    reputations: &mut BTreeMap<libp2p::PeerId, PeerReputation>,
) -> bool {
    let mut changed = false;
    for reputation in reputations.values_mut() {
        for evidence in &reputation.evidence {
            if reputation.dedup_index.insert(peer_evidence_id(evidence)) {
                changed = true;
            }
        }
    }
    changed
}

fn compact_peer_evidence(reputation: &mut PeerReputation) -> bool {
    if reputation.evidence.len() <= PEER_REPUTATION_POLICY.evidence_limit {
        return false;
    }
    let excess = reputation.evidence.len() - PEER_REPUTATION_POLICY.evidence_limit;
    reputation.evidence.drain(0..excess);
    true
}

fn classify_peer_evidence(
    reputation: &PeerReputation,
    kind: &PeerEvidenceKind,
    confirming_peers: usize,
) -> PeerEvidenceSeverity {
    let recent = reputation.evidence.iter().rev().take(PEER_REPUTATION_POLICY.evidence_limit);
    let mut same_kind_recent = 0usize;
    let mut recent_total = 0usize;
    for evidence in recent {
        recent_total += 1;
        if &evidence.kind == kind {
            same_kind_recent += 1;
        }
        if recent_total >= 3 {
            break;
        }
    }
    let repetition = same_kind_recent.saturating_add(1);
    let confirmation = confirming_peers.max(1);
    if confirmation >= 3 {
        return PeerEvidenceSeverity::Critical;
    }
    if confirmation == 2 {
        return PeerEvidenceSeverity::Elevated;
    }
    match repetition {
        1 | 2 => PeerEvidenceSeverity::Normal,
        3 => PeerEvidenceSeverity::Elevated,
        _ => PeerEvidenceSeverity::Critical,
    }
}

fn record_peer_evidence_with_confirmations(
    reputations: &mut BTreeMap<libp2p::PeerId, PeerReputation>,
    mut evidence: PeerReputationEvidence,
    confirming_peers: usize,
) {
    let peer = evidence.peer;
    let height = evidence.height;
    let entry = reputations.entry(peer).or_insert(PeerReputation {
        score: 0,
        cooldown_until_height: height,
        last_decay_height: height,
        evidence: Vec::new(),
        dedup_index: BTreeSet::new(),
    });
    let evidence_id = peer_evidence_id(&evidence);
    if !entry.dedup_index.insert(evidence_id) {
        return;
    }
    evidence.severity = classify_peer_evidence(entry, &evidence.kind, confirming_peers);
    entry.score = entry.score.saturating_add(peer_evidence_weight(
        &evidence.kind,
        evidence.severity,
    ));
    entry.last_decay_height = height;
    entry.evidence.push(evidence);
    compact_peer_evidence(entry);
    apply_peer_reputation_policy(entry, height);
}

fn record_peer_evidence(
    reputations: &mut BTreeMap<libp2p::PeerId, PeerReputation>,
    evidence: PeerReputationEvidence,
) {
    record_peer_evidence_with_confirmations(reputations, evidence, 1);
}
fn apply_peer_reputation_policy(reputation: &mut PeerReputation, current_height: u64) {
    if reputation.score >= PEER_REPUTATION_POLICY.misbehavior_threshold {
        reputation.cooldown_until_height = reputation.cooldown_until_height.max(
            current_height.saturating_add(PEER_REPUTATION_POLICY.cooldown_rounds)
        );
    }
}

fn peer_is_eligible(
    reputations: &BTreeMap<libp2p::PeerId, PeerReputation>,
    peer: libp2p::PeerId,
    current_height: u64,
) -> bool {
    reputations.get(&peer)
        .map(|reputation| {
            current_height >= reputation.cooldown_until_height
                && reputation.score < PEER_REPUTATION_POLICY.misbehavior_threshold
        })
        .unwrap_or(true)
}

fn decay_peer_reputation(
    reputations: &mut BTreeMap<libp2p::PeerId, PeerReputation>,
    current_height: u64,
) -> bool {
    let mut changed = false;
    for reputation in reputations.values_mut() {
        let elapsed = current_height.saturating_sub(reputation.last_decay_height);
        let steps = elapsed / PEER_REPUTATION_POLICY.decay_interval;
        if steps > 0 {
            let decay = steps.min(reputation.score as u64) as u32;
            if decay > 0 {
                reputation.score = reputation.score.saturating_sub(decay);
                changed = true;
            }
            reputation.last_decay_height = reputation.last_decay_height.saturating_add(
                steps.saturating_mul(PEER_SCORE_DECAY_INTERVAL)
            );
            compact_peer_evidence(reputation);
        }
    }
    changed
}

fn send_snapshot_request(
    swarm: &mut libp2p::Swarm<freedom_network::FreedomBehaviour>,
    peer: libp2p::PeerId,
    validator_id: Hash,
    height: u64,
) -> Result<(Hash, libp2p::request_response::OutboundRequestId), String> {
    let request_id = hash_bytes(&[
        b"FREEDOM-SNAPSHOT-V1".as_slice(),
        validator_id.as_slice(),
        height.to_le_bytes().as_slice(),
    ].concat());
    let request = freedom_network::SnapshotSyncRequest { request_id, height };
    freedom_network::validate_snapshot_request(&request)?;
    freedom_network::validate_sync_wire_request_size(&SyncWireRequest::Snapshot(request.clone()))?;
    let outbound_id = swarm.behaviour_mut().sync.send_request(
        &peer,
        SyncWireRequest::Snapshot(request),
    );
    println!("snapshot_request peer={} height={} request_id={} outbound_id={:?}", peer, height, hex::encode(request_id), outbound_id);
    Ok((request_id, outbound_id))
}

#[cfg(test)]
fn test_signing_key_for_owner(owner: freedom_primitives::Address) -> ed25519_dalek::SigningKey {
    (1u8..=3)
        .map(|i| ed25519_dalek::SigningKey::from_bytes(&[i; 32]))
        .find(|key| address_from_public_key(&key.verifying_key().to_bytes()) == owner)
        .expect("owner must correspond to a test validator signing key")
}

fn build_local_proposal(
    state: &freedom_state::ChainState,
    owner: freedom_primitives::Address,
    consensus_key: &ed25519_dalek::SigningKey,
    round: u64,
) -> Result<(freedom_types::BlockProposal, freedom_types::Block), Box<dyn std::error::Error + Send + Sync>> {
    let mempool = Mempool::new();
    let next_height = state.height
        .checked_add(1)
        .ok_or_else(|| "block height exceeds u64::MAX".to_string())?;
    let epoch = if state.epoch_length > 0 && next_height % state.epoch_length == 0 {
        state.epoch
            .checked_add(1)
            .ok_or_else(|| "epoch transition exceeds u64::MAX".to_string())?
    } else {
        state.epoch
    };
    let block = build_next_block(state, &mempool, owner, 1, epoch, round, 100)?;
    let proposal = make_proposal(state, block.clone(), round, consensus_key, None, Vec::new(), None)?;
    Ok((proposal, block))
}

fn send_sync_request(
    swarm: &mut libp2p::Swarm<freedom_network::FreedomBehaviour>,
    peer: libp2p::PeerId,
    validator_id: Hash,
    height: u64,
) -> Result<(Hash, libp2p::request_response::OutboundRequestId), String> {
    let from = height
        .checked_add(1)
        .ok_or_else(|| "sync start height exceeds u64::MAX".to_string())?;
    let to = from
        .checked_add(freedom_network::MAX_SYNC_BLOCKS.saturating_sub(1))
        .ok_or_else(|| "sync request end height exceeds u64::MAX".to_string())?;
    let id = request_id(validator_id, from);
    let request = freedom_network::SyncRequest {
        request_id: id,
        from_height: from,
        to_height: to,
    };
    freedom_network::validate_sync_request(&request)?;
    freedom_network::validate_sync_wire_request_size(&SyncWireRequest::Blocks(request.clone()))?;
    let outbound_id = swarm.behaviour_mut().sync.send_request(
        &peer,
        SyncWireRequest::Blocks(request),
    );
    println!("sync_request peer={} from={} request_id={} outbound_id={:?}", peer, from, hex::encode(id), outbound_id);
    Ok((id, outbound_id))
}

fn make_evidence_message(
    state: &freedom_state::ChainState,
    evidence: freedom_types::EquivocationEvidence,
    sender: Hash,
    key: &ed25519_dalek::SigningKey,
) -> Result<freedom_types::EvidenceMessage, String> {
    let validator = state.active_validator_set.get(&sender)
        .ok_or_else(|| "evidence sender is not active validator".to_string())?;
    if validator.consensus_key != key.verifying_key().to_bytes() {
        return Err("evidence sender key mismatch".into());
    }
    let mut msg = freedom_types::EvidenceMessage {
        evidence,
        sender,
        signature: Vec::new(),
    };
    msg.signature = freedom_crypto::sign(key, &msg.signing_bytes()).to_vec();
    Ok(msg)
}

#[cfg(test)]
mod m31_tests {
    #[test]
    fn per_peer_sync_request_rate_limit_expires_after_window() {
        let peer = libp2p::PeerId::random();
        let start = Instant::now();
        let mut requests = HashMap::<libp2p::PeerId, VecDeque<Instant>>::new();
        for offset in 0..MAX_PEER_SYNC_REQUESTS_PER_WINDOW {
            assert!(admit_peer_request(
                &mut requests,
                peer,
                start + Duration::from_millis(offset as u64),
                MAX_PEER_SYNC_REQUESTS_PER_WINDOW,
                PEER_SYNC_REQUEST_WINDOW,
            ));
        }
        assert!(!admit_peer_request(
            &mut requests,
            peer,
            start + Duration::from_secs(1),
            MAX_PEER_SYNC_REQUESTS_PER_WINDOW,
            PEER_SYNC_REQUEST_WINDOW,
        ));
        assert!(admit_peer_request(
            &mut requests,
            peer,
            start + PEER_SYNC_REQUEST_WINDOW + Duration::from_secs(1),
            MAX_PEER_SYNC_REQUESTS_PER_WINDOW,
            PEER_SYNC_REQUEST_WINDOW,
        ));
    }

    #[test]
    fn per_peer_snapshot_rate_limit_is_stricter_than_block_sync() {
        let peer = libp2p::PeerId::random();
        let start = Instant::now();
        let mut requests = HashMap::<libp2p::PeerId, VecDeque<Instant>>::new();
        assert!(admit_peer_request(
            &mut requests,
            peer,
            start,
            MAX_PEER_SNAPSHOT_REQUESTS_PER_WINDOW,
            PEER_SNAPSHOT_REQUEST_WINDOW,
        ));
        assert!(!admit_peer_request(
            &mut requests,
            peer,
            start + Duration::from_secs(1),
            MAX_PEER_SNAPSHOT_REQUESTS_PER_WINDOW,
            PEER_SNAPSHOT_REQUEST_WINDOW,
        ));
        assert!(admit_peer_request(
            &mut requests,
            peer,
            start + PEER_SNAPSHOT_REQUEST_WINDOW + Duration::from_secs(1),
            MAX_PEER_SNAPSHOT_REQUESTS_PER_WINDOW,
            PEER_SNAPSHOT_REQUEST_WINDOW,
        ));
    }

    #[test]
    fn sync_peer_selection_rotates_and_handles_empty() {
        let a = libp2p::PeerId::random();
        let b = libp2p::PeerId::random();
        let peers = vec![a, b];
        let mut cursor = 0;
        assert_eq!(select_sync_peer(&peers, &mut cursor), Some(a));
        assert_eq!(select_sync_peer(&peers, &mut cursor), Some(b));
        assert_eq!(select_sync_peer(&peers, &mut cursor), Some(a));
        assert_eq!(select_sync_peer(&[], &mut cursor), None);
        assert_eq!(cursor, 0);
    }

    #[test]
    fn sync_request_slots_enforce_global_pending_cap() {
        assert_eq!(available_sync_request_slots(0), MAX_PENDING_SYNC_REQUESTS);
        assert_eq!(available_sync_request_slots(1), 1);
        assert_eq!(available_sync_request_slots(MAX_PENDING_SYNC_REQUESTS), 0);
        assert_eq!(available_sync_request_slots(usize::MAX), 0);
    }

    #[test]
    fn snapshot_request_admission_enforces_pending_cap() {
        assert!(snapshot_request_slot_available(0));
        assert!(snapshot_request_slot_available(MAX_PENDING_SNAPSHOT_REQUESTS - 1));
        assert!(!snapshot_request_slot_available(MAX_PENDING_SNAPSHOT_REQUESTS));
        assert!(!snapshot_request_slot_available(usize::MAX));
    }


    use super::*;
    use freedom_primitives::hash_bytes;


    #[test]
    fn snapshot_misbehavior_evidence_carries_request_and_fingerprint() {
        let peer = libp2p::PeerId::random();
        let fingerprint = [7u8; 32];
        let evidence = SnapshotMisbehaviorEvidence {
            peer,
            height: 42,
            request_id: [9u8; 32],
            snapshot_fingerprint: fingerprint,
            reason: "snapshot commitment disagrees with another fully validated response".to_string(),
        };
        assert_eq!(evidence.peer, peer);
        assert_eq!(evidence.height, 42);
        assert_eq!(evidence.request_id, [9u8; 32]);
        assert_eq!(evidence.snapshot_fingerprint, fingerprint);
    }

    #[test]
    fn snapshot_commitment_fingerprint_changes_when_state_root_changes() {
        let base = hash_bytes(
            &[
                7u64.to_le_bytes().as_slice(),
                [1u8; 32].as_slice(),
                [2u8; 32].as_slice(),
                [3u8; 32].as_slice(),
                [4u8; 32].as_slice(),
                [0u8; 32].as_slice(),
            ].concat(),
        );
        let changed = hash_bytes(
            &[
                7u64.to_le_bytes().as_slice(),
                [1u8; 32].as_slice(),
                [9u8; 32].as_slice(),
                [3u8; 32].as_slice(),
                [4u8; 32].as_slice(),
                [0u8; 32].as_slice(),
            ].concat(),
        );
        assert_ne!(base, changed);
    }

    #[test]
    fn peer_reputation_dedup_keeps_distinct_fingerprints() {
        let peer = libp2p::PeerId::random();
        let base = |fingerprint| PeerReputationEvidence {
            peer,
            height: 10,
            request_id: [7u8; 32],
            fingerprint,
            kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "distinct".to_string(),
        };
        let mut reputations = BTreeMap::new();
        record_peer_evidence(&mut reputations, base([8u8; 32]));
        record_peer_evidence(&mut reputations, base([9u8; 32]));
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(reputation.score, 2);
        assert_eq!(reputation.evidence.len(), 2);
    }

    #[test]
    fn peer_reputation_legacy_state_rebuilds_dedup_index() {
        let peer = libp2p::PeerId::random();
        let evidence = PeerReputationEvidence {
            peer,
            height: 7,
            request_id: [3u8; 32],
            fingerprint: [4u8; 32],
            kind: PeerEvidenceKind::SnapshotConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "legacy".to_string(),
        };
        let mut reputation = PeerReputation {
            score: 1,
            cooldown_until_height: 10,
            last_decay_height: 7,
            evidence: vec![evidence.clone()],
            dedup_index: BTreeSet::new(),
        };
        let mut legacy = serde_json::to_value(&reputation).unwrap();
        legacy.as_object_mut().unwrap().remove("dedup_index");
        let decoded: PeerReputation = serde_json::from_value(legacy).unwrap();
        assert!(decoded.dedup_index.is_empty());

        let mut reputations = BTreeMap::new();
        reputations.insert(peer, decoded);
        assert!(rebuild_peer_reputation_dedup_index(&mut reputations));
        assert_eq!(
            reputations.get(&peer).unwrap().dedup_index.len(),
            1
        );

        record_peer_evidence(&mut reputations, evidence);
        assert_eq!(reputations.get(&peer).unwrap().score, 1);
        assert_eq!(reputations.get(&peer).unwrap().evidence.len(), 1);
    }

    #[test]
    fn peer_reputation_dedup_survives_evidence_compaction() {
        let peer = libp2p::PeerId::random();
        let make_evidence = |height| PeerReputationEvidence {
            peer,
            height,
            request_id: [height as u8; 32],
            fingerprint: [9u8; 32],
            kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "compaction".to_string(),
        };
        let mut reputations = BTreeMap::new();
        for height in 1..=(PEER_EVIDENCE_LIMIT as u64 + 5) {
            record_peer_evidence(&mut reputations, make_evidence(height));
        }
        let before = reputations.get(&peer).unwrap().score;
        assert_eq!(reputations.get(&peer).unwrap().evidence.len(), PEER_EVIDENCE_LIMIT);
        record_peer_evidence(&mut reputations, make_evidence(1));
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(reputation.score, before);
        assert_eq!(reputation.evidence.len(), PEER_EVIDENCE_LIMIT);
        assert_eq!(reputation.dedup_index.len(), PEER_EVIDENCE_LIMIT + 5);
    }

    #[test]
    fn peer_reputation_evidence_is_idempotent() {
        let peer = libp2p::PeerId::random();
        let evidence = PeerReputationEvidence {
            peer,
            height: 10,
            request_id: [7u8; 32],
            fingerprint: [8u8; 32],
            kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "duplicate".to_string(),
        };
        let mut reputations = BTreeMap::new();
        record_peer_evidence_with_confirmations(&mut reputations, evidence.clone(), 1);
        record_peer_evidence_with_confirmations(&mut reputations, evidence, 3);
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(reputation.score, PEER_REPUTATION_POLICY.normal_severity_multiplier);
        assert_eq!(reputation.evidence.len(), 1);
    }

    #[test]
    fn peer_reputation_recording_uses_confirmation_count() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        record_peer_evidence_with_confirmations(&mut reputations, PeerReputationEvidence {
            peer,
            height: 10,
            request_id: [1u8; 32],
            fingerprint: [2u8; 32],
            kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "confirmed".to_string(),
        }, 2);
        assert_eq!(
            reputations.get(&peer).unwrap().evidence[0].severity,
            PeerEvidenceSeverity::Elevated
        );
        assert_eq!(
            reputations.get(&peer).unwrap().score,
            PEER_REPUTATION_POLICY.elevated_severity_multiplier
        );
    }

    #[test]
    fn peer_reputation_confirmation_escalates_severity() {
        let reputation = PeerReputation {
            score: 0,
            cooldown_until_height: 0,
            last_decay_height: 0,
            evidence: Vec::new(),
            dedup_index: BTreeSet::new(),
        };
        assert_eq!(
            classify_peer_evidence(&reputation, &PeerEvidenceKind::SyncConflict, 1),
            PeerEvidenceSeverity::Normal
        );
        assert_eq!(
            classify_peer_evidence(&reputation, &PeerEvidenceKind::SyncConflict, 2),
            PeerEvidenceSeverity::Elevated
        );
        assert_eq!(
            classify_peer_evidence(&reputation, &PeerEvidenceKind::SyncConflict, 3),
            PeerEvidenceSeverity::Critical
        );
    }

    #[test]
    fn peer_reputation_severity_scales_policy_weight() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        for height in 10..=13 {
            record_peer_evidence(&mut reputations, PeerReputationEvidence {
                peer,
                height,
                request_id: [height as u8; 32],
                fingerprint: [5u8; 32],
                kind: PeerEvidenceKind::SyncConflict,
                severity: PeerEvidenceSeverity::Normal,
                reason: "severity".to_string(),
            });
        }
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(
            reputation.evidence.iter().map(|e| e.severity).collect::<Vec<_>>(),
            vec![
                PeerEvidenceSeverity::Normal,
                PeerEvidenceSeverity::Normal,
                PeerEvidenceSeverity::Elevated,
                PeerEvidenceSeverity::Critical,
            ]
        );
        assert_eq!(
            reputation.score,
            PEER_REPUTATION_POLICY.normal_severity_multiplier
                + PEER_REPUTATION_POLICY.normal_severity_multiplier
                + PEER_REPUTATION_POLICY.elevated_severity_multiplier
                + PEER_REPUTATION_POLICY.critical_severity_multiplier
        );
    }

    #[test]
    fn peer_reputation_evidence_kinds_use_policy_weights() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        record_peer_evidence(&mut reputations, PeerReputationEvidence {
            peer,
            height: 10,
            request_id: [1u8; 32],
            fingerprint: [2u8; 32],
            kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "sync".to_string(),
        });
        record_peer_evidence(&mut reputations, PeerReputationEvidence {
            peer,
            height: 11,
            request_id: [3u8; 32],
            fingerprint: [4u8; 32],
            kind: PeerEvidenceKind::SnapshotConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "snapshot".to_string(),
        });
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(
            reputation.score,
            PEER_REPUTATION_POLICY.sync_conflict_weight
                + PEER_REPUTATION_POLICY.snapshot_conflict_weight
        );
        assert_eq!(reputation.evidence.len(), 2);
    }

    #[test]
    fn peer_reputation_policy_preserves_thresholds() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        for height in 1..=PEER_REPUTATION_POLICY.misbehavior_threshold as u64 {
            record_peer_evidence(&mut reputations, PeerReputationEvidence {
                peer,
                height,
                request_id: [height as u8; 32],
                fingerprint: [3u8; 32],
                kind: PeerEvidenceKind::SnapshotConflict,
            severity: PeerEvidenceSeverity::Normal,
                reason: "test".to_string(),
            });
        }
        let reputation = reputations.get(&peer).unwrap();
        assert!(reputation.score >= PEER_REPUTATION_POLICY.misbehavior_threshold);
        assert_eq!(reputation.cooldown_until_height, 6);
        assert!(!peer_is_eligible(&reputations, peer, 5));
        assert!(!peer_is_eligible(&reputations, peer, 6));
        assert!(decay_peer_reputation(&mut reputations, 30));
        assert!(peer_is_eligible(&reputations, peer, 30));
    }

    #[test]
    fn peer_reputation_evidence_is_bounded() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        for height in 0..(PEER_EVIDENCE_LIMIT as u64 + 5) {
            record_peer_evidence(&mut reputations, PeerReputationEvidence {
                peer,
                height,
                request_id: [height as u8; 32],
                fingerprint: [2u8; 32],
                kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
                reason: "test".to_string(),
            });
        }
        let reputation = reputations.get(&peer).unwrap();
        assert!(reputation.score >= PEER_EVIDENCE_LIMIT as u32 + 5);
        assert_eq!(reputation.evidence.len(), PEER_EVIDENCE_LIMIT);
        assert_eq!(reputation.evidence.first().unwrap().height, 5);
        assert_eq!(reputation.evidence.last().unwrap().height, PEER_EVIDENCE_LIMIT as u64 + 4);
    }

    #[test]
    fn peer_reputation_decays_without_rewriting_cooldown() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        for i in 0..3 {
            record_peer_evidence(&mut reputations, PeerReputationEvidence {
                peer,
                height: 10,
                request_id: [(i + 1) as u8; 32],
                fingerprint: [2u8; 32],
                kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
                reason: "test".to_string(),
            });
        }
        assert!(!peer_is_eligible(&reputations, peer, 10));
        assert!(decay_peer_reputation(&mut reputations, 20));
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(reputation.score, 3);
        assert!(!peer_is_eligible(&reputations, peer, 10));
        assert!(decay_peer_reputation(&mut reputations, 30));
        assert_eq!(reputations.get(&peer).unwrap().score, 2);
        assert!(peer_is_eligible(&reputations, peer, 30));
        assert_eq!(reputations.get(&peer).unwrap().cooldown_until_height, 13);
    }

    #[test]
    fn peer_reputation_accepts_multiple_evidence_kinds() {
        let peer = libp2p::PeerId::random();
        let mut reputations = BTreeMap::new();
        for kind in [PeerEvidenceKind::SyncConflict, PeerEvidenceKind::SnapshotConflict] {
            record_peer_evidence(&mut reputations, PeerReputationEvidence {
                peer,
                height: 20,
                request_id: [1u8; 32],
                fingerprint: [2u8; 32],
                kind,
            severity: PeerEvidenceSeverity::Normal,
                reason: "test".to_string(),
            });
        }
        let reputation = reputations.get(&peer).unwrap();
        assert_eq!(reputation.score, 2);
        assert_eq!(reputation.evidence.len(), 2);
        assert!(peer_is_eligible(&reputations, peer, 20));
    }

    #[test]
    fn peer_sync_score_enters_and_exits_cooldown() {
        let peer = libp2p::PeerId::random();
        let mut scores = BTreeMap::new();
        record_peer_evidence(&mut scores, PeerReputationEvidence {
            peer,
            height: 10,
            request_id: [0u8; 32],
            fingerprint: [0u8; 32],
            kind: PeerEvidenceKind::SyncConflict,
            severity: PeerEvidenceSeverity::Normal,
            reason: "test".to_string(),
        });
        assert!(peer_is_eligible(&scores, peer, 10));
        for i in 0..2 {
            record_peer_evidence(&mut scores, PeerReputationEvidence {
                peer,
                height: 10,
                request_id: [(i + 1) as u8; 32],
                fingerprint: [(i + 1) as u8; 32],
                kind: PeerEvidenceKind::SnapshotConflict,
            severity: PeerEvidenceSeverity::Normal,
                reason: "test".to_string(),
            });
        }
        assert!(!peer_is_eligible(&scores, peer, 10));
        assert!(!peer_is_eligible(&scores, peer, 13));
        assert!(decay_peer_reputation(&mut scores, 30));
        assert!(peer_is_eligible(&scores, peer, 30));
    }

    #[test]
    fn sync_misbehavior_evidence_carries_request_and_fingerprint() {
        let peer = libp2p::PeerId::random();
        let fingerprint = hash_bytes(b"offending-batch");
        let evidence = SyncMisbehaviorEvidence {
            peer,
            from_height: 12,
            request_id: [7; 32],
            batch_fingerprint: fingerprint,
            reason: "test".to_string(),
        };
        assert_eq!(evidence.from_height, 12);
        assert_eq!(evidence.request_id, [7; 32]);
        assert_eq!(evidence.batch_fingerprint, fingerprint);
        assert_eq!(evidence.peer, peer);
    }

    #[test]
    fn sync_conflict_is_detected_by_batch_fingerprint() {
        let a = vec![1u8, 2, 3];
        let b = vec![1u8, 2, 4];
        let ha = hash_bytes(&a);
        let hb = hash_bytes(&b);
        assert_ne!(ha, hb);
    }

    #[test]
    fn recovered_state_builds_the_next_contiguous_proposal() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let state = initialize(&genesis).unwrap();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (proposal, block) = build_local_proposal(&state, owner, &key, 0).unwrap();

        assert_eq!(proposal.height, state.height + 1);
        assert_eq!(proposal.block_hash, block_hash(&block));
        assert_eq!(block.header.previous_hash, state.last_block_hash);
        assert_eq!(block.header.proposer, owner);
        assert_eq!(proposer_for_height_round(&state, block.header.height, 0), Some(owner));
    }

    #[test]
    fn replay_is_atomic_when_later_block_is_invalid() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let mut state = initialize(&genesis).unwrap();
        let before = state.clone();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, first) = build_local_proposal(&state, owner, &key, 0).unwrap();

        let mut after_first = state.clone();
        execute_block(&mut after_first, &first).unwrap();
        let next_owner = proposer_for_height_round(&after_first, after_first.height + 1, 0).unwrap();
        let next_key = test_signing_key_for_owner(next_owner);
        let (_, mut second) = build_local_proposal(&after_first, next_owner, &next_key, 0).unwrap();
        second.header.previous_hash = [9u8; 32];

        let err = replay_persisted_blocks(&mut state, &[first, second]).unwrap_err();

        assert!(err.contains("previous hash mismatch"), "unexpected previous hash error: {err}");
        assert_eq!(format!("{:?}", state), format!("{:?}", before));
    }

    #[test]
    fn replay_rejects_previous_hash_corruption_without_mutating_state() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let mut state = initialize(&genesis).unwrap();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, mut block) = build_local_proposal(&state, owner, &key, 0).unwrap();
        block.header.previous_hash = [9u8; 32];
        let before = state.clone();

        let err = replay_persisted_blocks(&mut state, &[block]).unwrap_err();

        assert!(err.contains("previous hash mismatch"));
        assert_eq!(format!("{:?}", state), format!("{:?}", before));
    }

    #[test]
    fn replay_rejects_proposer_corruption_before_execution() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let mut state = initialize(&genesis).unwrap();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, mut block) = build_local_proposal(&state, owner, &key, 0).unwrap();
        block.header.proposer = [8u8; 32];
        let before = state.clone();

        let err = replay_persisted_blocks(&mut state, &[block]).unwrap_err();

        assert!(err.contains("proposer mismatch"), "unexpected proposer error: {err}");
        assert_eq!(format!("{:?}", state), format!("{:?}", before));
    }

    #[test]
    fn replay_rejects_height_gap_before_execution() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let mut state = initialize(&genesis).unwrap();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, mut block) = build_local_proposal(&state, owner, &key, 0).unwrap();
        block.header.height = 2;
        let before = state.clone();

        let err = replay_persisted_blocks(&mut state, &[block]).unwrap_err();

        assert!(err.contains("height gap"), "unexpected height gap error: {err}");
        assert_eq!(format!("{:?}", state), format!("{:?}", before));
    }
}

fn validate_snapshot_state_transition(
    local_state: &freedom_state::ChainState,
    checkpoint: &freedom_types::Block,
    supplied_snapshot_state: &freedom_state::ChainState,
) -> Result<(), String> {
    let expected_height = local_state
        .height
        .checked_add(1)
        .ok_or_else(|| "local state height exceeds u64::MAX".to_string())?;
    if checkpoint.header.height != expected_height {
        return Err("checkpoint is not the next local height".into());
    }
    if checkpoint.header.previous_hash != local_state.last_block_hash {
        return Err("checkpoint parent does not match local state".into());
    }
    let expected_proposer = proposer_for_height_round(
        local_state,
        checkpoint.header.height,
        checkpoint.header.round,
    )
    .ok_or_else(|| "no proposer for checkpoint height/round".to_string())?;
    if checkpoint.header.proposer != expected_proposer {
        return Err("checkpoint proposer does not match local validator schedule".into());
    }

    let mut executed_state = local_state.clone();
    let committed = execute_block(&mut executed_state, checkpoint)
        .map_err(|e| format!("checkpoint execution rejected: {e}"))?;
    if block_hash(&committed) != block_hash(checkpoint) {
        return Err("executed checkpoint hash differs from supplied checkpoint".into());
    }
    if format!("{:?}", executed_state) != format!("{:?}", supplied_snapshot_state) {
        return Err("supplied snapshot state differs from locally executed checkpoint state".into());
    }
    executed_state
        .validate_finality_state_integrity()
        .map_err(|e| format!("executed checkpoint finality state invalid: {e:?}"))?;
    Ok(())
}

fn validate_genesis_snapshot_against_pinned_state(
    snapshot: &freedom_storage::StateSnapshot,
    pinned_genesis_state: &freedom_state::ChainState,
) -> Result<(), String> {
    if snapshot.height != 0 || snapshot.state.height != 0 {
        return Err("genesis snapshot height mismatch".into());
    }
    if snapshot.block_hash != [0; 32] || snapshot.state.last_block_hash != [0; 32] {
        return Err("genesis snapshot hash linkage mismatch".into());
    }
    let pinned_root = pinned_genesis_state.state_root();
    if snapshot.state_root != pinned_root || snapshot.state.state_root() != pinned_root {
        return Err("stored genesis snapshot does not match the pinned genesis manifest".into());
    }
    Ok(())
}

/// Select a Genesis checkpoint only when it matches the independently pinned
/// manifest state. Otherwise return the freshly initialized trusted state and
/// the rejection reason so startup can reseed the checkpoint before replay.
fn restore_genesis_checkpoint(
    snapshot: &freedom_storage::StateSnapshot,
    pinned_genesis_state: &freedom_state::ChainState,
) -> (freedom_state::ChainState, Option<String>) {
    match validate_genesis_snapshot_against_pinned_state(snapshot, pinned_genesis_state) {
        Ok(()) => (snapshot.state.clone(), None),
        Err(reason) => (pinned_genesis_state.clone(), Some(reason)),
    }
}

fn replay_persisted_blocks(
    state: &mut freedom_state::ChainState,
    blocks: &[freedom_types::Block],
) -> Result<(), String> {
    // Replay against a working copy so a later invalid block cannot leave the
    // caller with a partially advanced state.
    state.validate_finality_state_integrity()
        .map_err(|e| format!("stored state finality integrity failure before replay: {e:?}"))?;
    let mut working = state.clone();
    for block in blocks {
        let expected_height = working
            .height
            .checked_add(1)
            .ok_or_else(|| "stored chain height exceeds u64::MAX".to_string())?;
        if block.header.height != expected_height {
            return Err(format!("stored chain height gap at {}", block.header.height));
        }
        if block.header.previous_hash != working.last_block_hash {
            return Err(format!("stored chain previous hash mismatch at {}", block.header.height));
        }
        let expected = proposer_for_height_round(&working, block.header.height, block.header.round)
            .ok_or_else(|| "no proposer for stored block".to_string())?;
        if expected != block.header.proposer {
            return Err(format!("stored block proposer mismatch at {}", block.header.height));
        }
        let committed = execute_block(&mut working, block)
            .map_err(|e| format!("stored block execution rejected at {}: {e}", block.header.height))?;
        if block_hash(&committed) != block_hash(block) {
            return Err(format!("stored block hash mismatch at {}", block.header.height));
        }
        working.validate_finality_state_integrity()
            .map_err(|e| format!("stored state finality integrity failure at {}: {e:?}", block.header.height))?;
    }
    *state = working;
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisManifestFile {
    chain_id: u32,
    network_id: u32,
    initial_supply: u128,
    validators: Vec<Validator>,
    registry_policy: GenesisRegistryPolicyFile,
    registry_activation_height: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisRegistryPolicyFile {
    policy_id: String,
    threshold: u16,
    members: Vec<GenesisRegistryMemberFile>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GenesisRegistryMemberFile {
    signer_id: String,
    public_key: String,
}

fn decode_fixed_hex_32(value: &str, field: &str) -> Result<[u8; 32], String> {
    let decoded = hex::decode(value.trim())
        .map_err(|_| format!("{field} must be 64 hexadecimal characters"))?;
    decoded.try_into()
        .map_err(|_| format!("{field} must decode to exactly 32 bytes"))
}

fn parse_genesis_manifest(bytes: &[u8]) -> Result<GenesisCommitmentManifest, String> {
    let file: GenesisManifestFile = serde_json::from_slice(bytes)
        .map_err(|e| format!("invalid genesis manifest JSON: {e}"))?;
    let policy_id = decode_fixed_hex_32(&file.registry_policy.policy_id, "registry_policy.policy_id")?;
    let mut members = BTreeMap::new();
    for member in file.registry_policy.members {
        let signer_id = decode_fixed_hex_32(&member.signer_id, "registry member signer_id")?;
        let public_key = decode_fixed_hex_32(&member.public_key, "registry member public_key")?;
        if hash_bytes(&public_key) != signer_id {
            return Err("registry member signer_id does not match its public key".into());
        }
        if members.insert(signer_id, public_key).is_some() {
            return Err("genesis manifest contains a duplicate registry signer".into());
        }
    }
    let manifest = GenesisCommitmentManifest {
        chain_id: file.chain_id,
        network_id: file.network_id,
        initial_supply: file.initial_supply,
        validators: file.validators,
        registry_policy: freedom_types::RegistryAuthorizationPolicy {
            policy_id,
            threshold: file.registry_policy.threshold,
            members,
        },
        registry_activation_height: file.registry_activation_height,
    };
    manifest.validate()?;
    Ok(manifest)
}

fn required_bootstrap_env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("required bootstrap setting {name} is missing"))
}

fn decode_commitment_hex(value: &str) -> Result<Hash, String> {
    decode_fixed_hex_32(value, "NETWORK_321MORE_GENESIS_COMMITMENT")
}

fn parse_validator_key_material(material: &[u8]) -> Result<[u8; 32], String> {
    if material.len() == 32 {
        return Ok(material.try_into().expect("length checked"));
    }
    let encoded = std::str::from_utf8(material)
        .map_err(|_| "validator key file must contain 32 raw bytes or 64 hex characters".to_string())?
        .trim();
    decode_fixed_hex_32(encoded, "validator key file")
}

fn load_validator_signing_key(path: &str) -> Result<ed25519_dalek::SigningKey, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat validator key file: {e}"))?;
    if !metadata.is_file() {
        return Err("validator key path must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("validator key file permissions must be 0600 or stricter".into());
        }
    }
    let material = std::fs::read(path)
        .map_err(|e| format!("cannot read validator key file: {e}"))?;
    let key_bytes = parse_validator_key_material(&material)?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&key_bytes))
}

fn validate_genesis_config_file(path: &str) -> Result<(), String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("cannot read genesis manifest {path}: {e}"))?;
    let manifest = parse_genesis_manifest(&bytes)?;
    let commitment = manifest.commitment_hash()?;
    let genesis = Genesis {
        chain_id: manifest.chain_id,
        initial_supply: manifest.initial_supply,
        validators: manifest.validators.clone(),
    };

    // This initializes an in-memory state only. It does not open storage,
    // create keys, bind a database, start networking, or enter consensus.
    let state = initialize_with_genesis_commitment(&genesis, &manifest, &commitment)
        .map_err(|e| format!("genesis runtime validation failed: {e}"))?;
    if state.height != 0 || state.registry_network_id != manifest.network_id {
        return Err("initialized genesis state does not match manifest metadata".into());
    }

    println!("Genesis configuration: VALID");
    println!("Chain ID: {}", manifest.chain_id);
    println!("Network ID: {}", manifest.network_id);
    println!("Initial supply: {}", manifest.initial_supply);
    println!("Validators: {}", manifest.validators.len());
    println!(
        "Registry authorization: {}/{} signatures",
        manifest.registry_policy.threshold,
        manifest.registry_policy.members.len()
    );
    println!("Registry activation height: {}", manifest.registry_activation_height);
    println!("Genesis state root: {}", hex::encode(state.state_root()));
    println!("Genesis commitment: {}", hex::encode(commitment));
    println!();
    println!("IMPORTANT: pin this commitment through an independent trusted release/configuration channel.");
    println!("Do not treat this locally calculated value as proof that the manifest is authentic.");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("genesis-validate") {
        if args.len() != 2 {
            return Err("usage: freedom-node genesis-validate <genesis-manifest.json>".into());
        }
        validate_genesis_config_file(&args[1]).map_err(std::io::Error::other)?;
        return Ok(());
    }
    // Consensus parameters and validator membership come only from a strict
    // manifest whose hash is checked against a separately supplied trust anchor.
    let manifest_path = required_bootstrap_env("NETWORK_321MORE_GENESIS_MANIFEST")?;
    let manifest_bytes = std::fs::read(&manifest_path)
        .map_err(|e| format!("cannot read genesis manifest: {e}"))?;
    let manifest = parse_genesis_manifest(&manifest_bytes)?;

    let trusted_commitment = decode_commitment_hex(
        &required_bootstrap_env("NETWORK_321MORE_GENESIS_COMMITMENT")?
    )?;
    let genesis_commitment = manifest.verify_pinned(&trusted_commitment)?;
    let genesis = Genesis {
        chain_id: manifest.chain_id,
        initial_supply: manifest.initial_supply,
        validators: manifest.validators.clone(),
    };
    let mut state = initialize_with_genesis_commitment(&genesis, &manifest, &trusted_commitment)?;

    let validator_key_path = required_bootstrap_env("NETWORK_321MORE_VALIDATOR_KEY_FILE")?;
    let consensus_key = load_validator_signing_key(&validator_key_path)?;
    let consensus_public_key = consensus_key.verifying_key().to_bytes();
    let validator_index = manifest.validators.iter()
        .position(|validator| validator.consensus_key == consensus_public_key)
        .ok_or("validator key is not a member of the pinned genesis validator set")?;
    let validator_id = hash_bytes(&consensus_public_key);
    let owner = state.validators.get(&validator_id)
        .filter(|validator| validator.consensus_key == consensus_public_key)
        .ok_or("validator key does not match the initialized validator record")?
        .owner;
    let mut protocol = ValidatorProtocol::new(validator_id, consensus_key.clone());
    let mut blocks: BTreeMap<Hash, freedom_types::Block> = BTreeMap::new();

    let db_path = std::env::var("NETWORK_321MORE_DB_PATH").or_else(|_| std::env::var("FREEDOM_DB_PATH")).unwrap_or_else(|_| "./data/321more".to_string());
    // Recovery is a hard startup gate: do not construct the network swarm or
    // enter consensus until persisted blocks have replayed and all tip anchors validate.
    let store = ChainStore::open(&db_path)?;
    store.bind_genesis_commitment(genesis_commitment)?;
    let stored_height = store.latest_height()?;
    store.validate_tip_metadata()
        .map_err(|e| format!("stored tip metadata is inconsistent: {e}"))?;
    // Validate the complete persisted parent-link chain even when the newest
    // snapshot is exactly at the tip and no block replay would otherwise run.
    store.validate_chain_through(stored_height)
        .map_err(|e| format!("stored canonical block chain is inconsistent: {e}"))?;
    let snapshot_interval = std::env::var("NETWORK_321MORE_SNAPSHOT_INTERVAL").or_else(|_| std::env::var("FREEDOM_SNAPSHOT_INTERVAL")).ok()
        .and_then(|v| v.parse::<u64>().ok()).filter(|v| *v > 0)
        .unwrap_or(DEFAULT_SNAPSHOT_INTERVAL);
    // Never select a checkpoint above the durable canonical tip: stale/orphaned snapshots
    // must be ignored so startup can replay from the newest usable checkpoint.
    let replay_from = if let Some(snapshot) = store.latest_snapshot_at_or_below(stored_height)? {
        if snapshot.height > stored_height {
            return Err(format!(
                "snapshot height {} is ahead of stored chain height {}",
                snapshot.height, stored_height
            ).into());
        }
        if snapshot.height == 0 {
            // A self-consistent but non-pinned Genesis snapshot is not a trust
            // anchor. Restore from the manifest, reseed, and replay from height 1.
            let (restored, rejection) = restore_genesis_checkpoint(&snapshot, &state);
            state = restored;
            if let Some(reason) = rejection {
                eprintln!("SNAPSHOT_REJECTED genesis checkpoint; rebuilding from pinned manifest: {reason}");
                store.save_snapshot(&state, [0; 32])?;
            }
            1
        } else {
            let checkpoint = store.get_block(snapshot.height)?.ok_or("snapshot checkpoint block missing")?;
            if block_hash(&checkpoint) != snapshot.block_hash || checkpoint.header.state_root != snapshot.state_root {
                return Err(format!("snapshot checkpoint mismatch at {}", snapshot.height).into());
            }
            state = snapshot.state;
            if state.last_block_hash != snapshot.block_hash || state.height != snapshot.height {
                return Err(format!("snapshot state linkage mismatch at {}", snapshot.height).into());
            }
            snapshot.height
                .checked_add(1)
                .ok_or_else(|| "snapshot height exceeds u64::MAX".to_string())?
        }
    } else {
        store.save_snapshot(&state, [0;32])?;
        1
    };
    if stored_height >= replay_from {
        let replay_blocks = store.range(replay_from, stored_height)?;
        replay_persisted_blocks(&mut state, &replay_blocks).map_err(std::io::Error::other)?;
    }

    // Validate the reconstructed state against all three persisted tip anchors:
    // metadata height/hash, the canonical tip block, and the executed state root.
    if state.height != stored_height {
        return Err(format!(
            "restored state height mismatch: state={}, stored={}",
            state.height, stored_height
        ).into());
    }
    if state.last_block_hash != store.latest_hash()? {
        return Err("stored latest hash metadata mismatch".into());
    }
    state.validate_finality_state_integrity()
        .map_err(|e| format!("restored state finality integrity failure: {e:?}"))?;
    if stored_height > 0 {
        let tip = store.get_block(stored_height)?
            .ok_or_else(|| format!("stored tip block {} is missing", stored_height))?;
        if block_hash(&tip) != state.last_block_hash {
            return Err("restored state does not match canonical tip block hash".into());
        }
        if tip.header.state_root != state.state_root() {
            return Err("restored state root does not match canonical tip block".into());
        }
    }
    println!("restored height={} hash={}", state.height, hex::encode(state.last_block_hash));

    let mut swarm = build_swarm().map_err(std::io::Error::other)?;
    swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse::<Multiaddr>()?)?;

    if let Ok(peers) = std::env::var("NETWORK_321MORE_PEERS").or_else(|_| std::env::var("FREEDOM_PEERS")) {
        for raw in peers.split(',').filter(|s| !s.trim().is_empty()) {
            swarm.dial(raw.trim().parse::<Multiaddr>()?)?;
        }
    }

    println!("{NETWORK_NAME} validator={validator_index}");
    println!("peer_id={}", swarm.local_peer_id());
    println!("validators={}", state.validators.len());
    println!("height={}", state.height);
    println!("db={}", db_path);

    let mut round = 0u64;
    let mut timeout_round_sent = None::<u64>;
    let mut timer = interval(Duration::from_secs(ROUND_TIMEOUT_SECS));
    let mut sync_timer = interval(Duration::from_secs(SYNC_INTERVAL_SECS));
    let mut pending_sync = Vec::<(libp2p::PeerId, libp2p::request_response::OutboundRequestId, Hash, u64)>::new();
    let mut peer_sync_request_times = HashMap::<libp2p::PeerId, VecDeque<Instant>>::new();
    let mut peer_snapshot_request_times = HashMap::<libp2p::PeerId, VecDeque<Instant>>::new();
    // Track all large sync responses until libp2p reports completion/failure.
    // The tuple stores peer, inbound request id, and whether it is a snapshot response.
    // (peer, inbound request id, is snapshot, encoded response bytes)
    let mut pending_sync_responses = Vec::new();
    let mut pending_sync_response_bytes = 0usize;
    let mut sync_candidates = BTreeMap::<Hash, (u64, SyncResponse)>::new();
    let mut sync_required = 1usize;
    let mut sync_round_peers = BTreeMap::<libp2p::PeerId, u64>::new();
    let mut sync_conflicts = BTreeMap::<libp2p::PeerId, u64>::new();
    let mut sync_misbehavior = Vec::<SyncMisbehaviorEvidence>::new();
    let mut peer_reputations = store
        .load_peer_reputation::<BTreeMap<libp2p::PeerId, PeerReputation>>()
        .unwrap_or_default();
    if rebuild_peer_reputation_dedup_index(&mut peer_reputations) {
        store.save_peer_reputation(&peer_reputations)?;
    }
    let mut snapshot_misbehavior = Vec::<SnapshotMisbehaviorEvidence>::new();
    let mut pending_snapshot = Vec::<(libp2p::PeerId, libp2p::request_response::OutboundRequestId, Hash, u64)>::new();
    let mut snapshot_candidates = BTreeMap::<Hash, (u64, freedom_network::SnapshotSyncResponse)>::new();
    let mut snapshot_required = 1usize;
    let mut connected_peers = Vec::<libp2p::PeerId>::new();
    let mut sync_peer_cursor = 0usize;
    let mut valset_votes: BTreeMap<Hash, freedom_types::ValidatorSetVote> = BTreeMap::new();
    let mut valset_certificate_broadcasted: Option<Hash> = None;

    let next_height = state.height
        .checked_add(1)
        .ok_or_else(|| "block height exceeds u64::MAX".to_string())?;
    if proposer_for_height_round(&state, next_height, round) == Some(owner) {
        let (proposal, block) = build_local_proposal(&state, owner, &consensus_key, round)?;
        blocks.insert(proposal.block_hash, block);
        println!("proposing height={} round={} hash={}", next_height, round, hex::encode(proposal.block_hash));
        publish(&mut swarm, &NetworkMessage::Proposal(proposal))?;
    }

    loop {
        let next_height = state.height
            .checked_add(1)
            .ok_or_else(|| "block height exceeds u64::MAX".to_string())?;
        tokio::select! {
            _ = timer.tick() => {
                if state.epoch_length > 0 && (next_height) % state.epoch_length == 0 {
                    let new_set_hash = freedom_consensus::validator_set_hash(&state.pending_validator_set);
                    if let Ok(vote) = make_validator_set_vote(&state, validator_id, state.epoch.checked_add(1).ok_or_else(|| "epoch transition exceeds u64::MAX".to_string())?, new_set_hash, &consensus_key) {
                        valset_votes.insert(vote.validator_id, vote.clone());
                        publish(&mut swarm, &NetworkMessage::ValidatorSetVote(vote))?;
                    }
                }
                if timeout_round_sent != Some(round) {
                    let timeout = make_timeout(&state, next_height, round, validator_id, &consensus_key)?;
                    publish(&mut swarm, &NetworkMessage::Timeout(timeout))?;
                    timeout_round_sent = Some(round);
                    println!("timeout height={} round={}", next_height, round);
                }
            }
            _ = sync_timer.tick() => {
                if decay_peer_reputation(&mut peer_reputations, state.height) {
                    store.save_peer_reputation(&peer_reputations)?;
                }
                if !connected_peers.is_empty() && pending_sync.is_empty() {
                    let from_height = next_height;
                    let peer_count = connected_peers.len().min(available_sync_request_slots(pending_sync.len()));
                    sync_required = peer_count.max(1);
                    sync_candidates.clear();
                    sync_round_peers.clear();
                    sync_conflicts.clear();
                    let mut selected = 0usize;
                    let max_attempts = connected_peers.len();
                    while selected < peer_count && selected < max_attempts {
                        let peer = match select_sync_peer(&connected_peers, &mut sync_peer_cursor) {
                            Some(peer) => peer,
                            None => break,
                        };
                        if !peer_is_eligible(&peer_reputations, peer, state.height) {
                            continue;
                        }
                        let (sync_id, sync_outbound_id) = match send_sync_request(&mut swarm, peer, validator_id, state.height) {
                            Ok(value) => value,
                            Err(e) => {
                                eprintln!("sync request rejected: {e}");
                                continue;
                            }
                        };
                        pending_sync.push((peer, sync_outbound_id, sync_id, from_height));
                        sync_round_peers.insert(peer, from_height);
                        selected += 1;
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => println!("listening={address}"),
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        println!("peer_connected={peer_id}");
                        let _ = swarm.behaviour_mut().kademlia.bootstrap();
                        if !connected_peers.contains(&peer_id) {
                            connected_peers.push(peer_id);
                        }
                        if !connected_peers.is_empty() {
                            sync_peer_cursor %= connected_peers.len();
                        }
                        if pending_sync.is_empty() {
                            sync_required = 1;
                            let (sync_id, sync_outbound_id) = match send_sync_request(&mut swarm, peer_id, validator_id, state.height) {
                                Ok(value) => value,
                                Err(e) => {
                                    eprintln!("sync request rejected: {e}");
                                    continue;
                                }
                            };
                            pending_sync.push((peer_id, sync_outbound_id, sync_id, next_height));
                            sync_round_peers.insert(peer_id, next_height);
                        }
                        if !pending_snapshot.iter().any(|(pending_peer, ..)| *pending_peer == peer_id)
                            && snapshot_request_slot_available(pending_snapshot.len())
                            && peer_is_eligible(&peer_reputations, peer_id, state.height)
                        {
                            if pending_snapshot.is_empty() {
                                snapshot_candidates.clear();
                            }
                            let (snapshot_request_id, snapshot_outbound_id) = send_snapshot_request(&mut swarm, peer_id, validator_id, u64::MAX)?;
                            pending_snapshot.push((peer_id, snapshot_outbound_id, snapshot_request_id, u64::MAX));
                            snapshot_required = pending_snapshot.len().max(1);
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        pending_sync_responses.retain(|(pending_peer, _, _, _)| *pending_peer != peer_id);
                        pending_sync_response_bytes = pending_sync_responses.iter()
                            .map(|(_, _, _, bytes)| *bytes)
                            .sum();
                        connected_peers.retain(|p| *p != peer_id);
                        if !connected_peers.is_empty() {
                            sync_peer_cursor %= connected_peers.len();
                        } else {
                            sync_peer_cursor = 0;
                        }
                        pending_sync.retain(|(pending_peer, ..)| *pending_peer != peer_id);
                        peer_sync_request_times.remove(&peer_id);
                        peer_snapshot_request_times.remove(&peer_id);
                        if pending_sync.is_empty() {
                            sync_candidates.clear();
                            sync_round_peers.clear();
                            sync_conflicts.clear();
                            sync_misbehavior.clear();
                            sync_required = 1;
                        }
                        pending_snapshot.retain(|(pending_peer, ..)| *pending_peer != peer_id);
                        if pending_snapshot.is_empty() {
                            snapshot_candidates.clear();
                            snapshot_required = 1;
                        }
                        println!("peer_disconnected={peer_id}");
                    },
                    SwarmEvent::Behaviour(freedom_network::FreedomEvent::Identify(libp2p::identify::Event::Received { peer_id, info, .. })) => {
                        for addr in info.listen_addrs {
                            let _ = swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                        }
                        let _ = swarm.behaviour_mut().kademlia.bootstrap();
                    }
                    SwarmEvent::Behaviour(freedom_network::FreedomEvent::Sync(event)) => {
                        // Release the global snapshot-response slot only for the exact
                        // inbound request that finished or failed, not for block responses.
                        if let libp2p::request_response::Event::ResponseSent { peer, request_id, .. } = &event {
                            pending_sync_responses.retain(|(pending_peer, pending_id, _, _)| pending_peer != peer || pending_id != request_id);
                            pending_sync_response_bytes = pending_sync_responses.iter()
                                .map(|(_, _, _, bytes)| *bytes)
                                .sum();
                        } else if let libp2p::request_response::Event::InboundFailure { peer, request_id, .. } = &event {
                            pending_sync_responses.retain(|(pending_peer, pending_id, _, _)| pending_peer != peer || pending_id != request_id);
                            pending_sync_response_bytes = pending_sync_responses.iter()
                                .map(|(_, _, _, bytes)| *bytes)
                                .sum();
                        }
                        if let libp2p::request_response::Event::Message { peer, message, .. } = event {
                            match message {
                                libp2p::request_response::Message::Request { request_id, request, channel } => {
                                    match request {
                                        SyncWireRequest::Blocks(req) => {
                                            if !sync_response_slot_available(pending_sync_responses.len()) {
                                                eprintln!("SYNC_RESPONSE_BUSY peer={} pending={}", peer, pending_sync_responses.len());
                                                continue;
                                            }
                                            if !admit_peer_request(
                                                &mut peer_sync_request_times,
                                                peer,
                                                Instant::now(),
                                                MAX_PEER_SYNC_REQUESTS_PER_WINDOW,
                                                PEER_SYNC_REQUEST_WINDOW,
                                            ) {
                                                eprintln!("SYNC_REQUEST_RATE_LIMITED peer={} kind=blocks", peer);
                                                continue;
                                            }
                                            let latest = state.height;
                                            if freedom_network::validate_sync_request(&req).is_err() {
                                                continue;
                                            }
                                            let to = req.to_height.min(latest);
                                            if req.from_height <= to {
                                                if let Ok(blocks) = store.range(req.from_height, to) {
                                                    let response = SyncWireResponse::Blocks(SyncResponse { request_id: req.request_id, from_height: req.from_height, blocks });
                                                    let response_bytes = match freedom_network::sync_wire_response_encoded_size(&response) {
                                                        Ok(bytes) => bytes,
                                                        Err(reason) => {
                                                            eprintln!("SYNC_RESPONSE_REJECTED from={} reason={}", req.from_height, reason);
                                                            continue;
                                                        }
                                                    };
                                                    if !sync_response_byte_budget_available(pending_sync_response_bytes, response_bytes) {
                                                        eprintln!("SYNC_RESPONSE_BUDGET_EXCEEDED peer={} pending_bytes={} response_bytes={}", peer, pending_sync_response_bytes, response_bytes);
                                                        continue;
                                                    }
                                                    match swarm.behaviour_mut().sync.send_response(channel, response) {
                                                        Ok(()) => {
                                                            pending_sync_response_bytes += response_bytes;
                                                            pending_sync_responses.push((peer, request_id, false, response_bytes));
                                                        }
                                                        Err(_) => eprintln!("SYNC_RESPONSE_SEND_FAILED peer={} from={}", peer, req.from_height),
                                                    }
                                                }
                                            }
                                        }
                                        SyncWireRequest::Snapshot(req) => {
                                            let pending_snapshot_count = pending_sync_responses.iter()
                                                .filter(|(_, _, is_snapshot, _)| *is_snapshot)
                                                .count();
                                            if !sync_response_slot_available(pending_sync_responses.len())
                                                || !snapshot_response_slot_available(pending_snapshot_count)
                                            {
                                                eprintln!("SNAPSHOT_RESPONSE_BUSY peer={} pending_total={} pending_snapshots={}", peer, pending_sync_responses.len(), pending_snapshot_count);
                                                continue;
                                            }
                                            if !admit_peer_request(
                                                &mut peer_snapshot_request_times,
                                                peer,
                                                Instant::now(),
                                                MAX_PEER_SNAPSHOT_REQUESTS_PER_WINDOW,
                                                PEER_SNAPSHOT_REQUEST_WINDOW,
                                            ) {
                                                eprintln!("SYNC_REQUEST_RATE_LIMITED peer={} kind=snapshot", peer);
                                                continue;
                                            }
                                            if freedom_network::validate_snapshot_request(&req).is_err() { eprintln!("SNAPSHOT_REQUEST_REJECTED height={}", req.height); continue; }
                                            if let Ok(Some(snapshot)) = store.latest_snapshot_at_or_below(req.height) {
                                                // A valid checkpoint is not enough if an ancestor has
                                                // been corrupted after startup. Only serve snapshots
                                                // whose entire canonical prefix still links to genesis.
                                                if store.validate_chain_through(snapshot.height).is_err() {
                                                    eprintln!("SNAPSHOT_SERVE_REJECTED chain_prefix_invalid height={}", snapshot.height);
                                                    continue;
                                                }
                                                if let (Some(certificate), Ok(Some(checkpoint))) = (snapshot.certificate.clone(), store.get_block(snapshot.height)) {
                                                    let finality_set_epoch = checkpoint.header.epoch_transition_certificate
                                                        .as_ref()
                                                        .map(|cert| cert.from_epoch)
                                                        .unwrap_or(checkpoint.header.epoch);
                                                    let validator_set_transitions = match build_snapshot_validator_set_transitions(
                                                        &store,
                                                        &snapshot,
                                                        finality_set_epoch,
                                                    ) {
                                                        Ok(history) => history,
                                                        Err(reason) => {
                                                            eprintln!("SNAPSHOT_SERVE_REJECTED validator_history_invalid height={} reason={}", snapshot.height, reason);
                                                            continue;
                                                        }
                                                    };
                                                    if let Ok(state_json) = freedom_network::serialize_bounded_snapshot_state(
                                                        &snapshot.state,
                                                        freedom_network::MAX_SNAPSHOT_STATE_BYTES,
                                                    ) {
                                                        let response = SyncWireResponse::Snapshot(freedom_network::SnapshotSyncResponse {
                                                            request_id: req.request_id,
                                                            height: snapshot.height,
                                                            block_hash: snapshot.block_hash,
                                                            state_root: snapshot.state_root,
                                                            checkpoint,
                                                            certificate,
                                                            finality_validator_set: snapshot.finality_validator_set.clone(),
                                                            epoch_transition_certificate: snapshot.epoch_transition_certificate.clone(),
                                                            validator_set_transitions,
                                                            chain_id: freedom_primitives::CHAIN_ID as u64,
                                                            state_json,
                                                        });
                                                        if let SyncWireResponse::Snapshot(ref snapshot_response) = response {
                                                            if freedom_network::validate_snapshot_response(snapshot_response).is_err() {
                                                                eprintln!("SNAPSHOT_RESPONSE_REJECTED height={}", snapshot_response.height);
                                                                continue;
                                                            }
                                                        }
                                                        let response_bytes = match freedom_network::sync_wire_response_encoded_size(&response) {
                                                            Ok(bytes) => bytes,
                                                            Err(reason) => {
                                                                eprintln!("SNAPSHOT_RESPONSE_REJECTED height={} reason={}", snapshot.height, reason);
                                                                continue;
                                                            }
                                                        };
                                                        if !sync_response_byte_budget_available(pending_sync_response_bytes, response_bytes) {
                                                            eprintln!("SNAPSHOT_RESPONSE_BUDGET_EXCEEDED peer={} pending_bytes={} response_bytes={}", peer, pending_sync_response_bytes, response_bytes);
                                                            continue;
                                                        }
                                                        match swarm.behaviour_mut().sync.send_response(channel, response) {
                                                            Ok(()) => {
                                                                pending_sync_response_bytes += response_bytes;
                                                                pending_sync_responses.push((peer, request_id, true, response_bytes));
                                                            }
                                                            Err(_) => eprintln!("SNAPSHOT_RESPONSE_SEND_FAILED peer={} height={}", peer, snapshot.height),
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                libp2p::request_response::Message::Response { request_id: outbound_id, response } => {
                                    match response {
                                        SyncWireResponse::Blocks(response) => {
                                            let pending_index = pending_sync.iter().position(|(expected_peer, expected_outbound_id, expected_request_id, expected_from)| {
                                                *expected_peer == peer
                                                    && *expected_outbound_id == outbound_id
                                                    && *expected_request_id == response.request_id
                                                    && *expected_from == response.from_height
                                            });
                                            if pending_index.is_none() || freedom_network::validate_sync_response(&response).is_err() {
                                                continue;
                                            }
                                            pending_sync.remove(pending_index.unwrap());

                                            let fingerprint = hash_bytes(&serde_json::to_vec(&response.blocks)?);
                                            if sync_required > 1 && !sync_candidates.is_empty() && !sync_candidates.contains_key(&fingerprint) {
                                                sync_conflicts.insert(peer, response.from_height);
                                                let evidence = PeerReputationEvidence {
                                                    peer,
                                                    height: response.from_height,
                                                    request_id: response.request_id,
                                                    fingerprint,
                                                    kind: PeerEvidenceKind::SyncConflict,
                                                    severity: PeerEvidenceSeverity::Normal,
                                                    reason: "batch disagrees with another valid sync response".to_string(),
                                                };
                                                sync_misbehavior.push(SyncMisbehaviorEvidence {
                                                    peer: evidence.peer,
                                                    from_height: evidence.height,
                                                    request_id: evidence.request_id,
                                                    batch_fingerprint: evidence.fingerprint,
                                                    reason: evidence.reason.clone(),
                                                });
                                                let confirming_peers = sync_candidates
                                                    .values()
                                                    .map(|(count, _)| *count as usize)
                                                    .max()
                                                    .unwrap_or(1);
                                                record_peer_evidence_with_confirmations(
                                                    &mut peer_reputations,
                                                    evidence,
                                                    confirming_peers,
                                                );
                                                store.save_peer_reputation(&peer_reputations)?;
                                                eprintln!(
                                                    "SYNC_CONFLICT peer={} from={} fingerprint={} score={:?} existing_candidates={}",
                                                    peer,
                                                    response.from_height,
                                                    hex::encode(fingerprint),
                                                    peer_reputations.get(&peer).map(|r| r.score),
                                                    sync_candidates.len()
                                                );
                                            }
                                            let entry = sync_candidates.entry(fingerprint).or_insert((0, response.clone()));
                                            entry.0 += 1;
                                            let required = sync_required;
                                            if entry.0 < required as u64 {
                                                continue;
                                            }

                                            if let Err(e) = state.validate_finality_state_integrity() {
                                                eprintln!("sync rejected: current state finality integrity failure: {e:?}");
                                                continue;
                                            }
                                            let mut working_state = state.clone();
                                            let mut accepted_blocks = Vec::new();
                                            let mut batch_valid = true;
                                            for block in entry.1.blocks.clone() {
                                                let expected_height = match working_state.height.checked_add(1) {
                                                    Some(height) => height,
                                                    None => {
                                                        eprintln!("sync block rejected: state height exceeds u64::MAX");
                                                        batch_valid = false;
                                                        break;
                                                    }
                                                };
                                                if block.header.height != expected_height {
                                                    eprintln!("sync block rejected: expected height {}, got {}", expected_height, block.header.height);
                                                    batch_valid = false;
                                                    break;
                                                }
                                                if block.header.previous_hash != working_state.last_block_hash {
                                                    eprintln!("sync block rejected at {}: previous hash mismatch", block.header.height);
                                                    batch_valid = false;
                                                    break;
                                                }
                                                let expected = match proposer_for_height_round(&working_state, block.header.height, block.header.round) {
                                                    Some(v) => v,
                                                    None => {
                                                        eprintln!("sync block rejected at {}: no proposer", block.header.height);
                                                        batch_valid = false;
                                                        break;
                                                    }
                                                };
                                                if expected != block.header.proposer {
                                                    eprintln!("sync block rejected at {}: proposer mismatch", block.header.height);
                                                    batch_valid = false;
                                                    break;
                                                }
                                                if let Err(e) = freedom_network::validate_block_transition(&working_state, &block) {
                                                    eprintln!("sync block rejected at {}: {e}", block.header.height);
                                                    batch_valid = false;
                                                    break;
                                                }
                                                let committed = match execute_block(&mut working_state, &block) {
                                                    Ok(b) => b,
                                                    Err(e) => {
                                                        eprintln!("sync execution rejected at {}: {e}", block.header.height);
                                                        batch_valid = false;
                                                        break;
                                                    }
                                                };
                                                if block_hash(&committed) != block_hash(&block) {
                                                    eprintln!("sync block rejected at {}: committed block hash mismatch", block.header.height);
                                                    batch_valid = false;
                                                    break;
                                                }
                                                if let Err(e) = working_state.validate_finality_state_integrity() {
                                                    eprintln!("sync block rejected at {}: finality integrity failure: {e:?}", block.header.height);
                                                    batch_valid = false;
                                                    break;
                                                }
                                                accepted_blocks.push(committed);
                                            }
                                            if !batch_valid || accepted_blocks.len() != entry.1.blocks.len() {
                                                eprintln!("sync batch rejected atomically: accepted {} of {} blocks", accepted_blocks.len(), entry.1.blocks.len());
                                                continue;
                                            }
                                            let accepted = accepted_blocks.len();
                                            if accepted > 0 {
                                                if let Err(e) = store.put_blocks_atomic(&accepted_blocks) {
                                                    eprintln!("sync persistence error: {e}");
                                                    continue;
                                                }
                                                state = working_state;
                                                println!("SYNCED blocks={} height={}", accepted, state.height);
                                                pending_sync.clear();
                                                sync_candidates.clear();
                                                sync_round_peers.clear();
                                                sync_conflicts.clear();
                                                sync_misbehavior.clear();
                                                sync_required = 1;
                                                round=0;
                                                timeout_round_sent=None;
                                                if proposer_for_height_round(&state, next_height, round) == Some(owner) {
                                                    let (next_proposal, next_block) = build_local_proposal(&state, owner, &consensus_key, round)?;
                                                    blocks.insert(next_proposal.block_hash, next_block);
                                                    println!("proposing height={} round={} hash={}", next_height, round, hex::encode(next_proposal.block_hash));
                                                    publish(&mut swarm, &NetworkMessage::Proposal(next_proposal))?;
                                                }
                                            }
                                        }
                                        SyncWireResponse::Snapshot(response) => {
                                            let snapshot_pending_index = pending_snapshot.iter().position(|(expected_peer, expected_outbound_id, expected_request_id, target_height)| {
                                                *expected_peer == peer
                                                    && *expected_outbound_id == outbound_id
                                                    && *expected_request_id == response.request_id
                                                    && response.height <= *target_height
                                            });
                                            if snapshot_pending_index.is_none() {
                                                eprintln!("SNAPSHOT_REJECTED unsolicited, stale, wrong-peer, or wrong-request response at {}", response.height);
                                                continue;
                                            }
                                            pending_snapshot.remove(snapshot_pending_index.unwrap());
                                            if response.height <= state.height || freedom_network::validate_snapshot_response(&response).is_err() { continue; }
                                            if response.chain_id != freedom_primitives::CHAIN_ID as u64 {
                                                eprintln!("SNAPSHOT_REJECTED chain id mismatch");
                                                continue;
                                            }
                                            if response.height == 0 {
                                                eprintln!("SNAPSHOT_REJECTED genesis is not a remote finalized checkpoint");
                                                continue;
                                            }

                                            if response.block_hash != freedom_consensus::block_hash(&response.checkpoint)
                                                || response.checkpoint.header.height != response.height
                                                || response.checkpoint.header.state_root != response.state_root
                                                || response.certificate.block_hash != response.block_hash
                                                || response.certificate.height != response.height
                                                || response.certificate.round != response.checkpoint.header.round {
                                                eprintln!("SNAPSHOT_REJECTED checkpoint commitment mismatch at {}", response.height);
                                                continue;
                                            }
                                            let snapshot_state: freedom_state::ChainState = match freedom_network::deserialize_bounded_snapshot_state(
                                                &response.state_json,
                                                freedom_network::MAX_SNAPSHOT_STATE_BYTES,
                                            ) {
                                                Ok(s) => s,
                                                Err(e) => { eprintln!("SNAPSHOT_REJECTED invalid state encoding: {e}"); continue; }
                                            };
                                            if let Err(e) = snapshot_state.validate_finality_state_integrity() {
                                                eprintln!("SNAPSHOT_REJECTED persisted finality state integrity failure: {e:?}");
                                                continue;
                                            }

                                            // Authenticate every intervening validator-set transition from
                                            // locally trusted state. The peer-supplied snapshot is never its own
                                            // trust anchor. Missing history is a hard rejection, not a fast-sync shortcut.
                                            let finality_set_epoch = if let Some(cert) = &response.checkpoint.header.epoch_transition_certificate {
                                                cert.from_epoch
                                            } else {
                                                response.checkpoint.header.epoch
                                            };
                                            // Peers may send the complete history from genesis. Ignore only
                                            // the prefix before our trusted epoch; the verifier anchors the
                                            // first remaining certificate to our local active set and rejects gaps.
                                            let trusted_history_suffix = response
                                                .validator_set_transitions
                                                .iter()
                                                .filter(|transition| transition.certificate.from_epoch >= state.epoch)
                                                .cloned()
                                                .collect::<Vec<_>>();
                                            if let Err(reason) = freedom_network::validate_snapshot_validator_set_history(
                                                &state,
                                                &trusted_history_suffix,
                                                finality_set_epoch,
                                                &response.finality_validator_set,
                                            ) {
                                                eprintln!("SNAPSHOT_REJECTED untrusted validator-set history: {reason}");
                                                continue;
                                            }
                                            let trusted_local_set_hash =
                                                freedom_consensus::validator_set_hash(&state.active_validator_set);
                                            if response.validator_set_transitions.is_empty()
                                                && finality_set_epoch == state.epoch
                                                && freedom_consensus::validator_set_hash(&response.finality_validator_set) != trusted_local_set_hash {
                                                eprintln!("SNAPSHOT_REJECTED finality set is not anchored to local trusted set");
                                                continue;
                                            }

                                            let expected_finality_set_hash = if let Some(cert) = &response.checkpoint.header.epoch_transition_certificate {
                                                cert.previous_set_hash
                                            } else {
                                                freedom_consensus::validator_set_hash(&snapshot_state.active_validator_set)
                                            };
                                            if freedom_consensus::validator_set_hash(&response.finality_validator_set) != expected_finality_set_hash {
                                                eprintln!("SNAPSHOT_REJECTED finality validator set hash mismatch");
                                                continue;
                                            }
                                            if let Err(e) = freedom_consensus::validate_finality_certificate_for_set(
                                                &response.finality_validator_set,
                                                &response.checkpoint,
                                                &response.certificate,
                                            ) {
                                                eprintln!("SNAPSHOT_REJECTED invalid checkpoint finality certificate: {e}");
                                                continue;
                                            }
                                            if response.certificate.block_hash != response.block_hash
                                                || response.certificate.height != response.height
                                                || response.certificate.round != response.checkpoint.header.round {
                                                eprintln!("SNAPSHOT_REJECTED finality certificate checkpoint mismatch");
                                                continue;
                                            }
                                            if response.certificate.height != snapshot_state.height {
                                                eprintln!("SNAPSHOT_REJECTED finality certificate height does not match snapshot");
                                                continue;
                                            }
                                            if let Some(cert) = &response.epoch_transition_certificate {
                                                if freedom_consensus::validator_set_hash(&response.finality_validator_set) != cert.previous_set_hash {
                                                    eprintln!("SNAPSHOT_REJECTED finality set is not the transition previous set");
                                                    continue;
                                                }
                                                if cert.to_epoch != snapshot_state.epoch
                                                    || cert.new_set_hash != freedom_consensus::validator_set_hash(&snapshot_state.active_validator_set)
                                                    || snapshot_state.validator_set_certificate.as_ref().map(|c| c.hash()) != Some(cert.hash())
                                                    || response.checkpoint.header.epoch != cert.to_epoch
                                                    || response.checkpoint.header.epoch_transition_certificate.as_ref().map(|c| c.hash()) != Some(cert.hash()) {
                                                    eprintln!("SNAPSHOT_REJECTED invalid epoch transition certificate");
                                                    continue;
                                                }
                                            }

                                            if snapshot_state.height != response.height
                                                || snapshot_state.last_block_hash != response.block_hash
                                                || snapshot_state.state_root() != response.state_root {
                                                eprintln!("SNAPSHOT_REJECTED state commitment mismatch at {}", response.height);
                                                continue;
                                            }

                                            // The current storage model only supports appending a checkpoint
                                            // to the verified local tip. A higher snapshot without an ancestry
                                            // proof must not be treated as permission to skip canonical history.
                                            if let Err(reason) = freedom_network::validate_snapshot_extension(
                                                state.height,
                                                state.last_block_hash,
                                                &response.checkpoint,
                                            ) {
                                                eprintln!(
                                                    "SNAPSHOT_REJECTED unsafe checkpoint extension local_height={} remote_height={} reason={}",
                                                    state.height, response.height, reason
                                                );
                                                continue;
                                            }

                                            // A matching state root is not enough: a remote peer controls the
                                            // supplied state JSON. Execute the checkpoint from our trusted local
                                            // state and require an exact state match before accepting its snapshot.
                                            if let Err(reason) = validate_snapshot_state_transition(
                                                &state,
                                                &response.checkpoint,
                                                &snapshot_state,
                                            ) {
                                                eprintln!(
                                                    "SNAPSHOT_REJECTED local execution/state mismatch height={} reason={}",
                                                    response.height, reason
                                                );
                                                continue;
                                            }

                                            let snapshot_fingerprint = hash_bytes(
                                                &[
                                                    response.height.to_le_bytes().as_slice(),
                                                    response.block_hash.as_slice(),
                                                    response.state_root.as_slice(),
                                                    &hash_bytes(&serde_json::to_vec(&response.certificate)?),
                                                    &hash_bytes(&serde_json::to_vec(&response.validator_set_transitions)?),
                                                    &freedom_consensus::validator_set_hash(&response.finality_validator_set),
                                                    &response.epoch_transition_certificate.as_ref().map(|c| c.hash()).unwrap_or([0; 32]),
                                                ].concat(),
                                            );
                                            let snapshot_conflict = snapshot_required > 1
                                                && snapshot_candidates
                                                    .keys()
                                                    .any(|candidate| *candidate != snapshot_fingerprint);
                                            // End the mutable map-entry borrow before reading the
                                            // candidate map for conflict and quorum statistics.
                                            let (snapshot_entry_count, verified_snapshot) = {
                                                let snapshot_entry = snapshot_candidates
                                                    .entry(snapshot_fingerprint)
                                                    .or_insert((0, response.clone()));
                                                snapshot_entry.0 += 1;
                                                (snapshot_entry.0, snapshot_entry.1.clone())
                                            };
                                            let snapshot_candidate_count = snapshot_candidates.len();
                                            let confirming_peers = snapshot_candidates
                                                .values()
                                                .map(|(count, _)| *count as usize)
                                                .max()
                                                .unwrap_or(1);
                                            if snapshot_conflict {
                                                let evidence = PeerReputationEvidence {
                                                    peer,
                                                    height: response.height,
                                                    request_id: response.request_id,
                                                    fingerprint: snapshot_fingerprint,
                                                    kind: PeerEvidenceKind::SnapshotConflict,
                                                    severity: PeerEvidenceSeverity::Normal,
                                                    reason: "snapshot commitment disagrees with another fully validated response".to_string(),
                                                };
                                                snapshot_misbehavior.push(SnapshotMisbehaviorEvidence {
                                                    peer: evidence.peer,
                                                    height: evidence.height,
                                                    request_id: evidence.request_id,
                                                    snapshot_fingerprint: evidence.fingerprint,
                                                    reason: evidence.reason.clone(),
                                                });
                                                record_peer_evidence_with_confirmations(
                                                    &mut peer_reputations,
                                                    evidence,
                                                    confirming_peers,
                                                );
                                                store.save_peer_reputation(&peer_reputations)?;
                                                eprintln!(
                                                    "SNAPSHOT_CONFLICT peer={} height={} fingerprint={} score={:?} candidates={}",
                                                    peer,
                                                    response.height,
                                                    hex::encode(snapshot_fingerprint),
                                                    peer_reputations.get(&peer).map(|r| r.score),
                                                    snapshot_candidate_count
                                                );
                                            }
                                            if snapshot_entry_count < snapshot_required as u64 {
                                                continue;
                                            }

                                            // Do not activate a remote checkpoint against a stale
                                            // in-memory view of the durable local chain.
                                            let durable_height = match store.latest_height() {
                                                Ok(height) => height,
                                                Err(e) => {
                                                    eprintln!("snapshot activation storage read error: {e}");
                                                    continue;
                                                }
                                            };
                                            if durable_height != state.height {
                                                eprintln!(
                                                    "SNAPSHOT_REJECTED local state/storage height mismatch state={} storage={}",
                                                    state.height, durable_height
                                                );
                                                continue;
                                            }
                                            if let Err(e) = store.put_block_and_snapshot(
                                                &verified_snapshot.checkpoint,
                                                &snapshot_state,
                                                verified_snapshot.certificate.clone(),
                                                verified_snapshot.finality_validator_set.clone(),
                                            ) {
                                                eprintln!("snapshot activation persistence error: {e}");
                                                continue;
                                            }
                                            state = snapshot_state;
                                            let next_height = state
                                                .height
                                                .checked_add(1)
                                                .ok_or_else(|| "block height exceeds u64::MAX".to_string())?;
                                            pending_sync.clear();
                                            snapshot_candidates.clear();
                                            snapshot_misbehavior.clear();
                                            snapshot_required = 1;
                                            pending_snapshot.clear();
                                            round = 0;
                                            timeout_round_sent = None;
                                            protocol.reset_round();
                                            blocks.clear();
                                            println!("SNAPSHOT_ACTIVATED height={} hash={} bytes={}", response.height, hex::encode(response.block_hash), response.state_json.len());
                                            if proposer_for_height_round(&state, next_height, round) == Some(owner) {
                                                let (next_proposal, next_block) = build_local_proposal(&state, owner, &consensus_key, round)?;
                                                blocks.insert(next_proposal.block_hash, next_block);
                                                println!("proposing height={} round={} hash={}", next_height, round, hex::encode(next_proposal.block_hash));
                                                publish(&mut swarm, &NetworkMessage::Proposal(next_proposal))?;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(freedom_network::FreedomEvent::Gossipsub(event)) => {
                        if let libp2p::gossipsub::Event::Message { message, .. } = event {
                            match decode_message(&message.data) {
                                Ok(NetworkMessage::ValidatorSetVote(vote)) => {
                                    if !protocol.remember_message(vote.message_id()) { continue; }
                                    if freedom_network::validate_validator_set_vote(&state, &vote).is_err() { continue; }
                                    valset_votes.insert(vote.validator_id, vote);
                                    let votes: Vec<_> = valset_votes.values().cloned().collect();
                                    if let Ok(cert) = freedom_runtime::collect_validator_set_certificate(&state, &votes) {
                                        if valset_certificate_broadcasted != Some(cert.hash()) {
                                            valset_certificate_broadcasted = Some(cert.hash());
                                            freedom_runtime::commit_validator_set_certificate(&mut state, &cert)?;
                                            publish(&mut swarm, &NetworkMessage::ValidatorSetCertificate(cert))?;
                                        }
                                    }
                                }
                                Ok(NetworkMessage::ValidatorSetCertificate(cert)) => {
                                    if !protocol.remember_message(cert.hash()) { continue; }
                                    if freedom_runtime::commit_validator_set_certificate(&mut state, &cert).is_ok() {
                                        // Certificate is committed only through the runtime admission boundary.
                                    }
                                }
                                Ok(NetworkMessage::SyncRequest(_req)) => {
                                    eprintln!("IGNORED_LEGACY_GOSSIPSUB_SYNC_REQUEST");
                                }
                                Ok(NetworkMessage::SyncResponse(_response)) => {
                                    eprintln!("IGNORED_LEGACY_GOSSIPSUB_SYNC_RESPONSE");
                                }
                                Ok(NetworkMessage::Proposal(proposal)) => {
                                    if !protocol.remember_message(proposal.message_id()) { continue; }
                                    if proposal.height != next_height || proposal.round != round { continue; }
                                    if let Err(e) = freedom_network::validate_proposal(&state, &proposal) {
                                        eprintln!("proposal rejected: {e}");
                                        continue;
                                    }
                                    blocks.insert(proposal.block_hash, proposal.block.clone());
                                    let vote = match protocol.receive_proposal(&mut state, &proposal) {
                                        Ok(v) => v,
                                        Err(e) if e == "validator proposal equivocation detected" => {
                                            let key=(proposal.proposer,proposal.height,proposal.round);
                                            if let Some(existing)=protocol.proposals.get(&key) {
                                                let evidence=freedom_consensus::make_evidence(
                                                    freedom_types::EquivocationKind::DoubleProposal,
                                                    proposal.height,proposal.round,proposal.proposer,
                                                    existing.signing_bytes(),proposal.signing_bytes());
                                                state.record_equivocation(evidence.clone()).map_err(|e| std::io::Error::other(format!("failed to record equivocation: {e:?}")))?;
                                                let msg=make_evidence_message(&state,evidence,validator_id,&consensus_key)?;
                                                publish(&mut swarm,&NetworkMessage::Evidence(msg))?;
                                            }
                                            continue;
                                        }
                                        Err(e) => return Err(std::io::Error::other(e).into()),
                                    };
                                    publish(&mut swarm, &NetworkMessage::Vote(vote))?;
                                    timeout_round_sent = None;
                                }
                                Ok(NetworkMessage::Vote(vote)) => {
                                    if !protocol.remember_message(vote.message_id()) { continue; }
                                    if vote.height != next_height || vote.round != round { continue; }
                                    let hash = vote.block_hash;
                                    if let Some(existing)=protocol.votes.get(&vote.validator_id) {
                                        if existing.block_hash != vote.block_hash || existing.round != vote.round {
                                            let evidence=freedom_consensus::make_evidence(
                                                freedom_types::EquivocationKind::DoublePrevote,
                                                vote.height,vote.round,vote.validator_id,
                                                existing.signing_bytes(),vote.signing_bytes());
                                            state.record_equivocation(evidence.clone()).map_err(|e| std::io::Error::other(format!("failed to record equivocation: {e:?}")))?;
                                            let msg=make_evidence_message(&state,evidence,validator_id,&consensus_key)?;
                                            publish(&mut swarm,&NetworkMessage::Evidence(msg))?;
                                            continue;
                                        }
                                    }
                                    let ready = protocol.receive_vote(&state, vote, hash, next_height, round)?;
                                    if ready {
                                        let block = blocks.get(&hash).ok_or_else(|| "prevote quorum block missing".to_string())?;
                                        let precommit = protocol.lock_on_prevote_quorum(&state, hash, next_height, round, block)?;
                                        publish(&mut swarm, &NetworkMessage::Precommit(precommit))?;
                                    }
                                }
                                Ok(NetworkMessage::Precommit(precommit)) => {
                                    if !protocol.remember_message(precommit.message_id()) { continue; }
                                    if precommit.height != next_height || precommit.round != round { continue; }
                                    let hash = precommit.block_hash;
                                    if let Some(existing)=protocol.precommits.get(&precommit.validator_id) {
                                        if existing.block_hash != precommit.block_hash || existing.round != precommit.round {
                                            let evidence=freedom_consensus::make_evidence(
                                                freedom_types::EquivocationKind::DoublePrecommit,
                                                precommit.height,precommit.round,precommit.validator_id,
                                                existing.signing_bytes(),precommit.signing_bytes());
                                            state.record_equivocation(evidence.clone()).map_err(|e| std::io::Error::other(format!("failed to record equivocation: {e:?}")))?;
                                            let msg=make_evidence_message(&state,evidence,validator_id,&consensus_key)?;
                                            publish(&mut swarm,&NetworkMessage::Evidence(msg))?;
                                            continue;
                                        }
                                    }
                                    let ready = protocol.receive_precommit(&state, precommit, hash, next_height, round)?;
                                    if ready {
                                        if let Some(block) = blocks.get(&hash).cloned() {
                                            let finality_validator_set = state.active_validator_set.clone();
                                            // Finalize on a candidate state. Do not expose the new state in
                                            // memory until the canonical block has been durably persisted.
                                            let mut candidate_state = state.clone();
                                            let committed = protocol.finalize_if_quorum(&mut candidate_state, &block, round)?;
                                            if committed.header.height != state.height.checked_add(1).ok_or_else(|| "block height exceeds u64::MAX".to_string())? {
                                                return Err("finalized block height does not extend current state".into());
                                            }
                                            if committed.header.previous_hash != state.last_block_hash {
                                                return Err("finalized block does not extend current state hash".into());
                                            }
                                            if let Err(e) = candidate_state.validate_finality_state_integrity() {
                                                return Err(format!("finalized candidate state failed finality integrity: {e:?}").into());
                                            }
                                            if committed.header.state_root != candidate_state.state_root()
                                                || committed.header.height != candidate_state.height
                                                || committed.header.previous_hash != state.last_block_hash
                                            {
                                                return Err("finalized block and candidate state commitments mismatch".into());
                                            }
                                            if committed.header.height % snapshot_interval == 0 {
                                                let certificate = freedom_types::FinalityCertificate {
                                                    block_hash: freedom_consensus::block_hash(&committed),
                                                    height: committed.header.height,
                                                    round,
                                                    precommits: protocol.precommits.values().cloned().collect(),
                                                };
                                                // Persist checkpoint block, tip metadata, and snapshot in one
                                                // RocksDB WriteBatch so failure cannot split their durable state.
                                                store.put_block_and_snapshot(
                                                    &committed,
                                                    &candidate_state,
                                                    certificate,
                                                    finality_validator_set,
                                                )?;
                                            } else {
                                                store.put_block(&committed)?;
                                            }
                                            state = candidate_state;
                                            println!("FINALIZED height={} round={} hash={}", committed.header.height, round, hex::encode(block_hash(&committed)));
                                            protocol.reset_height();
                                            blocks.clear();
                                            round = 0;
                                            timeout_round_sent = None;
                                            let next_height = state
                                                .height
                                                .checked_add(1)
                                                .ok_or_else(|| "block height exceeds u64::MAX".to_string())?;
                                            if proposer_for_height_round(&state, next_height, round) == Some(owner) {
                                                let (next_proposal, next_block) = build_local_proposal(&state, owner, &consensus_key, round)?;
                                                blocks.insert(next_proposal.block_hash, next_block);
                                                println!("proposing height={} round={} hash={}", next_height, round, hex::encode(next_proposal.block_hash));
                                                publish(&mut swarm, &NetworkMessage::Proposal(next_proposal))?;
                                            }
                                        }
                                    }
                                }
                                Ok(NetworkMessage::Evidence(msg)) => {
                                    if !protocol.remember_message(msg.message_id()) { continue; }
                                    freedom_consensus::validate_evidence_message(&state, &msg)?;
                                    state.record_equivocation(msg.evidence.clone()).map_err(|e| std::io::Error::other(format!("failed to record received equivocation: {e:?}")))?;
                                    println!("EVIDENCE_RECEIVED id={}", hex::encode(msg.evidence.evidence_hash));
                                }
                                Ok(NetworkMessage::Timeout(timeout)) => {
                                    if !protocol.remember_message(timeout.message_id()) { continue; }
                                    if timeout.height != next_height || timeout.round != round { continue; }
                                    if let Some(existing)=protocol.timeouts.get(&timeout.validator_id) {
                                        if existing.signing_bytes() != timeout.signing_bytes() {
                                            eprintln!("timeout equivocation observed validator={}", hex::encode(timeout.validator_id));
                                            continue;
                                        }
                                    }
                                    if protocol.receive_timeout(&state, timeout, next_height, round)? {
                                        let timeout_certificate = freedom_types::TimeoutCertificate {
                                            height: next_height,
                                            round,
                                            timeouts: protocol.timeouts.values().cloned().collect(),
                                        };
                                        let previous_round = round;
                                        round = round.checked_add(1).ok_or_else(|| "round exceeds u64::MAX".to_string())?;
                                        let locked_block = protocol.locked_block.clone();
                                        let locked_round = protocol.locked_round;
                                        let locked_precommits = protocol.precommits.values().cloned().collect::<Vec<_>>();
                                        protocol.reset_round();
                                        blocks.clear();
                                        timeout_round_sent = None;
                                        println!("VIEW_CHANGE height={} new_round={}", next_height, round);
                                        if proposer_for_height_round(&state, next_height, round) == Some(owner) {
                                            let (block, valid_round, valid_precommits) = if let (Some(block), Some(lr)) = (locked_block, locked_round) {
                                                (block, Some(lr), locked_precommits)
                                            } else {
                                                let mempool = Mempool::new();
                                                (build_next_block(&state, &mempool, owner, 1, if state.epoch_length > 0 && (next_height) % state.epoch_length == 0 { state.epoch.checked_add(1).ok_or_else(|| "epoch transition exceeds u64::MAX".to_string())? } else { state.epoch }, round, 100)?, None, Vec::new())
                                            };
                                            let proposal = make_proposal(&state, block.clone(), round, &consensus_key, valid_round, valid_precommits, Some(timeout_certificate))?;
                                            blocks.insert(proposal.block_hash, block);
                                            println!("proposing height={} round={} hash={} previous_round={}", next_height, round, hex::encode(proposal.block_hash), previous_round);
                                            publish(&mut swarm, &NetworkMessage::Proposal(proposal))?;
                                        }
                                    }
                                }
                                Err(e) => eprintln!("message decode error: {e}"),
                            }
                        }
                    }
                    SwarmEvent::Behaviour(_) => {}
                    _ => {}
                }
            }
        }
    }

}

#[test]
fn replay_later_block_hash_corruption_keeps_original_state_unchanged() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let mut state = initialize(&genesis).unwrap();
        let before = state.clone();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, first) = build_local_proposal(&state, owner, &key, 0).unwrap();

        let mut after_first = state.clone();
        execute_block(&mut after_first, &first).unwrap();
        let next_owner = proposer_for_height_round(&after_first, after_first.height + 1, 0).unwrap();
        let next_key = test_signing_key_for_owner(next_owner);
        let (_, mut second) = build_local_proposal(&after_first, next_owner, &next_key, 0).unwrap();
        second.header.state_root = [0xA7; 32];

        let err = replay_persisted_blocks(&mut state, &[first, second]).unwrap_err();

        assert!(err.contains("stored block execution rejected at 2") && err.contains("state root mismatch"), "unexpected corrupted block error: {err}");
        assert_eq!(format!("{:?}", state), format!("{:?}", before), "failed replay must not publish its partially advanced working state");
    }


    #[test]
    fn replay_hash_failure_does_not_advance_state_to_valid_prefix() {
        let validators: Vec<Validator> = (0u8..3).map(|i| {
            let key = [i + 1; 32];
            let public_key = ed25519_dalek::SigningKey::from_bytes(&key).verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0, unbonding_stake: 0, blocks_proposed: 0, blocks_finalized: 0, missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let mut state = initialize(&genesis).unwrap();
        let original = state.clone();
        let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, first) = build_local_proposal(&state, owner, &key, 0).unwrap();
        let mut second_state = state.clone();
        execute_block(&mut second_state, &first).unwrap();
        let next_owner = proposer_for_height_round(&second_state, second_state.height + 1, 0).unwrap();
        let next_key = test_signing_key_for_owner(next_owner);
        let (_, mut second) = build_local_proposal(&second_state, next_owner, &next_key, 0).unwrap();
        second.header.state_root = [0xA7; 32];

        assert!(replay_persisted_blocks(&mut state, &[first, second]).is_err(), "tampered second block must be rejected");
        assert_eq!(format!("{:?}", state), format!("{:?}", original));
        assert_eq!(state.height, 0);
    }


#[cfg(test)]
mod m471_snapshot_state_transition_tests {
    use super::*;
    use freedom_primitives::{hash_bytes, CHAIN_ID, GENESIS_SUPPLY};
    use freedom_types::{Genesis, Validator};

    fn state_and_checkpoint() -> (freedom_state::ChainState, freedom_types::Block) {
        let validators: Vec<Validator> = (1u8..=3).map(|i| {
            let signing_key = ed25519_dalek::SigningKey::from_bytes(&[i; 32]);
            let public_key = signing_key.verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0,
                unbonding_stake: 0,
                blocks_proposed: 0,
                blocks_finalized: 0,
                missed_votes: 0,
            }
        }).collect();
        let genesis = Genesis { chain_id: CHAIN_ID, initial_supply: GENESIS_SUPPLY, validators };
        let state = initialize(&genesis).unwrap();
        let owner = proposer_for_height_round(&state, 1, 0).unwrap();
        let seed = (1u8..=3).map(|i| [i; 32]).find(|seed| {
            let public_key = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes();
            address_from_public_key(&public_key) == owner
        }).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let (_, block) = build_local_proposal(&state, owner, &key, 0).unwrap();
        (state, block)
    }

    #[test]
    fn m471_accepts_snapshot_state_matching_local_execution() {
        let (state, checkpoint) = state_and_checkpoint();
        let mut executed = state.clone();
        execute_block(&mut executed, &checkpoint).unwrap();
        let result = validate_snapshot_state_transition(&state, &checkpoint, &executed);
        assert!(result.is_ok(), "snapshot transition rejected: {:?}", result.err());
    }

    #[test]
    fn m471_rejects_remote_state_not_matching_checkpoint_execution() {
        let (state, checkpoint) = state_and_checkpoint();
        let mut supplied = state.clone();
        supplied.height = checkpoint.header.height;
        supplied.last_block_hash = block_hash(&checkpoint);
        // Keep the supplied snapshot structurally valid but make its validator
        // accounting differ from locally executing the checkpoint.
        supplied.validators.values_mut()
            .find(|validator| validator.owner != checkpoint.header.proposer)
            .unwrap()
            .blocks_proposed += 1;
        assert!(validate_snapshot_state_transition(&state, &checkpoint, &supplied)
            .unwrap_err()
            .contains("supplied snapshot state differs"));
    }

    #[test]
    fn m471_rejects_checkpoint_with_wrong_parent_before_execution() {
        let (state, mut checkpoint) = state_and_checkpoint();
        checkpoint.header.previous_hash = [0xA5; 32];
        assert!(validate_snapshot_state_transition(&state, &checkpoint, &state)
            .unwrap_err()
            .contains("checkpoint parent"));
    }
}


#[cfg(test)]
mod m484_global_sync_response_budget_tests {
    use super::*;

    #[test]
    fn global_sync_response_budget_allows_only_two_queued_responses() {
        assert!(sync_response_slot_available(0));
        assert!(sync_response_slot_available(1));
        assert!(!sync_response_slot_available(2));
        assert!(!sync_response_slot_available(3));
    }

    #[test]
    fn snapshot_response_budget_remains_one_even_when_global_budget_has_room() {
        assert!(snapshot_response_slot_available(0));
        assert!(!snapshot_response_slot_available(1));
    }

    #[test]
    fn pending_sync_response_bytes_obey_global_cap_without_overflow() {
        let cap = freedom_network::MAX_SYNC_RESPONSE_BYTES;
        assert!(sync_response_byte_budget_available(0, cap));
        assert!(sync_response_byte_budget_available(cap - 1, 1));
        assert!(!sync_response_byte_budget_available(cap, 1));
        assert!(!sync_response_byte_budget_available(usize::MAX, 1));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    fn committed_test_genesis() -> (Genesis, GenesisCommitmentManifest) {
        let keys: Vec<_> = (1u8..=5)
            .map(|n| ed25519_dalek::SigningKey::from_bytes(&[n; 32]))
            .collect();
        let validators: Vec<Validator> = keys.iter().take(3).map(|key| {
            let public_key = key.verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&public_key),
                owner: address_from_public_key(&public_key),
                consensus_key: public_key,
                stake: 0,
                unbonding_stake: 0,
                blocks_proposed: 0,
                blocks_finalized: 0,
                missed_votes: 0,
            }
        }).collect();
        let members: BTreeMap<_, _> = keys.iter().map(|key| {
            let public_key = key.verifying_key().to_bytes();
            (hash_bytes(&public_key), public_key)
        }).collect();
        let genesis = Genesis {
            chain_id: CHAIN_ID,
            initial_supply: GENESIS_SUPPLY,
            validators: validators.clone(),
        };
        let manifest = GenesisCommitmentManifest {
            chain_id: CHAIN_ID,
            network_id: 1,
            initial_supply: GENESIS_SUPPLY,
            validators,
            registry_policy: freedom_types::RegistryAuthorizationPolicy {
                policy_id: [9; 32],
                threshold: 4,
                members,
            },
            registry_activation_height: 0,
        };
        (genesis, manifest)
    }

    #[test]
    fn one_node_persists_restarts_recovers_and_continues_with_pinned_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let (genesis, manifest) = committed_test_genesis();
        let commitment = manifest.commitment_hash().unwrap();
        let mut state = initialize_with_genesis_commitment(&genesis, &manifest, &commitment).unwrap();

        {
            let store = ChainStore::open(dir.path()).unwrap();
            store.bind_genesis_commitment(commitment).unwrap();
            store.save_snapshot(&state, [0; 32]).unwrap();

            // Produce and durably commit two sequential blocks before shutdown.
            for _ in 0..2 {
                let owner = proposer_for_height_round(&state, state.height + 1, 0).unwrap();
                let key = test_signing_key_for_owner(owner);
                let (_, block) = build_local_proposal(&state, owner, &key, 0).unwrap();
                execute_block(&mut state, &block).unwrap();
                store.put_block(&block).unwrap();
            }
            assert_eq!(store.latest_height().unwrap(), 2);
            store.validate_tip_metadata().unwrap();
            store.validate_chain_through(2).unwrap();
        }

        // Reopen the same RocksDB directory, load the last available checkpoint,
        // replay the durable suffix, and verify the reconstructed state.
        let store = ChainStore::open(dir.path()).unwrap();
        store.bind_genesis_commitment(commitment).unwrap();
        let stored_height = store.latest_height().unwrap();
        let snapshot = store.latest_snapshot_at_or_below(stored_height).unwrap()
            .expect("genesis checkpoint must be available");
        assert_eq!(snapshot.height, 0);
        let mut recovered = snapshot.state;
        let suffix = store.range(snapshot.height + 1, stored_height).unwrap();
        replay_persisted_blocks(&mut recovered, &suffix).unwrap();

        assert_eq!(recovered.height, 2);
        assert_eq!(recovered.last_block_hash, store.latest_hash().unwrap());
        assert_eq!(recovered.state_root(), state.state_root());
        assert_eq!(format!("{:?}", recovered), format!("{:?}", state));

        // The recovered node must be able to produce, execute and persist
        // the next contiguous block without resetting its chain history.
        let owner = proposer_for_height_round(&recovered, recovered.height + 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, next_block) = build_local_proposal(&recovered, owner, &key, 0).unwrap();
        execute_block(&mut recovered, &next_block).unwrap();
        store.put_block(&next_block).unwrap();

        assert_eq!(recovered.height, 3);
        assert_eq!(store.latest_height().unwrap(), 3);
        assert_eq!(recovered.last_block_hash, store.latest_hash().unwrap());
        store.validate_chain_through(3).unwrap();
    }

    // Exercise independent validator instances and durable stores using the
    // production proposal/vote/precommit path. This is an in-process protocol
    // integration test, not a libp2p transport or production deployment test.
    #[test]
    fn three_pinned_validators_finalize_and_recover_identical_chain() {
        let (genesis, manifest) = committed_test_genesis();
        let commitment = manifest.commitment_hash().unwrap();
        let mut states: Vec<_> = (0..3)
            .map(|_| initialize_with_genesis_commitment(&genesis, &manifest, &commitment).unwrap())
            .collect();
        let mut protocols: Vec<_> = (1u8..=3).map(|n| {
            let key = ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
            ValidatorProtocol::new(hash_bytes(&key.verifying_key().to_bytes()), key)
        }).collect();
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let stores: Vec<_> = dirs.iter().map(|dir| {
            let store = ChainStore::open(dir.path()).unwrap();
            store.bind_genesis_commitment(commitment).unwrap();
            store.save_snapshot(&states[0], [0; 32]).unwrap();
            store
        }).collect();

        for height in 1..=2u64 {
            let owner = proposer_for_height_round(&states[0], height, 0).unwrap();
            let key = test_signing_key_for_owner(owner);
            let (proposal, block) = build_local_proposal(&states[0], owner, &key, 0).unwrap();
            let hash = block_hash(&block);
            let votes: Vec<_> = protocols.iter_mut().zip(states.iter())
                .map(|(protocol, state)| protocol.receive_proposal(state, &proposal).unwrap())
                .collect();

            let mut precommits = Vec::new();
            for (protocol, state) in protocols.iter_mut().zip(states.iter()) {
                let mut forged = votes[0].clone();
                forged.signature[0] ^= 1;
                assert!(protocol.receive_vote(state, forged, hash, height, 0).is_err());
                for (index, vote) in votes.iter().enumerate() {
                    let ready = protocol.receive_vote(state, vote.clone(), hash, height, 0).unwrap();
                    assert_eq!(ready, index == 2);
                }
                precommits.push(protocol.lock_on_prevote_quorum(state, hash, height, 0, &block).unwrap());
            }

            for ((protocol, state), store) in protocols.iter_mut().zip(states.iter_mut()).zip(stores.iter()) {
                let before = state.state_root();
                assert!(protocol.finalize_if_quorum(state, &block, 0).is_err());
                assert_eq!(state.state_root(), before);
                for precommit in &precommits {
                    protocol.receive_precommit(state, precommit.clone(), hash, height, 0).unwrap();
                }
                let committed = protocol.finalize_if_quorum(state, &block, 0).unwrap();
                assert_eq!(block_hash(&committed), hash);
                assert_eq!(state.height, height);
                assert_eq!(state.registry_policy.as_ref(), Some(&manifest.registry_policy));
                assert_eq!(state.registry_nonce, 0);
                store.put_block(&committed).unwrap();
                store.validate_chain_through(height).unwrap();
                protocol.reset_height();
            }
            assert!(states.iter().all(|state| state.state_root() == states[0].state_root()
                && state.last_block_hash == hash));
        }

        drop(stores);
        for dir in &dirs {
            let store = ChainStore::open(dir.path()).unwrap();
            store.bind_genesis_commitment(commitment).unwrap();
            store.validate_tip_metadata().unwrap();
            let height = store.latest_height().unwrap();
            let snapshot = store.latest_snapshot_at_or_below(height).unwrap().unwrap();
            let pinned = initialize_with_genesis_commitment(&genesis, &manifest, &commitment).unwrap();
            let (mut recovered, rejection) = restore_genesis_checkpoint(&snapshot, &pinned);
            assert!(rejection.is_none());
            replay_persisted_blocks(&mut recovered, &store.range(1, height).unwrap()).unwrap();
            assert_eq!(height, 2);
            assert_eq!(recovered.state_root(), states[0].state_root());
            assert_eq!(recovered.last_block_hash, store.latest_hash().unwrap());
            assert_eq!(recovered.registry_policy.as_ref(), Some(&manifest.registry_policy));
        }
    }

    #[test]
    fn untrusted_genesis_snapshot_falls_back_to_pinned_state_and_replays_canonical_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let (genesis, manifest) = committed_test_genesis();
        let commitment = manifest.commitment_hash().unwrap();
        let pinned = initialize_with_genesis_commitment(&genesis, &manifest, &commitment).unwrap();
        let mut tampered = pinned.clone();
        tampered.registry_nonce = 1;
        assert_ne!(tampered.state_root(), pinned.state_root());

        let mut expected = pinned.clone();
        let owner = proposer_for_height_round(&expected, 1, 0).unwrap();
        let key = test_signing_key_for_owner(owner);
        let (_, block) = build_local_proposal(&expected, owner, &key, 0).unwrap();
        execute_block(&mut expected, &block).unwrap();

        {
            let store = ChainStore::open(dir.path()).unwrap();
            store.bind_genesis_commitment(commitment).unwrap();
            // Persist a self-consistent but manifest-untrusted Genesis snapshot.
            store.save_snapshot(&tampered, [0; 32]).unwrap();
            store.put_block(&block).unwrap();
            store.validate_chain_through(1).unwrap();
        }

        let store = ChainStore::open(dir.path()).unwrap();
        store.bind_genesis_commitment(commitment).unwrap();
        let snapshot = store.latest_snapshot_at_or_below(1).unwrap().unwrap();
        let (mut recovered, rejection) = restore_genesis_checkpoint(&snapshot, &pinned);
        assert!(rejection.as_deref().unwrap().contains("pinned genesis manifest"));
        assert_eq!(recovered.state_root(), pinned.state_root());
        assert_eq!(recovered.height, 0);

        // Match startup behavior: replace the rejected checkpoint, then replay
        // every canonical block from height one.
        store.save_snapshot(&recovered, [0; 32]).unwrap();
        let suffix = store.range(1, 1).unwrap();
        replay_persisted_blocks(&mut recovered, &suffix).unwrap();

        assert_eq!(recovered.height, 1);
        assert_eq!(recovered.last_block_hash, block_hash(&block));
        assert_eq!(recovered.state_root(), expected.state_root());
        let reseeded = store.latest_snapshot_at_or_below(0).unwrap().unwrap();
        assert_eq!(reseeded.state_root, pinned.state_root());
        assert_eq!(reseeded.state.state_root(), pinned.state_root());
        store.validate_chain_through(1).unwrap();
    }

    #[test]
    fn genesis_snapshot_with_recomputed_root_is_rejected_against_pinned_manifest() {
        let (genesis, manifest) = committed_test_genesis();
        let commitment = manifest.commitment_hash().unwrap();
        let pinned = initialize_with_genesis_commitment(&genesis, &manifest, &commitment).unwrap();
        let mut tampered_state = pinned.clone();
        tampered_state.registry_nonce = 1;
        let tampered_root = tampered_state.state_root();
        let snapshot = freedom_storage::StateSnapshot {
            chain_id: u64::from(CHAIN_ID),
            height: 0,
            block_hash: [0; 32],
            state_root: tampered_root,
            state: tampered_state,
            certificate: None,
            finality_validator_set: pinned.active_validator_set.clone(),
            epoch_transition_certificate: None,
        };

        // The snapshot is internally self-consistent: its altered Registry nonce
        // is reflected in its recomputed state root. Only the independently pinned
        // genesis manifest can identify that it is not the configured genesis.
        assert_ne!(snapshot.state_root, pinned.state_root());
        assert_eq!(snapshot.state.state_root(), snapshot.state_root);
        assert!(validate_genesis_snapshot_against_pinned_state(&snapshot, &pinned)
            .unwrap_err()
            .contains("pinned genesis manifest"));
    }
}


#[cfg(test)]
mod genesis_bootstrap_config_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn strict_manifest_json_builds_canonical_registry_policy() {
        let keys: Vec<_> = (1u8..=5).map(|n| SigningKey::from_bytes(&[n; 32])).collect();
        let validators: Vec<_> = keys.iter().take(3).map(|key| {
            let consensus_key = key.verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&consensus_key),
                owner: address_from_public_key(&consensus_key),
                consensus_key,
                stake: 0,
                unbonding_stake: 0,
                blocks_proposed: 0,
                blocks_finalized: 0,
                missed_votes: 0,
            }
        }).collect();
        let members: Vec<_> = keys.iter().map(|key| {
            let public_key = key.verifying_key().to_bytes();
            serde_json::json!({
                "signer_id": hex::encode(hash_bytes(&public_key)),
                "public_key": hex::encode(public_key),
            })
        }).collect();
        let document = serde_json::json!({
            "chain_id": CHAIN_ID,
            "network_id": 1,
            "initial_supply": GENESIS_SUPPLY,
            "validators": validators,
            "registry_policy": {
                "policy_id": hex::encode([9u8; 32]),
                "threshold": 4,
                "members": members,
            },
            "registry_activation_height": 0,
        });
        let bytes = serde_json::to_vec(&document).unwrap();

        let parsed = parse_genesis_manifest(&bytes).unwrap();
        assert_eq!(parsed.validators.len(), 3);
        assert_eq!(parsed.registry_policy.threshold, 4);
        assert_eq!(parsed.registry_policy.members.len(), 5);
        assert_ne!(parsed.commitment_hash().unwrap(), [0; 32]);
    }

    #[test]
    fn manifest_parser_rejects_bad_signer_identity_and_unknown_fields() {
        let keys: Vec<_> = (1u8..=5).map(|n| SigningKey::from_bytes(&[n; 32])).collect();
        let public_key = keys[0].verifying_key().to_bytes();
        let mut member = serde_json::json!({
            "signer_id": hex::encode([0xAA; 32]),
            "public_key": hex::encode(public_key),
        });
        let validators: Vec<_> = keys.iter().take(3).map(|key| {
            let consensus_key = key.verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&consensus_key),
                owner: address_from_public_key(&consensus_key),
                consensus_key,
                stake: 0,
                unbonding_stake: 0,
                blocks_proposed: 0,
                blocks_finalized: 0,
                missed_votes: 0,
            }
        }).collect();
        let document = serde_json::json!({
            "chain_id": CHAIN_ID,
            "network_id": 1,
            "initial_supply": GENESIS_SUPPLY,
            "validators": validators,
            "registry_policy": {
                "policy_id": hex::encode([9u8; 32]),
                "threshold": 4,
                "members": [member.clone()],
            },
            "registry_activation_height": 0,
        });
        assert!(parse_genesis_manifest(&serde_json::to_vec(&document).unwrap()).is_err());

        member["signer_id"] = serde_json::Value::String(hex::encode(hash_bytes(&public_key)));
        let mut corrected = document;
        corrected["registry_policy"]["members"] = serde_json::json!([member]);
        corrected["unexpected"] = serde_json::json!(true);
        assert!(parse_genesis_manifest(&serde_json::to_vec(&corrected).unwrap()).is_err());
    }

    #[test]
    fn validator_key_material_accepts_raw_or_hex_and_rejects_wrong_length() {
        let raw = [0x2Au8; 32];
        assert_eq!(parse_validator_key_material(&raw).unwrap(), raw);
        assert_eq!(
            parse_validator_key_material(hex::encode(raw).as_bytes()).unwrap(),
            raw
        );
        assert!(parse_validator_key_material(b"abcd").is_err());
    }


    #[test]
    fn genesis_validate_command_checks_runtime_initialization_offline() {
        use std::io::Write;

        let keys: Vec<_> = (1u8..=5).map(|n| SigningKey::from_bytes(&[n; 32])).collect();
        let validators: Vec<_> = keys.iter().take(3).map(|key| {
            let consensus_key = key.verifying_key().to_bytes();
            Validator {
                validator_id: hash_bytes(&consensus_key),
                owner: address_from_public_key(&consensus_key),
                consensus_key,
                stake: 0,
                unbonding_stake: 0,
                blocks_proposed: 0,
                blocks_finalized: 0,
                missed_votes: 0,
            }
        }).collect();
        let members: Vec<_> = keys.iter().map(|key| {
            let public_key = key.verifying_key().to_bytes();
            serde_json::json!({
                "signer_id": hex::encode(hash_bytes(&public_key)),
                "public_key": hex::encode(public_key),
            })
        }).collect();
        let document = serde_json::json!({
            "chain_id": CHAIN_ID,
            "network_id": 1,
            "initial_supply": GENESIS_SUPPLY,
            "validators": validators,
            "registry_policy": {
                "policy_id": hex::encode([9u8; 32]),
                "threshold": 4,
                "members": members,
            },
            "registry_activation_height": 0,
        });

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&serde_json::to_vec(&document).unwrap()).unwrap();
        validate_genesis_config_file(file.path().to_str().unwrap()).unwrap();
    }
}
