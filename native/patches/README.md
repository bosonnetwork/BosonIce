# Local Patches for Pinned `rice-proto` 0.4.3

These minimal patches are applied deterministically at native configure time by
`native/scripts/prepare_rice_proto.py` onto the pristine upstream `rice-proto`
0.4.3 crate from `CARGO_HOME`, referenced via `[patch.crates-io]` in
`native/cmake/Cargo.toml.in`.

Re-evaluate and drop each patch when upgrading `native/rice.json` to a newer
upstream `rice-proto` release that includes the fix.

1. `0001-conncheck-multiple-turn-tcp-frames.patch`
   - Removes the stale `!pending_recv.is_empty()` panic in
     `ConnCheckListSet::incoming_data_or_stun` and merges `ret.handled` across
     all frames drained in one TURN-over-TCP read.
   - Upstream status: fixed on `ystreet/librice` `main` in PR #197 (after
     `0.4.3`).

2. `0002-gathering-preserve-simultaneous-turn-allocations.patch`
   - Breaks out of the outer `self.requests` loop in `StunGatherer::poll` as
     soon as a `TurnEvent::AllocationCreated` produces a candidate, preventing
     subsequent ready TURN allocations in the same poll from overwriting
     `turn_ret` and dropping relayed candidates.
   - Upstream status: unfixed in `0.4.3`.

3. `0003-agent-graceful-close-during-gathering.patch`
   - Stops pending/STUN gathering requests on `Agent::close`, rejects new
     `gather_candidates` calls after close, drains pending `TurnEvent`s before
     and during TURN deletion so `pending_delete_turn_clients` always reaches
     `TurnPollRet::Closed`, keeps shared TCP gathering sockets open until the
     last request/client releases them, preserves originating `component_id`
     on `RemoveSocket` events, and holds `AgentPoll::Closed` until in-flight
     gathering TURN clients finish closing.
   - Upstream status: unfixed in `0.4.3`.

4. `0004-candidate-rfc8839-foundation.patch`
   - Aligns `is_ice_char` in `src/candidate.rs` with RFC 8839 section 5.1
     (`ALPHA / DIGIT / "+" / "/"`), fixing upstream's `'-'` typo and
     restricting alphanumerics to ASCII.
   - Upstream status: unfixed in `0.4.3`.
