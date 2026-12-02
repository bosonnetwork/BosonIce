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
     `gather_candidates` calls after close, routes any TURN allocation that
     completes before shutdown into `checklist.pending_delete_turn_clients` so
     it sends `Refresh(Lifetime = 0)` cleanly instead of panicking in
     `add_local_gathered_candidate`, and keeps `Agent::poll` waiting until
     in-flight gathering TURN clients finish closing before returning
     `AgentPoll::Closed`.
   - Upstream status: unfixed in `0.4.3`.
