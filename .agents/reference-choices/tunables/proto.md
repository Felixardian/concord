## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `proto::MAX_BATCH_BYTES` | 51200 | O | FlClash decodes a frame on its UI isolate or off it by its size: a response goes off it from coreOffloadBytes = 51200 bytes, an event only from coreEventOffloadBytes = 1 MiB (FlClash `pre` `lib/core/api/core_client.dart:16`, `:19`, `:514-525`, `:535`). A batch is cut at the smaller of the two, so an event decoded inline stays about as small as a response decoded inline. |
| `proto::MAX_REPLY` | 1 GiB | O | A reply lists what the configuration holds (`proxy.groups`, `rule.list`; `crates/proto/src/types/proxy.rs:52`, `crates/proto/src/types/config.rs:223`), and a profile has no size limit ("Profile size" in `.agents/reference-choices/deliberate/runtime.md`), as mihomo bounds neither. At 200,000 nodes and 1,000,000 rules the largest reply measured is 76.5 MiB (the whole profile as text, measured when `profile.build` returned it), past the 64 MiB a request may be (`proto::MAX_MESSAGE`); 1 GiB is thirteen times that and fits a frame's `u32` length. A host reads frames up to this. |
