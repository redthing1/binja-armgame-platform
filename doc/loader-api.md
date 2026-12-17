# Loader metadata

Loaders only need to select one of the registered platforms (`gba-arm`, `nds-arm9`, `nds-arm7`, `ctr-arm11`, `nx-aarch64`, `nx-aarch32`) or their Thumb counterparts. Optional loader-supplied facts may be stored on the view under `armgame.context`.

## Facts

Store `armgame.context` as a key-value metadata dictionary on the view. Addresses are unsigned integers; map keys are decimal or hexadecimal address strings. Only `version` is required; omit unknown fields.

```json
{
  "version": 1,
  "console": "ctr",
  "abi_float": "hard",
  "code_ranges": [[1048576, 8912896]],
  "irq_vectors": [50364412],
  "known_helpers": {
    "switch_helpers": {"1048976": "armcc_switch8"},
    "call_via": {"135113204": 3}
  }
}
```

| Field | Meaning |
| --- | --- |
| `version` | Schema version (`1`). |
| `console` | Optional console identifier (`gba`, `nds`, `ctr`, `nx`). |
| `abi_float` | Optional float ABI hint (`hard`, `softfp`, `soft`, `aapcs64`). |
| `code_ranges` | `[start, end)` virtual address pairs bounding executable code. |
| `irq_vectors` | Hardware interrupt handler pointer addresses (for example `0x03007FFC` on GBA). |
| `known_helpers.switch_helpers` | Helper address → kind (`armcc_switch8`, `armcc_switch16`, `armcc_switch32`, `gcc_thumb1_uqi`, `gcc_thumb1_sqi`, `gcc_thumb1_uhi`, `gcc_thumb1_shi`, `gcc_thumb1_si`). |
| `known_helpers.call_via` | Trampoline address → target register index (`0`..`12`). |

## Edits and persistence

The platform initializes `armgame.context_generation` to unsigned 64-bit zero and attaches a `BinaryDataNotification` to each view. On byte edits, it increments `armgame.context_generation` and reanalyzes callers whose live veneers, `_call_via_rN` stubs, or switch helpers overlap the edited range.

Native analysis stores its own records under separate keys and never mutates `armgame.context`:

| Metadata | Scope | Contents |
| --- | --- | --- |
| `armgame.context_generation` | View | Unsigned 64-bit edit generation counter. |
| `armgame.switch_helpers` | View | Structurally detected Thumb switch helpers stamped with generation. |
| `armgame.svc_wrappers` | View | Recognized Horizon SVC and GBA/NDS BIOS SWI wrapper addresses stamped with generation. |
| `armgame.gba_discovered` | View | Generation marker for GBA IRQ and pointer-table discovery. |
| `armgame.gba_copies_tagged` | View | Generation marker for GBA ROM-to-RAM copy tagging. |
| `armgame.nds_discovered` | View | Generation marker for NDS IRQ, constructor, and pointer-table discovery. |
| `armgame.ipc_annotated` | View | Generation marker for Horizon 3DS/Switch IPC call-site tagging. |

Cached records from an older generation are ignored and recomputed automatically.
