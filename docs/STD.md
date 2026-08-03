# System Design Description (STD) - AI-StackAir

## 1. Zero-Copy Protocol Architecture

`aero-stack` leverages Rust's ownership and lifetime system (`'a`) to perform zero-copy packet parsing:

```
Raw Ethernet/Serial Buffer (&'a [u8])
   │
   ├──> LlcFrame<'a> { dsap, ssap, frame_type, snap, payload: &'a [u8] }
   │       │
   │       └──> ClnpPdu<'a> { nlpid, header_len, dst_nsap, src_nsap, payload: &'a [u8] }
   │               │
   │               └──> CotpPdu<'a> { length_indicator, tpdu_code, dst_ref, src_ref, payload: &'a [u8] }
```

## 2. HiCuts Dynamic Decision Tree Algorithm

The HiCuts algorithm partitions a multi-dimensional rule space into hyper-cubes to achieve fast logarithmic classification:

```
                           [Root Rule Set (N > bin_size)]
                                          │
                        (Select Dimension with Max Span)
                                          │
                 ┌────────────────────────┼────────────────────────┐
                 ▼                        ▼                        ▼
        [Child Bucket 0]          [Child Bucket 1]          [Child Bucket 2]
         (Internal Cut)            (Leaf: Rules <= 8)        (Leaf: Rules <= 8)
```

### Classification Dimensions
1. `Dimension 0 (LAYER)`: Protocol layer indicator (1=LLC, 2=CLNP, 3=ESIS, 4=COTP).
2. `Dimension 1 (SAP)`: LLC DSAP/SSAP composite 16-bit integer.
3. `Dimension 2 (SRC_NSAP)`: Big-endian `u64` representation of source NSAP prefix.
4. `Dimension 3 (DST_NSAP)`: Big-endian `u64` representation of destination NSAP prefix.
5. `Dimension 4 (PDU_TYPE)`: Protocol PDU type / TPDU code.
6. `Dimension 5 (REF_PORT)`: Transport destination/source reference pair.

## 3. Checksum Verification

ISO 8473 (CLNP), ISO 9542 (ES-IS), and ISO 8073 (COTP) mandate the **Fletcher-16 checksum** algorithm computed over the header:
- `c0 = sum(bytes) mod 255`
- `c1 = sum(c0) mod 255`
- Header verification enforces `c0 == 0` and `c1 == 0`.
