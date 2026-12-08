# OBLIVIOUS / Path ORAM v1 laboratory

Independent volatile Rust API. No change to SGG3/SGG4 files, no persistent ORAM serialization or CLI, no production security certification. Based on Stefanov et al., Path ORAM (CCS 2013, JACM 2018), https://arxiv.org/abs/1202.5150.

## Geometry and protocol

N = power of two, 2..4096 logical blocks and leaves, L=log2(N). Each block has B=32..4096 bytes; Z=5 slots per bucket; tree contains 2N-1 buckets. Client holds a fresh 32-byte AES key, independent uniform leaf labels per logical address, initialized flags, a stash and a u64 counter per bucket. State is volatile and trusted, not outsourced. All buckets initially contain encrypted dummies; all logical data initially zero. A first read materializes a zero block. Each real block is either in stash or a bucket on its assigned leaf path.

Bucket plaintext consists of Z fixed slots, each u32 big-endian code (0 dummy; logical index+1 otherwise) and B bytes. Dummy payload all zero. Ciphertext is AES-256-GCM-SIV with 16-byte tag. Nonce=u32(bucket index)||u64(epoch). AAD=ASCII SGG4/PATH-ORAM/v1 plus NUL || u32(N)||u32(B)||nonce. All integers big endian. Initial epoch zero; increment on every rewrite, never wrap; fresh key on new client. Unique nonces within a successful lifetime. Each access:
1. Read old leaf from trusted map and draw independent fresh leaf.
2. Read and authenticate all L+1 buckets along the old path, root to leaf, and move real blocks into stash.
3. Return prior logical block, optionally replace it; update leaf label.
4. Greedily evict eligible stash blocks deepest-first along old path, fill every unused slot with dummies; reencrypt every bucket with advanced epoch.
5. Check configured residual stash limit and write all L+1 buckets in root-to-leaf order. Return only after all writes succeed.

Successful accesses have identical I/O count and bucket sizes regardless of read/write, logical address, or data. Server traffic is exactly 2(L+1)[5(B+4)+16] bytes per access, excluding transport overhead. Initialization writes every bucket in public order; server storage (2N-1)[5(B+4)+16]. Example N=1024, B=4096: 22 bucket transfers of 20516 bytes =451352 bytes per access. Client map and counters are O(N); this is NOT recursive ORAM or sublinear client storage. Client scratch includes the path ciphertexts and stash.

## Restricted privacy and integrity

In the ideal passive trace model with independent uniform leaf labels, each requested block's old label has not been exposed since its latest independent remap. For fixed logical request sequences independent of hidden client state, observed leaf labels are fresh uniform before failure; a simulator can draw a uniform path each time and simulate fresh fixed-length encrypted buckets under suitable AEAD privacy assumptions. The access count, geometry, initialization, failures and timing are not hidden. Conditioning on success may bias path distributions; no exact implementation-level indistinguishability bound or stash overflow probability is claimed. The original paper's stash analysis is not automatically transferred to this bounded variant. OS CSPRNG is computational. No quantum oracle proof, active-adversary privacy, timing or local memory trace hiding, recursive position map, traffic padding or protection from a compromised client. The store sees all bucket I/O and can deny service.

Trusted per-bucket epochs authenticate expected current bucket versions and positions via AEAD. Old or relocated buckets should fail except with a successful forgery under the concrete primitive assumptions. This is not global rollback protection: client state must not be cloned or rolled back; no persistence or restart recovery exists. Any internal or backend error poisons the client permanently, including partial writes, counter exhaustion and stash overflow. Some writes may already be visible. Never retry with the same client after failure. The reference MemoryStore is an in-process backend, not a server. Real stores must bound received lengths before allocation, protect client-side memory, and implement appropriate durability; the trait alone does not provide these properties. Best-effort zeroization of key and data buffers, not constant-time or secure erasure.

## Tests

Reference logical memory compared over 1024 mixed accesses and all final logical addresses, exact fixed trace geometry checked for each access, stale bucket replay, ciphertext tamper, bucket relocation and write failure rejection. Tests are not security proofs. Further steps: independent statistical and stash stress testing, remote backend, authenticated persistent client state, crash consistency, recursive position map, access timing padding and audit.
