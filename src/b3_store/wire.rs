//! Stage 4 (`b3-only`) wire framing (`b3-wire` v1, `BOLTWIR1`, `SPEC.md §6.7`).
//!
//! Packages `(capability_line, ref_updates, B3Pack bytes, detached witnesses)` into one
//! self-authenticating binary bundle for local, SSH, HTTPS, or mirror/CDN transfer.
//! Receivers verify every 64 KiB `B3Pack` chunk and object OID before touching any ref.

use crate::b3_store::pack::{PACK_CHUNK_SIZE, PACK_END_MAGIC, PACK_FOOTER_LEN, PACK_HEADER_LEN, PACK_MAGIC, encode_b3pack};
use crate::b3_store::witness::DetachedWitness;
use crate::canonical::{B3Kind, B3Oid, ContextKeys, compute_chunk_merkle_root};
use crate::hex::to_hex;

pub const WIRE_MAGIC: &[u8; 8] = b"BOLTWIR1";
pub const WIRE_CAPS: &str = "object-format=blake3 b3pack=v1 chunk-size=65536";

#[derive(Clone, Debug)]
pub struct WireBundle {
    pub capabilities: String,
    pub refs: Vec<(String, B3Oid)>,
    pub pack_bytes: Vec<u8>,
    pub pack_root: B3Oid,
    pub witnesses: Vec<DetachedWitness>,
}

/// Encode refs, objects (packed into a 64 KiB chunk-verified `B3Pack`), and detached witnesses into `b3-wire` v1.
pub fn encode_wire_bundle(
    ctx: &ContextKeys,
    refs: &[(String, B3Oid)],
    objects: &[(B3Kind, B3Oid, Vec<u8>)],
    witnesses: &[DetachedWitness],
) -> Result<(Vec<u8>, B3Oid), String> {
    let (pack_bytes, pack_root) = encode_b3pack(ctx, objects)?;
    let mut out = Vec::with_capacity(64 + pack_bytes.len() + refs.len() * 64 + witnesses.len() * 128);
    out.extend_from_slice(WIRE_MAGIC);
    let caps = WIRE_CAPS.as_bytes();
    out.extend_from_slice(&u32::try_from(caps.len()).unwrap().to_le_bytes());
    out.extend_from_slice(caps);

    out.extend_from_slice(&u32::try_from(refs.len()).unwrap().to_le_bytes());
    for (name, oid) in refs {
        let nb = name.as_bytes();
        out.extend_from_slice(&u32::try_from(nb.len()).unwrap().to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(oid);
    }

    out.extend_from_slice(&u64::try_from(pack_bytes.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&pack_bytes);

    out.extend_from_slice(&u32::try_from(witnesses.len()).unwrap().to_le_bytes());
    for w in witnesses {
        let enc = w.encode(ctx);
        out.extend_from_slice(&u32::try_from(enc.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&enc);
    }
    Ok((out, pack_root))
}

/// Decode and chunk-verify a `b3-wire` v1 bundle before accepting any object or ref.
pub fn decode_and_verify_wire_bundle(raw: &[u8], ctx: &ContextKeys) -> Result<WireBundle, String> {
    let mut off = 0usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8], String> {
        let end = off.checked_add(n).ok_or("wire bundle offset overflow")?;
        if end > raw.len() {
            return Err("truncated b3-wire bundle".into());
        }
        let s = &raw[*off..end];
        *off = end;
        Ok(s)
    };

    if take(&mut off, 8)? != WIRE_MAGIC {
        return Err("bad b3-wire magic (expected BOLTWIR1)".into());
    }
    let cap_len = usize::try_from(u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap())).unwrap();
    let capabilities = std::str::from_utf8(take(&mut off, cap_len)?).map_err(|_| "non-UTF-8 b3-wire capabilities".to_string())?.to_owned();
    if !capabilities.contains("object-format=blake3") {
        return Err(format!("peer does not advertise object-format=blake3: {capabilities:?}"));
    }

    let ref_count = usize::try_from(u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap())).unwrap();
    let mut refs = Vec::with_capacity(ref_count);
    for _ in 0..ref_count {
        let nlen = usize::try_from(u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap())).unwrap();
        let name = std::str::from_utf8(take(&mut off, nlen)?).map_err(|_| "non-UTF-8 ref in b3-wire".to_string())?.to_owned();
        let oid: B3Oid = take(&mut off, 32)?.try_into().unwrap();
        refs.push((name, oid));
    }

    let pack_len = usize::try_from(u64::from_le_bytes(take(&mut off, 8)?.try_into().unwrap())).map_err(|_| "pack length overflow".to_string())?;
    let pack_slice = take(&mut off, pack_len)?;
    let pack_root = verify_pack_bytes_chunks(pack_slice, ctx)?;

    let wit_count = usize::try_from(u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap())).unwrap();
    let mut witnesses = Vec::with_capacity(wit_count);
    for _ in 0..wit_count {
        let wlen = usize::try_from(u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap())).unwrap();
        let wraw = take(&mut off, wlen)?;
        witnesses.push(DetachedWitness::decode(wraw, ctx)?);
    }
    if off != raw.len() {
        return Err("trailing bytes in b3-wire bundle".into());
    }

    Ok(WireBundle { capabilities, refs, pack_bytes: pack_slice.to_vec(), pack_root, witnesses })
}

fn verify_pack_bytes_chunks(raw: &[u8], ctx: &ContextKeys) -> Result<B3Oid, String> {
    if raw.len() < PACK_HEADER_LEN + 4 + PACK_FOOTER_LEN {
        return Err("truncated B3Pack in b3-wire stream".into());
    }
    if &raw[..8] != PACK_MAGIC {
        return Err("bad B3Pack magic in b3-wire stream".into());
    }
    let chunk_size = usize::try_from(u32::from_le_bytes(raw[8..12].try_into().unwrap())).unwrap();
    if chunk_size == 0 || chunk_size != usize::try_from(PACK_CHUNK_SIZE).unwrap() {
        return Err(format!("unexpected B3Pack chunk size {chunk_size}"));
    }
    let ftr = &raw[raw.len() - PACK_FOOTER_LEN..];
    let pack_root: B3Oid = ftr[0..32].try_into().unwrap();
    if &ftr[32..40] != PACK_END_MAGIC {
        return Err("bad B3Pack footer magic in b3-wire stream".into());
    }
    let trailer_off = usize::try_from(u64::from_le_bytes(ftr[40..48].try_into().unwrap())).map_err(|_| "trailer offset overflow".to_string())?;
    if trailer_off < PACK_HEADER_LEN || trailer_off + 4 + PACK_FOOTER_LEN > raw.len() {
        return Err("corrupt B3Pack trailer offset in b3-wire stream".into());
    }
    let chunk_count = usize::try_from(u32::from_le_bytes(raw[trailer_off..trailer_off + 4].try_into().unwrap())).unwrap();
    let expected_chunks = trailer_off.div_ceil(chunk_size).max(1);
    if chunk_count != expected_chunks || trailer_off + 4 + chunk_count * 32 + PACK_FOOTER_LEN != raw.len() {
        return Err("corrupt B3Pack chunk table in b3-wire stream".into());
    }
    let mut stored_hashes = Vec::with_capacity(chunk_count);
    for (ci, (slice, &want)) in
        raw[..trailer_off].chunks(chunk_size).zip(raw[trailer_off + 4..raw.len() - PACK_FOOTER_LEN].as_chunks::<32>().0.iter()).enumerate()
    {
        let actual = ctx.hash_pack_chunk(u64::try_from(ci).unwrap(), slice);
        if actual != want {
            return Err(format!("b3-wire transfer corrupted at 64 KiB chunk #{ci} (expected {}, got {})", to_hex(&want), to_hex(&actual)));
        }
        stored_hashes.push(want);
    }
    let root = compute_chunk_merkle_root(ctx, &stored_hashes);
    if root != pack_root {
        return Err("b3-wire pack Merkle root mismatch".into());
    }
    Ok(pack_root)
}
