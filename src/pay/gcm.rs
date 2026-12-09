use cipher::{consts::U16, BlockCipher, BlockEncrypt, InnerIvInit, StreamCipher, StreamCipherSeek};
use ghash::{
    universal_hash::{KeyInit, UniversalHash},
    Block, GHash,
};
use subtle::ConstantTimeEq;
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
};
use zeroize::Zeroizing;

use super::PayError;

const TAG_LEN: usize = 16;
const CHUNK_LEN: usize = 64 * 1024;
// SP 800-38D limits plaintext to 2^39 - 256 bits for a single GCM invocation.
const MAX_BYTES: u64 = (1 << 36) - 32;

/// GCM with empty AAD, for a binary ciphertext followed by its full 16-byte tag.
/// The destination must be a private staging file; its contents must not be read
/// or exposed until this returns success.
pub(super) async fn open_to_file<C>(
    cipher: C,
    nonce: &[u8],
    mut reader: impl AsyncRead + Unpin,
    file: &mut File,
) -> Result<(), PayError>
where
    C: BlockEncrypt + BlockCipher<BlockSize = U16>,
{
    let mut hash_key = Zeroizing::new([0u8; TAG_LEN]);
    cipher.encrypt_block(Block::from_mut_slice(&mut hash_key[..]));
    let mut hash = GHash::new(Block::from_slice(&hash_key[..]));

    // SP 800-38D §7.1: J0 is IV || 1 for a 96-bit nonce, otherwise GHASH(IV || pad || len(IV)).
    let mut j0 = Block::default();
    if nonce.len() == 12 {
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
    } else {
        let mut iv_hash = hash.clone();
        iv_hash.update_padded(nonce);
        iv_hash.update(&[length_block(nonce.len() as u64)]);
        j0 = iv_hash.finalize();
    }
    let mut tag_mask = Zeroizing::new(<[u8; TAG_LEN]>::from(j0));
    cipher.encrypt_block(Block::from_mut_slice(&mut tag_mask[..]));
    let mut counter = ctr::Ctr32BE::from_core(ctr::CtrCore::inner_iv_init(cipher, &j0));
    counter.seek(TAG_LEN as u64); // Start at inc32(J0), as specified by GCM.

    let mut buffer = Zeroizing::new(vec![0; CHUNK_LEN + TAG_LEN]);
    let mut total = 0u64;
    let mut filled = 0;
    loop {
        while filled < buffer.len() {
            let n = reader
                .read(&mut buffer[filled..])
                .await
                .map_err(|_| PayError::FileIo)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        let data_len = filled.checked_sub(TAG_LEN).ok_or(PayError::Crypto)?;
        total += data_len as u64;
        if total > MAX_BYTES {
            return Err(PayError::Crypto);
        }

        // Every nonfinal chunk is block-aligned; only the final chunk can add padding.
        hash.update_padded(&buffer[..data_len]);
        counter
            .try_apply_keystream(&mut buffer[..data_len])
            .map_err(|_| PayError::Crypto)?;
        file.write_all(&buffer[..data_len])
            .await
            .map_err(|_| PayError::FileIo)?;
        if filled < buffer.len() {
            hash.update(&[length_block(total)]);
            let mut tag = hash.finalize();
            for (byte, mask) in tag.iter_mut().zip(tag_mask.iter()) {
                *byte ^= mask;
            }
            return if bool::from(tag.as_slice().ct_eq(&buffer[data_len..filled])) {
                Ok(())
            } else {
                Err(PayError::Crypto)
            };
        }

        // Until EOF the last 16 bytes could be the tag. Carry them into the next chunk.
        buffer.copy_within(data_len..filled, 0);
        filled = TAG_LEN;
    }
}

fn length_block(bytes: u64) -> Block {
    let mut block = Block::default();
    block[8..].copy_from_slice(&(bytes * 8).to_be_bytes());
    block
}
