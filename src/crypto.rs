use std::path::Path;

use aes::Aes128;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use cipher::block_padding::Pkcs7;
use cipher::{BlockDecryptMut, KeyInit};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use tokio::fs::File;
use tokio::io::AsyncReadExt;

use crate::error::{McloudError, Result};

/// AES-128-ECB key for login payload decryption.
pub const PROD_LOGIN_AES_KEY: &[u8; 16] = b"qPqDw263XgFgL3u8";

type Aes128EcbDec = ecb::Decryptor<Aes128>;

/// Build the `Authorization` header used by China Mobile Cloud Drive desktop clients:
/// `Basic base64("pc:<account>:<token>")`.
pub fn basic_auth_header(account: &str, token: &str) -> String {
    let raw = format!("pc:{account}:{token}");
    format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
}

/// Parse a user-supplied authorization token in any of these formats:
/// - `Basic <base64("pc:<account>:<token>")>`
/// - `<base64("pc:<account>:<token>")>`
/// - `pc:<account>:<token>`
pub fn parse_authorization_token(input: &str) -> Result<(String, String)> {
    let trimmed = input.trim();
    let without_prefix = trimmed
        .strip_prefix("Basic ")
        .or_else(|| trimmed.strip_prefix("basic "))
        .unwrap_or(trimmed)
        .trim();

    let decoded_str = if without_prefix.starts_with("pc:") || without_prefix.starts_with("PC:") {
        without_prefix.to_string()
    } else {
        let bytes = BASE64_STANDARD
            .decode(without_prefix)
            .map_err(|e| McloudError::InvalidSession(format!("invalid Base64 token: {e}")))?;
        String::from_utf8(bytes)
            .map_err(|e| McloudError::InvalidSession(format!("decoded token is not UTF-8: {e}")))?
    };

    let mut parts = decoded_str.splitn(3, ':');
    let _platform = parts.next().unwrap_or("");
    let account = parts.next().unwrap_or("").trim();
    let token = parts.next().unwrap_or("").trim();

    if account.is_empty() || token.is_empty() {
        return Err(McloudError::InvalidSession(
            "expected Basic base64(\"pc:<account>:<token>\") or \"pc:<account>:<token>\""
                .to_string(),
        ));
    }
    Ok((account.to_string(), token.to_string()))
}

/// Extract exact Unix-millisecond expiration timestamp from pipe-delimited desktop/web token
/// (`part[3]` when the token has >= 4 `|`-separated segments and segment 3 is a valid epoch ms).
pub fn extract_token_expiry_ms(token: &str) -> Option<i64> {
    let parts: Vec<&str> = token.split('|').collect();
    if parts.len() >= 4 {
        let raw = parts[3].trim();
        if raw.len() == 13 {
            if let Ok(ms) = raw.parse::<i64>() {
                if ms > 1_500_000_000_000 {
                    return Some(ms);
                }
            }
        }
    }
    None
}

/// Decrypt hex-encoded AES-128-ECB (PKCS7) response payloads from `/user/thirdlogin`.
pub fn decrypt_login_payload_hex(hex_ciphertext: &str) -> Result<String> {
    let mut buf = hex::decode(hex_ciphertext.trim())
        .map_err(|e| McloudError::Crypto(format!("invalid hex ciphertext: {e}")))?;
    if buf.is_empty() || buf.len() % 16 != 0 {
        return Err(McloudError::Crypto(format!(
            "invalid AES block length: {} bytes",
            buf.len()
        )));
    }
    let decryptor = Aes128EcbDec::new(PROD_LOGIN_AES_KEY.into());
    let plain = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|e| McloudError::Crypto(format!("AES-128-ECB decryption failed: {e}")))?;
    String::from_utf8(plain.to_vec())
        .map_err(|e| McloudError::Crypto(format!("decrypted login payload is not valid UTF-8: {e}")))
}

/// Uppercase 32-char MD5 hex digest.
pub fn md5_hex_upper(input: &[u8]) -> String {
    let digest = Md5::digest(input);
    hex::encode_upper(digest)
}

/// Generate a random 32-char uppercase hex GUID.
pub fn random_guid32() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    md5_hex_upper(&bytes)
}

/// Generate a lowercase random hex string for SMS request `random` field.
pub fn random_hex_lower(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Standard FIPS 180-4 SHA-256 initial hash values (H0..H7).
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Standard FIPS 180-4 SHA-256 round constants (K0..K63).
const SHA256_K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Incremental FIPS 180-4 SHA-256 hasher that also exposes the raw `[u32; 8]` compression state
/// at 64-byte block boundaries for China Mobile PDS `parallelUpload` (`parallelHashCtx.h`).
pub struct StatefulSha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for StatefulSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl StatefulSha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress_sha256_block(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            compress_sha256_block(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Snapshot the current `[u32; 8]` SHA-256 compression state (valid when on a 64-byte boundary).
    pub fn current_state(&self) -> Option<[u32; 8]> {
        if self.buf_len == 0 {
            Some(self.state)
        } else {
            None
        }
    }

    pub fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress_sha256_block(&mut self.state, &block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        compress_sha256_block(&mut self.state, &block);

        let mut digest = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        hex::encode(digest)
    }
}

fn compress_sha256_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Compute the full-file lowercase SHA-256 hex digest AND (when `part_size` is provided and
/// 64-byte aligned) capture the intermediate `[u32; 8]` SHA-256 compression state at every part
/// boundary (`part_states[idx]` = state at byte offset `idx * part_size`) in a single file pass.
pub async fn compute_file_sha256_with_part_states(
    path: &Path,
    part_size: Option<u64>,
) -> Result<(String, Vec<[u32; 8]>)> {
    let capture_interval = part_size.filter(|&ps| ps > 0 && ps % 64 == 0);
    let mut file = File::open(path).await?;
    let mut hasher = StatefulSha256::new();
    let mut states: Vec<[u32; 8]> = Vec::new();
    if capture_interval.is_some() {
        states.push(SHA256_IV);
    }

    let mut buf = vec![0u8; 256 * 1024];
    let mut processed: u64 = 0;
    let mut next_boundary: u64 = capture_interval.unwrap_or(u64::MAX);

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let mut slice = &buf[..n];
        while !slice.is_empty() {
            if let Some(interval) = capture_interval {
                let until_boundary = next_boundary.saturating_sub(processed);
                if (slice.len() as u64) >= until_boundary {
                    let take = until_boundary as usize;
                    hasher.update(&slice[..take]);
                    processed += take as u64;
                    slice = &slice[take..];
                    if let Some(st) = hasher.current_state() {
                        states.push(st);
                    }
                    next_boundary = next_boundary.saturating_add(interval);
                    continue;
                }
            }
            hasher.update(slice);
            processed += slice.len() as u64;
            break;
        }
    }

    Ok((hasher.finalize_hex(), states))
}

/// Compute lowercase hex digest of a local file using MD5 or SHA-256.
pub async fn compute_file_hash(path: &Path, algorithm: &str) -> Result<Option<String>> {
    let algo = algorithm.trim().to_ascii_lowercase();
    match algo.as_str() {
        "md5" => {
            let mut file = File::open(path).await?;
            let mut hasher = Md5::new();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(Some(hex::encode(hasher.finalize())))
        }
        "sha256" | "sha-256" => {
            let mut file = File::open(path).await?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(Some(hex::encode(hasher.finalize())))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::BlockEncryptMut;

    type Aes128EcbEnc = ecb::Encryptor<Aes128>;

    #[test]
    fn test_basic_auth_header_and_parse() {
        let header = basic_auth_header("13800138000", "tok_123");
        assert_eq!(header, "Basic cGM6MTM4MDAxMzgwMDA6dG9rXzEyMw==");

        let (acc, tok) = parse_authorization_token(&header).unwrap();
        assert_eq!(acc, "13800138000");
        assert_eq!(tok, "tok_123");

        let (acc2, tok2) = parse_authorization_token("cGM6MTM4MDAxMzgwMDA6dG9rXzEyMw==").unwrap();
        assert_eq!(acc2, "13800138000");
        assert_eq!(tok2, "tok_123");

        let (acc3, tok3) = parse_authorization_token("pc:13800138000:a|b|c|1799244891893|sig").unwrap();
        assert_eq!(acc3, "13800138000");
        assert_eq!(extract_token_expiry_ms(&tok3), Some(1_799_244_891_893));
    }

    #[test]
    fn test_aes_ecb_roundtrip() {
        let sample = br#"{"account":"13800138000","token":"abc","cutoverStatus":1}"#;
        let mut buf = vec![0u8; sample.len() + 16];
        buf[..sample.len()].copy_from_slice(sample);
        let enc = Aes128EcbEnc::new(PROD_LOGIN_AES_KEY.into());
        let ct = enc
            .encrypt_padded_mut::<Pkcs7>(&mut buf, sample.len())
            .expect("encrypt");
        let ct_hex = hex::encode(ct);
        let dec = decrypt_login_payload_hex(&ct_hex).expect("decrypt");
        assert_eq!(dec, std::str::from_utf8(sample).unwrap());
    }

    #[test]
    fn test_md5_hex_upper() {
        assert_eq!(md5_hex_upper(b"hello"), "5D41402ABC4B2A76B9719D911017C592");
    }

    #[tokio::test]
    async fn test_compute_file_hash_md5_and_sha256() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), b"hello world").unwrap();
        let md5 = compute_file_hash(tmp.path(), "md5").await.unwrap().unwrap();
        assert_eq!(md5, "5eb63bbbe01eeed093cb22bb8f5acdc3");
        let sha = compute_file_hash(tmp.path(), "SHA256").await.unwrap().unwrap();
        assert_eq!(
            sha,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        assert_eq!(compute_file_hash(tmp.path(), "unknown").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_stateful_sha256_matches_standard_and_captures_boundaries() {
        for len in [0usize, 1, 55, 56, 63, 64, 65, 119, 120, 128, 192, 257] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
            let expected = hex::encode(Sha256::digest(&payload));
            let mut st = StatefulSha256::new();
            st.update(&payload);
            assert_eq!(st.finalize_hex(), expected, "mismatch at len={len}");
        }

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let data: Vec<u8> = (0..(64 * 7 + 19))
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect();
        std::fs::write(tmp.path(), &data).unwrap();
        let expected_hex = hex::encode(Sha256::digest(&data));
        let (actual_hex, states) = compute_file_sha256_with_part_states(tmp.path(), Some(128))
            .await
            .unwrap();
        assert_eq!(actual_hex, expected_hex);
        assert_eq!(states.len(), 4);
        assert_eq!(states[0], SHA256_IV);

        let mut direct = StatefulSha256::new();
        direct.update(&data[..256]);
        assert_eq!(states[2], direct.current_state().unwrap());
    }
}
