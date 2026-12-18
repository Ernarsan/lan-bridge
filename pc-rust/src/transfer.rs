use std::io::{Read, SeekFrom};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use crate::crypto;
use crate::protocol::{
    validate_filename, ErrorCode, FileDoneStatus, Message, ProtocolError, SecureStream,
    DEFAULT_CHUNK_SIZE, MAX_CHUNK_DATA_LEN,
};

const HASH_BUF_SIZE: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum TransferError {
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid file: {0}")]
    InvalidFile(String),
    #[error("unexpected protocol message: {0}")]
    UnexpectedMessage(String),
    #[error("transfer ID mismatch: expected {expected}, got {got}")]
    TransferIdMismatch { expected: u64, got: u64 },
    #[error("chunk index mismatch: expected {expected}, got {got}")]
    ChunkIndexMismatch { expected: u64, got: u64 },
    #[error("invalid chunk length: expected {expected}, got {got}")]
    InvalidChunkLength { expected: usize, got: usize },
    #[error("invalid resume offset {offset} for file_size={file_size}, chunk_size={chunk_size}")]
    InvalidResumeOffset {
        offset: u64,
        file_size: u64,
        chunk_size: u32,
    },
    #[error("transfer rejected by peer: {0}")]
    Rejected(String),
    #[error("SHA-256 mismatch on chunk {chunk_index}")]
    ChunkHashMismatch { chunk_index: u64 },
    #[error("final file SHA-256 mismatch")]
    FinalHashMismatch,
    #[error("remote error ({code:?}): {message}")]
    RemoteError { code: ErrorCode, message: String },
    #[error("aborted after {chunks_sent} chunk(s) as requested")]
    AbortedForTest { chunks_sent: u64 },
    #[error("peer disconnected before transfer completed")]
    PeerDisconnected,
}

#[derive(Debug, Clone)]
pub struct FileOfferData {
    pub transfer_id: u64,
    pub name: String,
    pub file_size: u64,
    pub chunk_size: u32,
    pub file_sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub struct SendOptions {
    pub chunk_size: u32,
    /// Optional fault-injection hook to simulate an abrupt disconnect after sending `N` chunks.
    pub abort_after_chunks: Option<u64>,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            abort_after_chunks: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TransferReport {
    pub transfer_id: u64,
    pub file_name: String,
    pub file_size: u64,
    pub resume_offset: u64,
    pub bytes_transferred: u64,
    pub chunks_transferred: u64,
    pub file_sha256: [u8; 32],
    pub saved_path: Option<PathBuf>,
}

/// Computes `(file_size, sha256)` by streaming the file in 256 KiB blocks on a blocking thread.
pub async fn hash_file_sha256(path: &Path) -> Result<(u64, [u8; 32]), std::io::Error> {
    let path_owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(&path_owned)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; HASH_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        let digest: [u8; 32] = hasher.finalize().into();
        Ok((total, digest))
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Returns the deterministic `.part` staging path tied to filename + first 8 bytes of `file_sha256`.
pub fn part_file_path(output_dir: &Path, safe_name: &str, file_sha256: &[u8; 32]) -> PathBuf {
    output_dir.join(format!("{}.{}.part", safe_name, hex::encode(&file_sha256[..8])))
}

/// Computes a `chunk_size`-aligned resume offset from an existing `.part` file length.
fn aligned_resume_offset(part_len: u64, file_size: u64, chunk_size: u32) -> u64 {
    let cs = chunk_size as u64;
    if part_len > file_size {
        0
    } else if part_len == file_size && !file_size.is_multiple_of(cs) {
        (file_size / cs) * cs
    } else {
        (part_len / cs) * cs
    }
}

/// Sends a file over an encrypted `SecureStream` with chunked SHA-256 checks and resume support.
pub async fn send_file<S, F>(
    stream: &mut SecureStream<S>,
    path: &Path,
    opts: SendOptions,
    mut on_progress: F,
) -> Result<TransferReport, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(u64, u64, u64),
{
    if opts.chunk_size == 0 || opts.chunk_size > MAX_CHUNK_DATA_LEN {
        return Err(ProtocolError::InvalidField(format!(
            "chunk_size {} out of range 1..={MAX_CHUNK_DATA_LEN}",
            opts.chunk_size
        ))
        .into());
    }

    let meta = tokio::fs::metadata(path).await?;
    if !meta.is_file() {
        return Err(TransferError::InvalidFile(format!(
            "{} is not a regular file",
            path.display()
        )));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            TransferError::InvalidFile(format!("non-UTF8 or missing filename: {}", path.display()))
        })?
        .to_owned();
    validate_filename(&file_name)?;

    let (file_size, file_sha256) = hash_file_sha256(path).await?;
    let transfer_id = OsRng.next_u64();

    stream
        .send_message(&Message::FileOffer {
            transfer_id,
            name: file_name.clone(),
            file_size,
            chunk_size: opts.chunk_size,
            file_sha256,
        })
        .await?;

    let resume_offset = loop {
        match stream.recv_message().await? {
            Some(Message::Ping { timestamp }) => {
                stream.send_message(&Message::Pong { timestamp }).await?;
            }
            Some(Message::FileAccept {
                transfer_id: id,
                accepted,
                resume_offset,
            }) => {
                if id != transfer_id {
                    return Err(TransferError::TransferIdMismatch {
                        expected: transfer_id,
                        got: id,
                    });
                }
                if !accepted {
                    return Err(TransferError::Rejected(format!(
                        "peer declined {file_name}"
                    )));
                }
                if resume_offset > file_size || resume_offset % (opts.chunk_size as u64) != 0 {
                    return Err(TransferError::InvalidResumeOffset {
                        offset: resume_offset,
                        file_size,
                        chunk_size: opts.chunk_size,
                    });
                }
                break resume_offset;
            }
            Some(Message::Error { code, message }) => {
                return Err(TransferError::RemoteError { code, message });
            }
            Some(other) => {
                return Err(TransferError::UnexpectedMessage(format!(
                    "expected FILE_ACCEPT, got {other:?}"
                )));
            }
            None => return Err(TransferError::PeerDisconnected),
        }
    };

    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(resume_offset)).await?;

    let mut offset = resume_offset;
    let mut chunk_index = resume_offset / (opts.chunk_size as u64);
    let mut chunks_sent = 0u64;
    let mut buf = vec![0u8; opts.chunk_size as usize];

    while offset < file_size {
        if opts.abort_after_chunks == Some(chunks_sent) {
            return Err(TransferError::AbortedForTest { chunks_sent });
        }

        let to_read = (file_size - offset).min(opts.chunk_size as u64) as usize;
        file.read_exact(&mut buf[..to_read]).await?;
        let chunk_sha256 = crypto::sha256(&buf[..to_read]);

        stream
            .send_message(&Message::FileChunk {
                transfer_id,
                chunk_index,
                data: buf[..to_read].to_vec(),
                chunk_sha256,
            })
            .await?;

        offset += to_read as u64;
        chunk_index += 1;
        chunks_sent += 1;
        on_progress(offset, file_size, chunk_index);
    }

    loop {
        match stream.recv_message().await? {
            Some(Message::Ping { timestamp }) => {
                stream.send_message(&Message::Pong { timestamp }).await?;
            }
            Some(Message::FileDone {
                transfer_id: id,
                status,
            }) => {
                if id != transfer_id {
                    return Err(TransferError::TransferIdMismatch {
                        expected: transfer_id,
                        got: id,
                    });
                }
                match status {
                    FileDoneStatus::Ok => {
                        return Ok(TransferReport {
                            transfer_id,
                            file_name,
                            file_size,
                            resume_offset,
                            bytes_transferred: offset - resume_offset,
                            chunks_transferred: chunks_sent,
                            file_sha256,
                            saved_path: None,
                        });
                    }
                    FileDoneStatus::HashMismatch => {
                        return Err(TransferError::FinalHashMismatch);
                    }
                }
            }
            Some(Message::Error { code, message }) => {
                return Err(TransferError::RemoteError { code, message });
            }
            Some(other) => {
                return Err(TransferError::UnexpectedMessage(format!(
                    "expected FILE_DONE, got {other:?}"
                )));
            }
            None => return Err(TransferError::PeerDisconnected),
        }
    }
}

/// Receives a file corresponding to `offer` into `output_dir`, validating each chunk's SHA-256
/// and verifying the full-file SHA-256 before atomically renaming the `.part` file.
pub async fn receive_file<S, F>(
    stream: &mut SecureStream<S>,
    offer: FileOfferData,
    output_dir: &Path,
    mut on_progress: F,
) -> Result<TransferReport, TransferError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(u64, u64, u64),
{
    validate_filename(&offer.name)?;
    if offer.chunk_size == 0 || offer.chunk_size > MAX_CHUNK_DATA_LEN {
        return Err(ProtocolError::InvalidField(format!(
            "chunk_size {} out of range 1..={MAX_CHUNK_DATA_LEN}",
            offer.chunk_size
        ))
        .into());
    }

    tokio::fs::create_dir_all(output_dir).await?;
    let part_path = part_file_path(output_dir, &offer.name, &offer.file_sha256);
    let final_path = output_dir.join(&offer.name);

    let mut part_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&part_path)
        .await?;

    let part_len = part_file.metadata().await?.len();
    let resume_offset = aligned_resume_offset(part_len, offer.file_size, offer.chunk_size);
    if part_len != resume_offset {
        part_file.set_len(resume_offset).await?;
    }
    part_file.seek(SeekFrom::Start(resume_offset)).await?;

    stream
        .send_message(&Message::FileAccept {
            transfer_id: offer.transfer_id,
            accepted: true,
            resume_offset,
        })
        .await?;

    let mut bytes_received = resume_offset;
    let mut chunks_received = 0u64;

    while bytes_received < offer.file_size {
        let expected_chunk_index = bytes_received / (offer.chunk_size as u64);
        let expected_len = (offer.file_size - bytes_received).min(offer.chunk_size as u64) as usize;

        match stream.recv_message().await? {
            Some(Message::Ping { timestamp }) => {
                stream.send_message(&Message::Pong { timestamp }).await?;
            }
            Some(Message::FileChunk {
                transfer_id,
                chunk_index,
                data,
                chunk_sha256,
            }) => {
                if transfer_id != offer.transfer_id {
                    return Err(TransferError::TransferIdMismatch {
                        expected: offer.transfer_id,
                        got: transfer_id,
                    });
                }
                if chunk_index != expected_chunk_index {
                    return Err(TransferError::ChunkIndexMismatch {
                        expected: expected_chunk_index,
                        got: chunk_index,
                    });
                }
                if data.len() != expected_len {
                    return Err(TransferError::InvalidChunkLength {
                        expected: expected_len,
                        got: data.len(),
                    });
                }

                let actual_sha = crypto::sha256(&data);
                if actual_sha != chunk_sha256 {
                    let _ = stream
                        .send_message(&Message::Error {
                            code: ErrorCode::BadHash,
                            message: format!("chunk {chunk_index} SHA-256 mismatch"),
                        })
                        .await;
                    return Err(TransferError::ChunkHashMismatch { chunk_index });
                }

                if let Err(err) = part_file.write_all(&data).await {
                    let _ = stream
                        .send_message(&Message::Error {
                            code: ErrorCode::DiskFull,
                            message: format!("disk write failed: {err}"),
                        })
                        .await;
                    return Err(TransferError::Io(err));
                }
                part_file.flush().await?;
                part_file.sync_data().await?;

                bytes_received += data.len() as u64;
                chunks_received += 1;
                on_progress(bytes_received, offer.file_size, chunk_index + 1);
            }
            Some(Message::Error { code, message }) => {
                return Err(TransferError::RemoteError { code, message });
            }
            Some(other) => {
                return Err(TransferError::UnexpectedMessage(format!(
                    "expected FILE_CHUNK, got {other:?}"
                )));
            }
            None => return Err(TransferError::PeerDisconnected),
        }
    }

    // Flush, sync, and explicitly drop the file handle before hashing/renaming/removing on Windows.
    part_file.flush().await?;
    part_file.sync_all().await?;
    drop(part_file);

    let (actual_size, actual_sha256) = hash_file_sha256(&part_path).await?;
    if actual_size != offer.file_size || actual_sha256 != offer.file_sha256 {
        let _ = tokio::fs::remove_file(&part_path).await;
        stream
            .send_message(&Message::FileDone {
                transfer_id: offer.transfer_id,
                status: FileDoneStatus::HashMismatch,
            })
            .await?;
        return Err(TransferError::FinalHashMismatch);
    }

    tokio::fs::rename(&part_path, &final_path).await?;

    stream
        .send_message(&Message::FileDone {
            transfer_id: offer.transfer_id,
            status: FileDoneStatus::Ok,
        })
        .await?;

    Ok(TransferReport {
        transfer_id: offer.transfer_id,
        file_name: offer.name,
        file_size: offer.file_size,
        resume_offset,
        bytes_transferred: bytes_received - resume_offset,
        chunks_transferred: chunks_received,
        file_sha256: offer.file_sha256,
        saved_path: Some(final_path),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_offset_alignment_rules() {
        let cs = 1_048_576u32;
        assert_eq!(aligned_resume_offset(0, 5_500_000, cs), 0);
        assert_eq!(aligned_resume_offset(1_048_576, 5_500_000, cs), 1_048_576);
        assert_eq!(
            aligned_resume_offset(3 * 1_048_576 + 12_345, 5_500_000, cs),
            3 * 1_048_576
        );
        // Oversized partial file resets to 0
        assert_eq!(aligned_resume_offset(6_000_000, 5_500_000, cs), 0);
        // Exact non-multiple match keeps chunk alignment
        assert_eq!(
            aligned_resume_offset(5_500_000, 5_500_000, cs),
            5 * 1_048_576
        );
        // Exact multiple match keeps full size
        assert_eq!(
            aligned_resume_offset(2 * 1_048_576, 2 * 1_048_576, cs),
            2 * 1_048_576
        );
    }
}
