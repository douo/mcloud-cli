use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::header::{RANGE, USER_AGENT};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::client::{extract_xml_tag, ListOptions, McloudClient};
use crate::crypto::compute_file_hash;
use crate::error::{redact_url_host, McloudError, Result};
use crate::models::{DownloadUrlData, FileItem};

const DOWNLOAD_UA: &str = "Mozilla/5.0";
const MIN_PARALLEL_SIZE: u64 = 4 * 1024 * 1024; // 4 MiB
const MAX_RETRIES: usize = 4;

#[derive(Debug, Clone)]
pub struct DownloadConfig {
    pub concurrency: usize,
    pub chunk_size_bytes: u64,
    pub prefer_cdn: bool,
    pub expire_sec: Option<u32>,
    pub resume: bool,
    pub overwrite: bool,
    pub verify_hash: bool,
    pub recursive: bool,
    pub dry_run: bool,
    pub quiet: bool,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            concurrency: 4,
            chunk_size_bytes: 4 * 1024 * 1024,
            prefer_cdn: false,
            expire_sec: None,
            resume: true,
            overwrite: false,
            verify_hash: true,
            recursive: false,
            dry_run: false,
            quiet: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DownloadSummary {
    pub files_downloaded: usize,
    pub files_skipped: usize,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DownloadState {
    file_id: String,
    total_size: u64,
    chunk_size: u64,
    completed: Vec<bool>,
}

/// Sanitize a single remote file or folder name to prevent path traversal on recursive downloads.
pub fn sanitize_remote_name(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(McloudError::UnsafePath(name.to_string()));
    }
    Ok(trimmed)
}

/// Reject any existing symlink along a destination path (prevents symlink escape attacks).
pub fn ensure_no_symlink_in_path(path: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    #[cfg(target_os = "macos")]
    let absolute = {
        let mut resolved = absolute.clone();
        for alias in ["/var", "/tmp", "/etc"] {
            if let Ok(rest) = absolute.strip_prefix(alias) {
                if let Ok(canon) = fs::canonicalize(alias) {
                    resolved = canon.join(rest);
                }
                break;
            }
        }
        resolved
    };

    let mut current = PathBuf::new();
    for comp in absolute.components() {
        if comp == Component::ParentDir {
            return Err(McloudError::UnsafePath(format!(
                "local path must not contain '..': {}",
                path.display()
            )));
        }
        current.push(comp);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(McloudError::UnsafePath(format!(
                    "refusing to write through symlink: {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Probe destination filesystem (case sensitivity / Unicode normalization) for filename collisions
/// before downloading a directory tree, so two distinct remote entries never silently overwrite each other.
fn check_destination_collisions(dest_root: &Path, entries: &[(PathBuf, bool)]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut existing_parent = dest_root;
    loop {
        match fs::metadata(existing_parent) {
            Ok(meta) if meta.is_dir() => break,
            Ok(_) => {
                return Err(McloudError::UnsafePath(format!(
                    "destination conflicts with existing file: {}",
                    existing_parent.display()
                )));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                existing_parent = existing_parent
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
            }
            Err(e) => return Err(e.into()),
        }
    }

    let probe = tempfile::tempdir_in(existing_parent)?;
    for (rel, is_folder) in entries {
        let target = probe.path().join(rel);
        if let Some(p) = target.parent() {
            fs::create_dir_all(p)?;
        }
        let res = if *is_folder {
            fs::create_dir(&target)
        } else {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map(|_| ())
        };
        if let Err(e) = res {
            if e.kind() == ErrorKind::AlreadyExists {
                return Err(McloudError::UnsafePath(format!(
                    "multiple remote entries collide on local filesystem path: {}",
                    dest_root.join(rel).display()
                )));
            }
            return Err(e.into());
        }
    }
    Ok(())
}

/// Plan byte ranges `[start, end]` (inclusive) for a file of `total_size` bytes.
pub fn plan_chunks(total_size: u64, chunk_size: u64) -> Vec<(u64, u64)> {
    if total_size == 0 || chunk_size == 0 {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut offset = 0u64;
    while offset < total_size {
        let end = offset.saturating_add(chunk_size - 1).min(total_size - 1);
        chunks.push((offset, end));
        offset = end + 1;
    }
    chunks
}

pub async fn download_item(
    client: &McloudClient,
    item: &FileItem,
    dest: &Path,
    cfg: &DownloadConfig,
) -> Result<DownloadSummary> {
    if item.is_folder() {
        if !cfg.recursive {
            return Err(McloudError::InvalidTarget(format!(
                "'{}' is a folder; pass -r / --recursive to download folders",
                item.name
            )));
        }
        return download_folder_recursive(client, item, dest, cfg).await;
    }

    let final_path = resolve_single_file_dest(dest, &item.name)?;
    ensure_no_symlink_in_path(&final_path)?;
    let mut summary = DownloadSummary::default();
    download_single_file(client, item, &final_path, cfg, &mut summary).await?;
    Ok(summary)
}

fn resolve_single_file_dest(dest: &Path, remote_name: &str) -> Result<PathBuf> {
    let safe_name = sanitize_remote_name(remote_name)?;
    if dest.exists() && dest.is_dir() {
        return Ok(dest.join(safe_name));
    }
    let raw = dest.to_string_lossy();
    if raw.ends_with('/') || raw.ends_with(std::path::MAIN_SEPARATOR) {
        return Ok(dest.join(safe_name));
    }
    Ok(dest.to_path_buf())
}

async fn download_folder_recursive(
    client: &McloudClient,
    root_folder: &FileItem,
    dest_root: &Path,
    cfg: &DownloadConfig,
) -> Result<DownloadSummary> {
    let base_dir = if root_folder.file_id == "/" {
        dest_root.to_path_buf()
    } else {
        let safe = sanitize_remote_name(&root_folder.name)?;
        if dest_root.exists() && dest_root.is_dir() {
            dest_root.join(safe)
        } else {
            dest_root.to_path_buf()
        }
    };
    ensure_no_symlink_in_path(&base_dir)?;

    // Phase 1: Scan remote tree with cycle detection & collect planned relative paths.
    let mut queue: VecDeque<(String, PathBuf)> = VecDeque::new();
    let mut visited_folders: HashSet<String> = HashSet::new();
    visited_folders.insert(root_folder.file_id.clone());
    queue.push_back((root_folder.file_id.clone(), PathBuf::new()));

    let mut planned_dirs: Vec<PathBuf> = Vec::new();
    let mut planned_files: Vec<(FileItem, PathBuf)> = Vec::new();
    let mut collision_check_list: Vec<(PathBuf, bool)> = Vec::new();

    let list_opts = ListOptions {
        page_size: 200,
        ..Default::default()
    };

    while let Some((folder_id, rel_dir)) = queue.pop_front() {
        let entries = client.list_dir_all(&folder_id, &list_opts).await?;
        for entry in entries {
            let safe_name = sanitize_remote_name(&entry.name)?;
            let rel_child = rel_dir.join(safe_name);
            if entry.is_folder() {
                if !visited_folders.insert(entry.file_id.clone()) {
                    return Err(McloudError::InvalidTarget(format!(
                        "directory cycle detected in remote folder id:{}",
                        entry.file_id
                    )));
                }
                collision_check_list.push((rel_child.clone(), true));
                planned_dirs.push(rel_child.clone());
                queue.push_back((entry.file_id, rel_child));
            } else {
                collision_check_list.push((rel_child.clone(), false));
                planned_files.push((entry, rel_child));
            }
        }
    }

    // Phase 2: Pre-flight collision & symlink validation on local filesystem.
    if !cfg.dry_run {
        check_destination_collisions(&base_dir, &collision_check_list)?;
        fs::create_dir_all(&base_dir)?;
        for rel in &planned_dirs {
            let local_dir = base_dir.join(rel);
            ensure_no_symlink_in_path(&local_dir)?;
            fs::create_dir_all(&local_dir)?;
        }
    }

    // Phase 3: Download files.
    let mut summary = DownloadSummary::default();
    for (entry, rel) in planned_files {
        let child_path = base_dir.join(rel);
        if !cfg.dry_run {
            ensure_no_symlink_in_path(&child_path)?;
        }
        download_single_file(client, &entry, &child_path, cfg, &mut summary).await?;
    }

    Ok(summary)
}

async fn download_single_file(
    client: &McloudClient,
    item: &FileItem,
    final_path: &Path,
    cfg: &DownloadConfig,
    summary: &mut DownloadSummary,
) -> Result<()> {
    if cfg.dry_run {
        println!(
            "[dry-run] {} ({}) -> {}",
            item.name,
            item.size.unwrap_or(0),
            final_path.display()
        );
        summary.files_skipped += 1;
        return Ok(());
    }

    if let Some(parent) = final_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    // Skip if destination already exists with matching size (and hash when verify_hash is on)
    if final_path.exists() && !cfg.overwrite {
        if let Ok(meta) = fs::metadata(final_path) {
            if let Some(expected_size) = item.size {
                if meta.len() == expected_size {
                    let hash_ok = match (
                        cfg.verify_hash,
                        item.content_hash.as_deref(),
                        item.content_hash_algorithm.as_deref(),
                    ) {
                        (true, Some(exp), Some(alg)) if !exp.is_empty() => {
                            match compute_file_hash(final_path, alg).await? {
                                Some(actual) => actual.eq_ignore_ascii_case(exp),
                                None => true,
                            }
                        }
                        _ => true,
                    };
                    if hash_ok {
                        if !cfg.quiet {
                            eprintln!("Skipping existing verified file: {}", final_path.display());
                        }
                        summary.files_skipped += 1;
                        return Ok(());
                    }
                }
            }
        }
    }

    // Handle zero-byte files cleanly without needing a range request
    if item.size == Some(0) {
        fs::File::create(final_path)?;
        if !cfg.quiet {
            eprintln!("Created empty file: {}", final_path.display());
        }
        summary.files_downloaded += 1;
        return Ok(());
    }

    let dl_info = client
        .get_download_url(&item.file_id, cfg.prefer_cdn, cfg.expire_sec)
        .await?;
    let total_size = dl_info.size.or(item.size).unwrap_or(0);
    let expected_hash = dl_info
        .content_hash
        .clone()
        .or_else(|| item.content_hash.clone());
    let expected_alg = dl_info
        .content_hash_algorithm
        .clone()
        .or_else(|| item.content_hash_algorithm.clone());

    let part_path = sidecar_path(final_path, ".mcloud.part");
    let state_path = sidecar_path(final_path, ".mcloud.state.json");

    if !cfg.resume {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&state_path);
    }

    let use_parallel =
        cfg.concurrency > 1 && total_size >= MIN_PARALLEL_SIZE && cfg.chunk_size_bytes > 0;

    let transferred = if use_parallel {
        match download_parallel(
            client,
            &item.file_id,
            &item.name,
            dl_info.clone(),
            total_size,
            &part_path,
            &state_path,
            cfg,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(ParallelFallback::RangeUnsupported) => {
                let _ = fs::remove_file(&state_path);
                let url = dl_info
                    .pick_url(cfg.prefer_cdn)
                    .ok_or_else(|| McloudError::InvalidTarget("missing download URL".into()))?;
                download_streaming(
                    client.transfer_http(),
                    url,
                    &item.name,
                    Some(total_size),
                    &part_path,
                    cfg,
                )
                .await?
            }
            Err(ParallelFallback::Error(e)) => return Err(e),
        }
    } else {
        let url = dl_info
            .pick_url(cfg.prefer_cdn)
            .ok_or_else(|| McloudError::InvalidTarget("missing download URL".into()))?;
        download_streaming(
            client.transfer_http(),
            url,
            &item.name,
            if total_size > 0 {
                Some(total_size)
            } else {
                None
            },
            &part_path,
            cfg,
        )
        .await?
    };

    // Final size check
    let actual_size = fs::metadata(&part_path)?.len();
    if total_size > 0 && actual_size != total_size {
        return Err(McloudError::Io(std::io::Error::other(format!(
            "downloaded size mismatch for {}: expected {} bytes, got {} bytes",
            item.name, total_size, actual_size
        ))));
    }

    // Hash verification
    if cfg.verify_hash {
        if let (Some(exp), Some(alg)) = (expected_hash.as_deref(), expected_alg.as_deref()) {
            if !exp.is_empty() {
                if let Some(actual) = compute_file_hash(&part_path, alg).await? {
                    if !actual.eq_ignore_ascii_case(exp) {
                        return Err(McloudError::IntegrityMismatch {
                            algorithm: alg.to_string(),
                            expected: exp.to_string(),
                            actual,
                        });
                    }
                }
            }
        }
    }

    fs::rename(&part_path, final_path)?;
    let _ = fs::remove_file(&state_path);

    summary.files_downloaded += 1;
    summary.bytes_transferred += transferred;
    Ok(())
}

/// Download a direct URL (used by Family Cloud downloads too).
pub async fn download_direct_url(
    http: &reqwest::Client,
    url: &str,
    display_name: &str,
    expected_size: Option<u64>,
    final_path: &Path,
    cfg: &DownloadConfig,
) -> Result<u64> {
    ensure_no_symlink_in_path(final_path)?;
    if let Some(parent) = final_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let part_path = sidecar_path(final_path, ".mcloud.part");
    if !cfg.resume {
        let _ = fs::remove_file(&part_path);
    }
    let bytes = download_streaming(http, url, display_name, expected_size, &part_path, cfg).await?;
    fs::rename(&part_path, final_path)?;
    Ok(bytes)
}

enum ParallelFallback {
    RangeUnsupported,
    Error(McloudError),
}

impl From<McloudError> for ParallelFallback {
    fn from(e: McloudError) -> Self {
        ParallelFallback::Error(e)
    }
}

impl From<std::io::Error> for ParallelFallback {
    fn from(e: std::io::Error) -> Self {
        ParallelFallback::Error(McloudError::Io(e))
    }
}

#[allow(clippy::too_many_arguments)]
async fn download_parallel(
    client: &McloudClient,
    file_id: &str,
    display_name: &str,
    initial_dl: DownloadUrlData,
    total_size: u64,
    part_path: &Path,
    state_path: &Path,
    cfg: &DownloadConfig,
) -> std::result::Result<u64, ParallelFallback> {
    let chunks = plan_chunks(total_size, cfg.chunk_size_bytes);
    let num_chunks = chunks.len();

    let mut state = load_valid_state(
        state_path,
        part_path,
        file_id,
        total_size,
        cfg.chunk_size_bytes,
    )
    .unwrap_or_else(|| DownloadState {
        file_id: file_id.to_string(),
        total_size,
        chunk_size: cfg.chunk_size_bytes,
        completed: vec![false; num_chunks],
    });
    if state.completed.len() != num_chunks {
        state.completed = vec![false; num_chunks];
    }

    {
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(part_path)?;
        if f.metadata()?.len() != total_size {
            f.set_len(total_size)?;
        }
    }

    let already_done: u64 = chunks
        .iter()
        .enumerate()
        .filter(|(i, _)| state.completed[*i])
        .map(|(_, (s, e))| e - s + 1)
        .sum();

    let pb = make_progress_bar(display_name, Some(total_size), already_done, cfg.quiet);

    let pending: VecDeque<(usize, u64, u64)> = chunks
        .iter()
        .enumerate()
        .filter(|(i, _)| !state.completed[*i])
        .map(|(i, &(s, e))| (i, s, e))
        .collect();

    if pending.is_empty() {
        pb.finish_and_clear();
        return Ok(0);
    }

    let initial_url = initial_dl
        .pick_url(cfg.prefer_cdn)
        .ok_or_else(|| McloudError::InvalidTarget("missing download URL".into()))?
        .to_string();

    let queue = Arc::new(Mutex::new(pending));
    let state_arc = Arc::new(Mutex::new(state));
    let url_arc = Arc::new(Mutex::new(initial_url));
    let transferred_arc = Arc::new(Mutex::new(0u64));
    let worker_count = cfg.concurrency.min(num_chunks).max(1);

    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let client_c = client.clone();
        let file_id_c = file_id.to_string();
        let queue_c = Arc::clone(&queue);
        let state_c = Arc::clone(&state_arc);
        let url_c = Arc::clone(&url_arc);
        let transferred_c = Arc::clone(&transferred_arc);
        let part_path_c = part_path.to_path_buf();
        let state_path_c = state_path.to_path_buf();
        let pb_c = pb.clone();
        let prefer_cdn = cfg.prefer_cdn;
        let expire_sec = cfg.expire_sec;

        handles.push(tokio::spawn(async move {
            loop {
                let job = {
                    let mut q = queue_c.lock().await;
                    q.pop_front()
                };
                let Some((chunk_idx, start, end)) = job else {
                    break;
                };

                let expected_len = (end - start + 1) as usize;
                let mut last_err: Option<McloudError> = None;
                let mut chunk_data: Option<Vec<u8>> = None;
                let mut refreshed_url_once = false;

                for attempt in 0..MAX_RETRIES {
                    let current_url = url_c.lock().await.clone();
                    let host_only = redact_url_host(&current_url);
                    let range_hdr = format!("bytes={start}-{end}");
                    let resp_res = client_c
                        .transfer_http()
                        .get(&current_url)
                        .header(USER_AGENT, DOWNLOAD_UA)
                        .header(RANGE, &range_hdr)
                        .send()
                        .await;

                    match resp_res {
                        Ok(resp) => {
                            let status = resp.status();
                            if status == StatusCode::OK {
                                return Err(ParallelFallback::RangeUnsupported);
                            }
                            if (status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN)
                                && !refreshed_url_once
                            {
                                refreshed_url_once = true;
                                if let Ok(fresh) = client_c
                                    .get_download_url(&file_id_c, prefer_cdn, expire_sec)
                                    .await
                                {
                                    if let Some(fresh_url) = fresh.pick_url(prefer_cdn) {
                                        *url_c.lock().await = fresh_url.to_string();
                                        continue;
                                    }
                                }
                                let err_body = resp.text().await.unwrap_or_default();
                                last_err = Some(McloudError::HttpStatus {
                                    host: host_only,
                                    status: status.as_u16(),
                                    body: format_storage_error(&err_body, "download URL expired or forbidden"),
                                });
                                break;
                            } else if status == StatusCode::PARTIAL_CONTENT {
                                let mut buf = Vec::with_capacity(expected_len);
                                let mut stream = resp.bytes_stream();
                                let mut stream_err = None;
                                while let Some(piece) = stream.next().await {
                                    match piece {
                                        Ok(bytes) => {
                                            pb_c.inc(bytes.len() as u64);
                                            buf.extend_from_slice(&bytes);
                                        }
                                        Err(e) => {
                                            stream_err = Some(McloudError::Network(e.without_url()));
                                            break;
                                        }
                                    }
                                }
                                if let Some(err) = stream_err {
                                    pb_c.set_position(
                                        pb_c.position().saturating_sub(buf.len() as u64),
                                    );
                                    last_err = Some(err);
                                } else if buf.len() != expected_len {
                                    pb_c.set_position(
                                        pb_c.position().saturating_sub(buf.len() as u64),
                                    );
                                    last_err = Some(McloudError::Io(std::io::Error::new(
                                        ErrorKind::UnexpectedEof,
                                        format!(
                                            "short range read for chunk {chunk_idx}: expected {expected_len}, got {}",
                                            buf.len()
                                        ),
                                    )));
                                } else {
                                    chunk_data = Some(buf);
                                    break;
                                }
                            } else {
                                let err_body = resp.text().await.unwrap_or_default();
                                let err = McloudError::HttpStatus {
                                    host: host_only,
                                    status: status.as_u16(),
                                    body: format_storage_error(
                                        &err_body,
                                        &format!("unexpected HTTP status on range {range_hdr}"),
                                    ),
                                };
                                let transient = err.is_transient();
                                last_err = Some(err);
                                if !transient {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            let err = McloudError::Network(e.without_url());
                            let transient = err.is_transient();
                            last_err = Some(err);
                            if !transient {
                                break;
                            }
                        }
                    }

                    if attempt + 1 < MAX_RETRIES {
                        tokio::time::sleep(Duration::from_millis(500 * (1u64 << attempt))).await;
                    }
                }

                let data = match chunk_data {
                    Some(d) => d,
                    None => {
                        return Err(ParallelFallback::Error(last_err.unwrap_or_else(|| {
                            McloudError::Io(std::io::Error::other(format!(
                                "chunk {chunk_idx} failed after retries"
                            )))
                        })));
                    }
                };

                let p_write = part_path_c.clone();
                let written_len = data.len() as u64;
                tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                    let mut f = OpenOptions::new().write(true).open(&p_write)?;
                    f.seek(SeekFrom::Start(start))?;
                    f.write_all(&data)?;
                    Ok(())
                })
                .await
                .map_err(|e| McloudError::Io(std::io::Error::other(e.to_string())))??;

                *transferred_c.lock().await += written_len;

                let mut st = state_c.lock().await;
                st.completed[chunk_idx] = true;
                let _ = save_state(&state_path_c, &st);
            }
            Ok::<(), ParallelFallback>(())
        }));
    }

    for h in handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                pb.abandon();
                return Err(e);
            }
            Err(join_err) => {
                pb.abandon();
                return Err(ParallelFallback::Error(McloudError::Io(
                    std::io::Error::other(format!("worker panicked: {join_err}")),
                )));
            }
        }
    }

    pb.finish_with_message(format!("done: {display_name}"));
    let transferred = *transferred_arc.lock().await;
    Ok(transferred)
}

async fn download_streaming(
    http: &reqwest::Client,
    url: &str,
    display_name: &str,
    expected_size: Option<u64>,
    part_path: &Path,
    cfg: &DownloadConfig,
) -> Result<u64> {
    let host_only = redact_url_host(url);
    let existing_len = if cfg.resume && part_path.exists() {
        fs::metadata(part_path)?.len()
    } else {
        0
    };

    if let Some(exp) = expected_size {
        if existing_len == exp && exp > 0 {
            return Ok(0);
        }
    }

    let mut req = http.get(url).header(USER_AGENT, DOWNLOAD_UA);
    let mut resume_from = 0u64;
    if existing_len > 0 && expected_size.map_or(true, |exp| existing_len < exp) {
        req = req.header(RANGE, format!("bytes={existing_len}-"));
        resume_from = existing_len;
    }

    let resp = req
        .send()
        .await
        .map_err(|e| McloudError::Network(e.without_url()))?;
    let status = resp.status();
    if status != StatusCode::OK && status != StatusCode::PARTIAL_CONTENT {
        let err_body = resp.text().await.unwrap_or_default();
        return Err(McloudError::HttpStatus {
            host: host_only,
            status: status.as_u16(),
            body: format_storage_error(&err_body, "download request failed"),
        });
    }

    let append_mode = resume_from > 0 && status == StatusCode::PARTIAL_CONTENT;
    let total_size = expected_size.or_else(|| {
        resp.content_length()
            .map(|cl| if append_mode { cl + resume_from } else { cl })
    });

    let mut file = if append_mode {
        tokio::fs::OpenOptions::new()
            .append(true)
            .open(part_path)
            .await?
    } else {
        tokio::fs::File::create(part_path).await?
    };

    let pb = make_progress_bar(
        display_name,
        total_size,
        if append_mode { resume_from } else { 0 },
        cfg.quiet,
    );

    let mut stream = resp.bytes_stream();
    let mut written = 0u64;
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| McloudError::Network(e.without_url()))?;
        tokio::io::AsyncWriteExt::write_all(&mut file, &bytes).await?;
        written += bytes.len() as u64;
        pb.inc(bytes.len() as u64);
    }
    tokio::io::AsyncWriteExt::flush(&mut file).await?;
    pb.finish_with_message(format!("done: {display_name}"));
    Ok(written)
}

/// Extract clean S3/OSS XML error details (`<Code>`, `<Message>`, `<RequestId>`) without leaking URLs.
pub fn format_storage_error(raw_body: &str, fallback: &str) -> String {
    let trimmed = raw_body.trim();
    if trimmed.contains("<Error>") {
        let code = extract_xml_tag(trimmed, "Code");
        let msg = extract_xml_tag(trimmed, "Message");
        let req_id = extract_xml_tag(trimmed, "RequestId");
        let mut parts = Vec::new();
        if let Some(c) = code {
            parts.push(format!("code={c}"));
        }
        if let Some(m) = msg {
            parts.push(m);
        }
        if let Some(r) = req_id {
            parts.push(format!("requestId={r}"));
        }
        if !parts.is_empty() {
            return parts.join(" | ");
        }
    }
    fallback.to_string()
}

fn load_valid_state(
    state_path: &Path,
    part_path: &Path,
    file_id: &str,
    total_size: u64,
    chunk_size: u64,
) -> Option<DownloadState> {
    if !state_path.exists() || !part_path.exists() {
        return None;
    }
    if fs::metadata(part_path).ok()?.len() != total_size {
        return None;
    }
    let text = fs::read_to_string(state_path).ok()?;
    let state: DownloadState = serde_json::from_str(&text).ok()?;
    if state.file_id == file_id && state.total_size == total_size && state.chunk_size == chunk_size
    {
        Some(state)
    } else {
        None
    }
}

fn save_state(state_path: &Path, state: &DownloadState) -> Result<()> {
    let json = serde_json::to_string(state)?;
    fs::write(state_path, json)?;
    Ok(())
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn make_progress_bar(name: &str, total: Option<u64>, initial: u64, quiet: bool) -> ProgressBar {
    if quiet {
        return ProgressBar::hidden();
    }
    let pb = match total {
        Some(len) => ProgressBar::new(len),
        None => ProgressBar::new_spinner(),
    };
    let style = match total {
        Some(_) => ProgressStyle::with_template(
            "{msg} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
        )
        .unwrap()
        .progress_chars("=> "),
        None => ProgressStyle::with_template("{spinner:.green} {msg} {bytes} ({bytes_per_sec})")
            .unwrap(),
    };
    pb.set_style(style);
    pb.set_message(name.to_string());
    if initial > 0 {
        pb.set_position(initial);
    }
    pb
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plan_chunks() {
        assert_eq!(plan_chunks(0, 1024), vec![]);
        assert_eq!(plan_chunks(10, 4), vec![(0, 3), (4, 7), (8, 9)]);
        assert_eq!(plan_chunks(8, 4), vec![(0, 3), (4, 7)]);
        assert_eq!(plan_chunks(3, 100), vec![(0, 2)]);
    }

    #[test]
    fn test_sanitize_remote_name() {
        assert_eq!(sanitize_remote_name("report.pdf").unwrap(), "report.pdf");
        assert!(sanitize_remote_name("..").is_err());
        assert!(sanitize_remote_name(".").is_err());
        assert!(sanitize_remote_name("a/b").is_err());
        assert!(sanitize_remote_name("a\\b").is_err());
        assert!(sanitize_remote_name("").is_err());
    }

    #[test]
    fn test_format_storage_error_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Request has expired</Message><RequestId>REQ-42</RequestId></Error>"#;
        let msg = format_storage_error(xml, "fallback");
        assert!(msg.contains("code=AccessDenied"));
        assert!(msg.contains("Request has expired"));
        assert!(msg.contains("requestId=REQ-42"));
    }

    #[cfg(unix)]
    #[test]
    fn test_ensure_no_symlink_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(ensure_no_symlink_in_path(&link.join("file.bin")).is_err());
        assert!(ensure_no_symlink_in_path(&real.join("file.bin")).is_ok());
    }
}
