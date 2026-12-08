use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream;
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, ORIGIN, REFERER};
use reqwest::Body;
use serde_json::{json, Value};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{Mutex, Notify};
use tokio::time::timeout;

use crate::client::McloudClient;
use crate::crypto::{compute_file_hash, compute_file_sha256_with_part_states};
use crate::downloader::{format_storage_error, sanitize_remote_name};
use crate::error::{redact_url_host, McloudError, Result};

const UPLOAD_PARTS_PER_REQUEST: usize = 100;
const UPLOAD_STREAM_BUF_SIZE: usize = 256 * 1024;
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const UPLOAD_PART_MAX_RETRIES: usize = 4;
pub const MIN_UPLOAD_PART_SIZE: u64 = 5 * 1024 * 1024;
pub const MAX_UPLOAD_PART_SIZE: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenameMode {
    #[default]
    Refuse,
    AutoRename,
    ForceRename,
}

impl RenameMode {
    pub fn as_api_str(self) -> &'static str {
        match self {
            RenameMode::Refuse => "refuse",
            RenameMode::AutoRename => "auto_rename",
            RenameMode::ForceRename => "force_rename",
        }
    }
}

#[derive(Debug, Clone)]
pub struct UploadConfig {
    pub concurrency: usize,
    pub custom_part_size: Option<u64>,
    pub rename_mode: RenameMode,
    pub recursive: bool,
    pub dry_run: bool,
    pub quiet: bool,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            concurrency: 3,
            custom_part_size: None,
            rename_mode: RenameMode::Refuse,
            recursive: false,
            dry_run: false,
            quiet: false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct UploadSummary {
    pub files_uploaded: usize,
    pub files_rapid_uploaded: usize,
    pub files_skipped: usize,
    pub dirs_created: usize,
    pub files_failed: usize,
    pub bytes_uploaded: u64,
}

#[derive(Debug, Clone)]
pub struct UploadedFileResult {
    pub file_id: String,
    pub remote_name: String,
    pub size: u64,
    pub rapid_upload: bool,
    pub reused_existing: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct UploadLayout {
    pub file_size: u64,
    pub part_size: u64,
    pub part_count: usize,
}

impl UploadLayout {
    pub fn new(file_size: u64, custom_part_size: Option<u64>) -> Result<Self> {
        let part_size = match custom_part_size {
            Some(sz) if (MIN_UPLOAD_PART_SIZE..=MAX_UPLOAD_PART_SIZE).contains(&sz) => sz,
            Some(sz) if sz < MIN_UPLOAD_PART_SIZE => {
                return Err(McloudError::InvalidTarget(format!(
                    "upload part size ({sz} bytes) is below server multipart minimum (5 MiB)"
                )))
            }
            Some(sz) => {
                return Err(McloudError::InvalidTarget(format!(
                    "upload part size ({sz} bytes) exceeds maximum supported size (512 MiB)"
                )))
            }
            None => default_part_size(file_size),
        };
        // 0-byte files require a single part entry with partSize=0.
        let part_count_u64 = if file_size == 0 {
            1
        } else {
            file_size.div_ceil(part_size)
        };
        if part_count_u64 > 10_000 {
            return Err(McloudError::InvalidTarget(format!(
                "file requires {part_count_u64} parts (max 10000); increase --part-mib"
            )));
        }
        Ok(Self {
            file_size,
            part_size,
            part_count: part_count_u64 as usize,
        })
    }

    pub fn part_offset_and_size(&self, index: usize) -> (u64, u64) {
        let offset = (index as u64) * self.part_size;
        let size = self.part_size.min(self.file_size.saturating_sub(offset));
        (offset, size)
    }

    pub fn build_part_infos(
        &self,
        start_index: usize,
        end_index: usize,
        parallel_states: Option<&[[u32; 8]]>,
    ) -> Vec<Value> {
        (start_index..end_index)
            .map(|idx| {
                let (offset, size) = self.part_offset_and_size(idx);
                if let Some(states) = parallel_states {
                    if idx == 0 {
                        json!({
                            "partNumber": 1,
                            "partSize": size,
                        })
                    } else {
                        // parallelUpload=true carries per-part SHA-256 intermediate state (h + partOffset).
                        json!({
                            "partNumber": (idx + 1) as i32,
                            "partSize": size,
                            "partOffset": offset,
                            "parallelHashCtx": {
                                "h": states[idx],
                                "partOffset": offset,
                            },
                        })
                    }
                } else {
                    json!({
                        "partNumber": (idx + 1) as i32,
                        "partSize": size,
                        "parallelHashCtx": { "partOffset": offset },
                    })
                }
            })
            .collect()
    }
}

/// Default part sizing: 100 MiB (<= 30 GiB), 512 MiB (> 30 GiB).
pub fn default_part_size(file_size: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    if file_size > 30 * GIB {
        512 * 1024 * 1024
    } else {
        100 * 1024 * 1024
    }
}

/// Upload a local file or directory (with `-r`) into `remote_dir_path` (or `id:<folderId>`).
pub async fn upload_path(
    client: &McloudClient,
    local_path: &Path,
    remote_dir_spec: &str,
    cfg: &UploadConfig,
) -> Result<UploadSummary> {
    let meta = fs::symlink_metadata(local_path)?;
    if meta.file_type().is_symlink() {
        return Err(McloudError::UnsafePath(format!(
            "refusing to upload symlink directly: {}",
            local_path.display()
        )));
    }

    if meta.is_dir() {
        if !cfg.recursive {
            return Err(McloudError::InvalidTarget(format!(
                "'{}' is a directory; pass -r / --recursive to upload directories",
                local_path.display()
            )));
        }
        return upload_directory_recursive(client, local_path, remote_dir_spec, cfg).await;
    }

    if !meta.is_file() {
        return Err(McloudError::InvalidTarget(format!(
            "unsupported local file type: {}",
            local_path.display()
        )));
    }

    let target = client.resolve_target(remote_dir_spec).await?;
    if !target.item.is_folder() {
        return Err(McloudError::InvalidTarget(format!(
            "remote destination '{}' is not a folder",
            target.display_path
        )));
    }

    let file_name = local_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| McloudError::UnsafePath(local_path.display().to_string()))?;
    let safe_name = sanitize_remote_name(file_name)?;

    let mut summary = UploadSummary::default();
    if cfg.dry_run {
        println!(
            "[dry-run] {} ({} bytes) -> {}/{}",
            local_path.display(),
            meta.len(),
            target.display_path.trim_end_matches('/'),
            safe_name
        );
        return Ok(summary);
    }

    let res = upload_single_file(client, local_path, &target.item.file_id, safe_name, cfg).await?;
    if !cfg.quiet {
        let mode_tag = if res.reused_existing {
            "Skipped (already exists)"
        } else if res.rapid_upload {
            "Rapid-uploaded"
        } else {
            "Uploaded"
        };
        println!(
            "{mode_tag} {}/{} (id:{})",
            target.display_path.trim_end_matches('/'),
            res.remote_name,
            res.file_id
        );
    }
    if res.reused_existing {
        summary.files_skipped += 1;
    } else if res.rapid_upload {
        summary.files_rapid_uploaded += 1;
    } else {
        summary.files_uploaded += 1;
        summary.bytes_uploaded += res.size;
    }
    Ok(summary)
}

async fn upload_directory_recursive(
    client: &McloudClient,
    local_root: &Path,
    remote_dir_spec: &str,
    cfg: &UploadConfig,
) -> Result<UploadSummary> {
    // Trailing slash (e.g. `./photos/`) uploads contents directly into remote_dir_spec;
    // without trailing slash (`./photos`), creates `<remote_dir_spec>/photos`.
    let raw_local = local_root.to_string_lossy();
    let contents_only =
        raw_local.ends_with('/') || raw_local.ends_with(std::path::MAIN_SEPARATOR);

    let (base_remote_id, base_remote_display) = if remote_dir_spec.trim().starts_with("id:") {
        let resolved = client.resolve_target(remote_dir_spec).await?;
        if !resolved.item.is_folder() {
            return Err(McloudError::InvalidTarget(format!(
                "remote destination '{}' is not a folder",
                resolved.display_path
            )));
        }
        (resolved.item.file_id, resolved.display_path)
    } else if cfg.dry_run {
        let norm = remote_dir_spec.trim().trim_end_matches('/');
        (
            "dry-run".to_string(),
            if norm.is_empty() {
                "/".to_string()
            } else {
                norm.to_string()
            },
        )
    } else {
        client.ensure_remote_dir(remote_dir_spec, true).await?
    };

    let mut summary = UploadSummary::default();
    let (target_root_id, target_root_display) = if contents_only {
        (base_remote_id, base_remote_display)
    } else {
        let dir_name = local_root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| McloudError::UnsafePath(local_root.display().to_string()))?;
        let safe_dir = sanitize_remote_name(dir_name)?;
        let disp = format!("{}/{}", base_remote_display.trim_end_matches('/'), safe_dir);
        if cfg.dry_run {
            println!("[dry-run] mkdir {disp}");
            ("dry-run".to_string(), disp)
        } else {
            let id = ensure_child_folder(client, &base_remote_id, safe_dir).await?;
            summary.dirs_created += 1;
            (id, disp)
        }
    };

    let mut queue: VecDeque<(PathBuf, String, String)> = VecDeque::new();
    queue.push_back((local_root.to_path_buf(), target_root_id, target_root_display));

    while let Some((cur_local, cur_remote_id, cur_remote_disp)) = queue.pop_front() {
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(&cur_local)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                if !cfg.quiet {
                    eprintln!("Skipping symlink: {}", path.display());
                }
                continue;
            }
            let name_os = entry.file_name();
            let Some(name_str) = name_os.to_str() else {
                return Err(McloudError::UnsafePath(path.display().to_string()));
            };
            let safe_name = sanitize_remote_name(name_str)?;
            let child_disp = format!("{}/{}", cur_remote_disp.trim_end_matches('/'), safe_name);

            if meta.is_dir() {
                if cfg.dry_run {
                    println!("[dry-run] mkdir {child_disp}");
                    queue.push_back((path, "dry-run".to_string(), child_disp));
                } else {
                    let child_id = ensure_child_folder(client, &cur_remote_id, safe_name).await?;
                    summary.dirs_created += 1;
                    queue.push_back((path, child_id, child_disp));
                }
            } else if meta.is_file() {
                if cfg.dry_run {
                    println!(
                        "[dry-run] {} ({} bytes) -> {}",
                        path.display(),
                        meta.len(),
                        child_disp
                    );
                    continue;
                }
                match upload_single_file(client, &path, &cur_remote_id, safe_name, cfg).await {
                    Ok(res) => {
                        if !cfg.quiet {
                            let mode_tag = if res.reused_existing {
                                "Skipped (already exists)"
                            } else if res.rapid_upload {
                                "Rapid-uploaded"
                            } else {
                                "Uploaded"
                            };
                            println!(
                                "{mode_tag} {}/{} (id:{})",
                                cur_remote_disp.trim_end_matches('/'),
                                res.remote_name,
                                res.file_id
                            );
                        }
                        if res.reused_existing {
                            summary.files_skipped += 1;
                        } else if res.rapid_upload {
                            summary.files_rapid_uploaded += 1;
                        } else {
                            summary.files_uploaded += 1;
                            summary.bytes_uploaded += res.size;
                        }
                    }
                    Err(err) => {
                        summary.files_failed += 1;
                        eprintln!("Failed to upload {} -> {}: {err}", path.display(), child_disp);
                    }
                }
            }
        }
    }

    Ok(summary)
}

async fn ensure_child_folder(
    client: &McloudClient,
    parent_id: &str,
    name: &str,
) -> Result<String> {
    let entries = client
        .list_dir_all(
            parent_id,
            &crate::client::ListOptions {
                page_size: 200,
                ..Default::default()
            },
        )
        .await?;
    if let Some(existing) = entries.into_iter().find(|it| it.name == name) {
        if !existing.is_folder() {
            return Err(McloudError::InvalidTarget(format!(
                "remote entry '{name}' already exists as a file"
            )));
        }
        return Ok(existing.file_id);
    }
    let created = client.create_folder(parent_id, name, "refuse").await?;
    created
        .file_id
        .filter(|id| !id.is_empty() && id != "/")
        .ok_or_else(|| McloudError::Api {
            endpoint: "personal".to_string(),
            code: "EMPTY_ID".to_string(),
            message: format!("folder creation did not return fileId for '{name}'"),
        })
}

pub async fn upload_single_file(
    client: &McloudClient,
    local_path: &Path,
    parent_file_id: &str,
    remote_name: &str,
    cfg: &UploadConfig,
) -> Result<UploadedFileResult> {
    let meta = fs::metadata(local_path)?;
    let file_size = meta.len();
    let layout = UploadLayout::new(file_size, cfg.custom_part_size)?;

    if !cfg.quiet {
        eprintln!("Hashing {remote_name} (SHA-256)...");
    }
    let use_parallel = cfg.concurrency > 1 && layout.part_count > 1 && layout.part_size % 64 == 0;
    let (sha256_hex, parallel_states_vec) = if use_parallel {
        compute_file_sha256_with_part_states(local_path, Some(layout.part_size)).await?
    } else {
        let h = compute_file_hash(local_path, "sha256")
            .await?
            .ok_or_else(|| McloudError::Crypto("SHA-256 hash computation failed".into()))?;
        (h, Vec::new())
    };
    let parallel_states: Option<&[[u32; 8]]> = if use_parallel && parallel_states_vec.len() >= layout.part_count {
        Some(&parallel_states_vec)
    } else {
        None
    };
    let effective_parallel = parallel_states.is_some();
    let content_type = guess_content_type(local_path);

    let first_batch_end = layout.part_count.min(UPLOAD_PARTS_PER_REQUEST);
    let first_part_infos = layout.build_part_infos(0, first_batch_end, parallel_states);

    let created = client
        .create_file_upload(
            parent_file_id,
            remote_name,
            file_size,
            &sha256_hex,
            content_type,
            effective_parallel,
            &first_part_infos,
            cfg.rename_mode.as_api_str(),
        )
        .await?;

    let file_id = created
        .file_id
        .filter(|id| !id.is_empty() && id != "/")
        .ok_or_else(|| McloudError::Api {
            endpoint: "file/create".to_string(),
            code: "EMPTY_ID".to_string(),
            message: "upload creation did not return fileId".to_string(),
        })?;
    let actual_name = created
        .file_name
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| remote_name.to_string());

    let initial_parts = created.part_infos.unwrap_or_default();

    // PDS signals a same-name hit with `exist: true` (HTTP 200, code="0000"):
    // - under `refuse`: treat as conflict (do not silently claim upload succeeded)
    // - under `auto_rename`: identical hash already exists in target folder, reuse it
    if created.exist == Some(true) {
        if cfg.rename_mode == RenameMode::Refuse {
            return Err(McloudError::Api {
                endpoint: "file/create".to_string(),
                code: "CONFLICT".to_string(),
                message: format!(
                    "remote file '{actual_name}' already exists in target folder (use --rename-mode auto-rename to reuse/rename or -f / --rename-mode force-rename to upload a renamed copy)"
                ),
            });
        }
        if created.rapid_upload != Some(true) && initial_parts.is_empty() {
            return Ok(UploadedFileResult {
                file_id,
                remote_name: actual_name,
                size: file_size,
                rapid_upload: false,
                reused_existing: true,
            });
        }
    }

    if (created.rapid_upload == Some(true) || file_size == 0) && initial_parts.is_empty() {
        return Ok(UploadedFileResult {
            file_id,
            remote_name: actual_name,
            size: file_size,
            rapid_upload: true,
            reused_existing: false,
        });
    }

    let upload_id = created
        .upload_id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| McloudError::Api {
            endpoint: "file/create".to_string(),
            code: "EMPTY_UPLOAD_ID".to_string(),
            message: "server neither confirmed rapid upload nor returned uploadId".to_string(),
        })?;

    // Collect presigned PUT URLs for all parts (fetching additional batches of 100 if needed)
    let mut part_urls: HashMap<i32, String> = HashMap::with_capacity(layout.part_count);
    for p in initial_parts {
        if !p.upload_url.is_empty() {
            part_urls.insert(p.part_number, p.upload_url);
        }
    }

    let mut batch_start = first_batch_end;
    while batch_start < layout.part_count {
        let batch_end = (batch_start + UPLOAD_PARTS_PER_REQUEST).min(layout.part_count);
        let req_parts = layout.build_part_infos(batch_start, batch_end, parallel_states);
        let fetched = client
            .get_upload_urls(&file_id, &upload_id, &req_parts)
            .await?;
        for p in fetched {
            if !p.upload_url.is_empty() {
                part_urls.insert(p.part_number, p.upload_url);
            }
        }
        batch_start = batch_end;
    }

    // Verify we have a URL for every part
    let mut jobs: VecDeque<(usize, u64, u64, String)> = VecDeque::with_capacity(layout.part_count);
    for idx in 0..layout.part_count {
        let part_num = (idx + 1) as i32;
        let url = part_urls.remove(&part_num).ok_or_else(|| McloudError::Api {
            endpoint: "file/getUploadUrl".to_string(),
            code: "MISSING_PART_URL".to_string(),
            message: format!("missing presigned upload URL for part {part_num}"),
        })?;
        let (offset, size) = layout.part_offset_and_size(idx);
        jobs.push_back((idx, offset, size, url));
    }

    let pb = make_upload_progress_bar(&actual_name, file_size, cfg.quiet);
    let queue = Arc::new(Mutex::new(jobs));
    // EOS requires strict sequential part order when parallelUpload=false.
    let worker_count = if effective_parallel {
        cfg.concurrency.min(layout.part_count).max(1)
    } else {
        1
    };

    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let http = client.transfer_http().clone();
        let queue_c = Arc::clone(&queue);
        let local_c = local_path.to_path_buf();
        let pb_c = pb.clone();

        handles.push(tokio::spawn(async move {
            loop {
                let job = {
                    let mut q = queue_c.lock().await;
                    q.pop_front()
                };
                let Some((idx, offset, part_size, url)) = job else {
                    break;
                };
                upload_part_with_retries(
                    &http,
                    &local_c,
                    (idx + 1) as i32,
                    offset,
                    part_size,
                    &url,
                    &pb_c,
                )
                .await?;
            }
            Ok::<(), McloudError>(())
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
                return Err(McloudError::Io(std::io::Error::other(format!(
                    "upload worker panicked: {join_err}"
                ))));
            }
        }
    }

    client
        .complete_file_upload(&file_id, &upload_id, &sha256_hex)
        .await?;
    pb.finish_with_message(format!("uploaded: {actual_name}"));

    Ok(UploadedFileResult {
        file_id,
        remote_name: actual_name,
        size: file_size,
        rapid_upload: false,
        reused_existing: false,
    })
}

async fn upload_part_with_retries(
    http: &reqwest::Client,
    local_path: &Path,
    part_number: i32,
    offset: u64,
    part_size: u64,
    url: &str,
    pb: &ProgressBar,
) -> Result<()> {
    let mut last_err: Option<McloudError> = None;

    for attempt in 0..UPLOAD_PART_MAX_RETRIES {
        let sent_counter = Arc::new(AtomicU64::new(0));
        match put_part_streaming(
            http,
            local_path,
            part_number,
            offset,
            part_size,
            url,
            pb,
            Arc::clone(&sent_counter),
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(err) => {
                let rolled_back = sent_counter.load(Ordering::Relaxed);
                if rolled_back > 0 {
                    pb.set_position(pb.position().saturating_sub(rolled_back));
                }
                let transient = err.is_transient();
                last_err = Some(err);
                if !transient || attempt + 1 >= UPLOAD_PART_MAX_RETRIES {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1u64 << attempt)).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        McloudError::Io(std::io::Error::other(format!(
            "part {part_number} upload failed after retries"
        )))
    }))
}

#[allow(clippy::too_many_arguments)]
async fn put_part_streaming(
    http: &reqwest::Client,
    local_path: &Path,
    part_number: i32,
    offset: u64,
    part_size: u64,
    url: &str,
    pb: &ProgressBar,
    sent_counter: Arc<AtomicU64>,
) -> Result<()> {
    let mut file = File::open(local_path).await?;
    file.seek(SeekFrom::Start(offset)).await?;

    let notify = Arc::new(Notify::new());
    let notify_stream = Arc::clone(&notify);
    let sent_stream = Arc::clone(&sent_counter);
    let pb_stream = pb.clone();

    let body_stream = stream::try_unfold(
        (file, part_size),
        move |(mut f, remaining)| {
            let notify_c = Arc::clone(&notify_stream);
            let sent_c = Arc::clone(&sent_stream);
            let pb_c = pb_stream.clone();
            async move {
                if remaining == 0 {
                    return Ok::<_, std::io::Error>(None);
                }
                let to_read = (remaining as usize).min(UPLOAD_STREAM_BUF_SIZE);
                let mut buf = vec![0u8; to_read];
                let n = f.read(&mut buf).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("unexpected EOF while reading upload part {part_number}"),
                    ));
                }
                buf.truncate(n);
                sent_c.fetch_add(n as u64, Ordering::Relaxed);
                pb_c.inc(n as u64);
                notify_c.notify_one();
                Ok(Some((buf, (f, remaining - n as u64))))
            }
        },
    );

    let host_only = redact_url_host(url);
    let request = http
        .put(url)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_LENGTH, part_size)
        .header(ORIGIN, "https://yun.139.com")
        .header(REFERER, "https://yun.139.com/")
        .body(Body::wrap_stream(body_stream))
        .build()
        .map_err(|e| McloudError::Network(e.without_url()))?;

    let send_fut = http.execute(request);
    let resp = tokio::select! {
        biased;
        res = send_fut => res.map_err(|e| McloudError::Network(e.without_url()))?,
        _ = async {
            loop {
                if timeout(UPLOAD_IDLE_TIMEOUT, notify.notified()).await.is_err() {
                    break;
                }
            }
        } => {
            let sent = sent_counter.load(Ordering::Relaxed);
            let phase = if sent < part_size { "sending_body" } else { "awaiting_response" };
            return Err(McloudError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "upload part {part_number} stalled ({phase}, idle={}s, sent={sent}/{part_size} bytes, host={host_only})",
                    UPLOAD_IDLE_TIMEOUT.as_secs()
                ),
            )));
        }
    };

    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(McloudError::HttpStatus {
            host: host_only,
            status: status.as_u16(),
            body: format_storage_error(&body, &format!("part {part_number} upload failed")),
        });
    }
    Ok(())
}

pub fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("txt") | Some("log") | Some("md") => "text/plain",
        Some("html") | Some("htm") => "text/html",
        Some("css") => "text/css",
        Some("js") | Some("mjs") => "application/javascript",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("tar") => "application/x-tar",
        Some("gz") | Some("tgz") => "application/gzip",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("bmp") => "image/bmp",
        Some("svg") => "image/svg+xml",
        Some("mp3") => "audio/mpeg",
        Some("flac") => "audio/flac",
        Some("wav") => "audio/wav",
        Some("mp4") => "video/mp4",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("mov") => "video/quicktime",
        _ => "application/octet-stream",
    }
}

fn make_upload_progress_bar(name: &str, total: u64, quiet: bool) -> ProgressBar {
    if quiet {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::new(total);
    let style = ProgressStyle::with_template(
        "UP {msg} [{elapsed_precise}] [{wide_bar:.green/blue}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta})",
    )
    .unwrap()
    .progress_chars("=> ");
    pb.set_style(style);
    pb.set_message(name.to_string());
    pb
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_upload_layout_boundaries() {
        let mib = 1024 * 1024;
        let zero = UploadLayout::new(0, Some(5 * mib)).unwrap();
        assert_eq!(zero.part_count, 1);
        assert_eq!(zero.part_offset_and_size(0), (0, 0));

        let exact = UploadLayout::new(10 * mib, Some(5 * mib)).unwrap();
        assert_eq!(exact.part_count, 2);
        assert_eq!(exact.part_offset_and_size(0), (0, 5 * mib));
        assert_eq!(exact.part_offset_and_size(1), (5 * mib, 5 * mib));

        let uneven = UploadLayout::new(12 * mib, Some(5 * mib)).unwrap();
        assert_eq!(uneven.part_count, 3);
        assert_eq!(uneven.part_offset_and_size(2), (10 * mib, 2 * mib));

        // Server rejects non-final parts smaller than 5 MiB and > 512 MiB
        assert!(UploadLayout::new(100, Some(0)).is_err());
        assert!(UploadLayout::new(12 * mib, Some(2 * mib)).is_err());
        assert!(UploadLayout::new(12 * mib, Some(600 * mib)).is_err());
    }

    #[test]
    fn test_default_part_size_thresholds() {
        assert_eq!(default_part_size(1024), 100 * 1024 * 1024);
        assert_eq!(
            default_part_size(31 * 1024 * 1024 * 1024),
            512 * 1024 * 1024
        );
    }

    #[test]
    fn test_guess_content_type_case_insensitive() {
        assert_eq!(guess_content_type(Path::new("VIDEO.MP4")), "video/mp4");
        assert_eq!(guess_content_type(Path::new("archive.tar.gz")), "application/gzip");
        assert_eq!(guess_content_type(Path::new("blob.bin")), "application/octet-stream");
    }
}
