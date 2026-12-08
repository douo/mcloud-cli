mod client;
mod crypto;
mod display;
mod downloader;
mod error;
mod models;
mod session;
mod uploader;

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use crate::client::{
    DeviceAuthPollStatus, HttpOptions, ListOptions, LoginOutcome, McloudClient, QrPollStatus,
    SortDirection, SortField, UntrustedDeviceChallenge,
};
use crate::display::{
    format_size, format_timestamp, print_file_list, print_quota, print_search_rows,
    print_session_info, render_qr_terminal,
};
use crate::downloader::{download_direct_url, download_item, sanitize_remote_name, DownloadConfig};
use crate::session::{
    default_desktop_db_candidates, default_session_path, load_from_accountdb, load_session,
    save_to_json, synthesize_device_identity, Session, DEFAULT_APP_VERSION,
};
use crate::uploader::{upload_path, RenameMode, UploadConfig};

#[derive(Debug, Parser)]
#[command(
    name = "mcloud",
    version,
    about = "Headless CLI for China Mobile Cloud Drive (中国移动云盘) — browse, download, upload & manage files on Linux/macOS"
)]
struct Cli {
    /// Path to session JSON file or desktop accountdb.db (defaults to ~/.config/mcloud-cli/session.json, falling back to local desktop DB)
    #[arg(long, short = 's', global = true, env = "MCLOUD_SESSION")]
    session: Option<PathBuf>,

    /// Force IPv4 connections (avoids IPv6 blackholes on Linux servers/containers)
    #[arg(long, short = '4', global = true, env = "MCLOUD_IPV4")]
    ipv4: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSortField {
    Updated,
    Name,
    Size,
    Created,
}

impl From<CliSortField> for SortField {
    fn from(v: CliSortField) -> Self {
        match v {
            CliSortField::Updated => SortField::UpdatedAt,
            CliSortField::Name => SortField::Name,
            CliSortField::Size => SortField::Size,
            CliSortField::Created => SortField::CreatedAt,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SearchCategory {
    All,
    Video,
    Audio,
    Doc,
    Image,
}

impl SearchCategory {
    fn as_api_code(self) -> u8 {
        match self {
            SearchCategory::All => 0,
            SearchCategory::Video => 1,
            SearchCategory::Audio => 2,
            SearchCategory::Doc => 3,
            SearchCategory::Image => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliRenameMode {
    Refuse,
    AutoRename,
    ForceRename,
}

impl From<CliRenameMode> for RenameMode {
    fn from(v: CliRenameMode) -> Self {
        match v {
            CliRenameMode::Refuse => RenameMode::Refuse,
            CliRenameMode::AutoRename => RenameMode::AutoRename,
            CliRenameMode::ForceRename => RenameMode::ForceRename,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect, export, import, or refresh login session
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },

    /// Sign in via SMS verification code, terminal QR code, or Basic authorization token
    Login {
        #[command(subcommand)]
        method: LoginMethod,
    },

    /// Display cloud storage quota usage
    Quota {
        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },

    /// List directory contents (supports /path/to/dir or id:<fileId>)
    Ls {
        /// Remote path or id:<fileId>
        #[arg(default_value = "/")]
        target: String,
        /// Long listing format (type, size, mtime, name)
        #[arg(short = 'l', long)]
        long: bool,
        /// Include fileId column (implies -l)
        #[arg(long)]
        id: bool,
        /// Sort field
        #[arg(long, value_enum, default_value_t = CliSortField::Updated)]
        sort: CliSortField,
        /// Sort ascending (default is descending)
        #[arg(long)]
        asc: bool,
        /// Maximum number of items to fetch
        #[arg(long)]
        limit: Option<usize>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Print remote directory tree
    Tree {
        /// Remote path or id:<fileId>
        #[arg(default_value = "/")]
        target: String,
        /// Maximum recursion depth
        #[arg(short = 'L', long, default_value_t = 3)]
        max_depth: usize,
    },

    /// Search personal cloud files by keyword
    Search {
        /// Search keyword
        keyword: String,
        /// Filter by file category
        #[arg(short = 't', long = "type", value_enum, default_value_t = SearchCategory::All)]
        category: SearchCategory,
        /// Start offset (1-based)
        #[arg(long, default_value_t = 1)]
        start: u64,
        /// Number of results to fetch
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: u64,
        /// Include fileId column
        #[arg(long)]
        id: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Show detailed file/folder metadata and remote path
    Stat {
        /// Remote path or id:<fileId>
        target: String,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Print direct download URL (suitable for aria2c, curl, wget)
    Url {
        /// Remote file path or id:<fileId>
        target: String,
        /// Request CDN-optimized URL (sends x-yun-url-type: 3)
        #[arg(long)]
        cdn: bool,
        /// Requested URL validity in seconds (1..=86400)
        #[arg(long)]
        expire_sec: Option<u32>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Download a file or folder (supports multi-connection Range resume & MD5/SHA256 verification)
    #[command(visible_aliases = ["dl", "get"])]
    Download {
        /// Remote file/folder path or id:<fileId>
        target: String,
        /// Local destination file or directory
        #[arg(short = 'o', long, default_value = ".")]
        output: PathBuf,
        /// Recursively download folders
        #[arg(short = 'r', long)]
        recursive: bool,
        /// Parallel range connections for large files (>= 4 MiB)
        #[arg(short = 'c', long, default_value_t = 4)]
        concurrency: usize,
        /// Chunk size in MiB for parallel range downloads
        #[arg(long, default_value_t = 4)]
        chunk_mib: u64,
        /// Request CDN-optimized URL (x-yun-url-type: 3)
        #[arg(long)]
        cdn: bool,
        /// Requested download URL validity in seconds (1..=86400)
        #[arg(long)]
        expire_sec: Option<u32>,
        /// Disable resume (start fresh)
        #[arg(long)]
        no_resume: bool,
        /// Overwrite existing destination file even if size & hash match
        #[arg(long)]
        overwrite: bool,
        /// Skip MD5/SHA256 hash verification after download
        #[arg(long)]
        no_verify: bool,
        /// Print files that would be downloaded without downloading
        #[arg(long)]
        dry_run: bool,
        /// Suppress progress bar output
        #[arg(short = 'q', long)]
        quiet: bool,
    },

    /// Upload a local file or directory (supports SHA-256 rapid upload & concurrent multipart streaming)
    #[command(visible_aliases = ["up", "put"])]
    Upload {
        /// Local file or directory path (trailing '/' uploads directory contents only)
        local: PathBuf,
        /// Remote destination folder path or id:<folderId> (defaults to /)
        #[arg(default_value = "/")]
        remote_dir: String,
        /// Recursively upload local directories
        #[arg(short = 'r', long)]
        recursive: bool,
        /// Concurrent part upload workers
        #[arg(short = 'c', long, default_value_t = 3)]
        concurrency: usize,
        /// Custom upload part size in MiB (5-512 MiB; default: 100 MiB, or 512 MiB for >30 GiB files)
        #[arg(long)]
        part_mib: Option<u64>,
        /// Conflict handling when a file with the same name exists (refuse=error, auto-rename=reuse identical or rename, force-rename=always rename)
        #[arg(long, value_enum, default_value_t = CliRenameMode::Refuse)]
        rename_mode: CliRenameMode,
        /// Shorthand for --rename-mode force-rename (always upload as a renamed copy on collision)
        #[arg(short = 'f', long)]
        force: bool,
        /// Preview files to upload without uploading
        #[arg(long)]
        dry_run: bool,
        /// Suppress progress bar output
        #[arg(short = 'q', long)]
        quiet: bool,
    },

    /// Create a remote directory
    Mkdir {
        /// Remote directory path (e.g. /backups/2026)
        path: String,
        /// Create missing parent directories and succeed if target already exists
        #[arg(short = 'p', long)]
        parents: bool,
    },

    /// Rename a remote file or folder
    Rename {
        /// Remote path or id:<fileId>
        target: String,
        /// New file/folder name (basename only)
        new_name: String,
    },

    /// Move one or more remote files/folders into a destination folder
    Mv {
        /// Source paths/id:<fileId> followed by destination folder as the last argument
        #[arg(required = true, num_args = 2..)]
        paths: Vec<String>,
    },

    /// Copy one or more remote files/folders into a destination folder
    Cp {
        /// Source paths/id:<fileId> followed by destination folder as the last argument
        #[arg(required = true, num_args = 2..)]
        paths: Vec<String>,
    },

    /// Delete remote files/folders (moves to recycle bin by default; pass --permanent to delete permanently)
    Rm {
        /// One or more remote paths or id:<fileId>
        #[arg(required = true, num_args = 1..)]
        targets: Vec<String>,
        /// Permanently delete instead of moving to recycle bin (IRREVERSIBLE)
        #[arg(long)]
        permanent: bool,
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Manage recycle bin (list, restore, permanently delete, or empty)
    Trash {
        #[command(subcommand)]
        action: TrashAction,
    },

    /// Browse and download from Family Cloud (家庭云)
    Family {
        #[command(subcommand)]
        action: FamilyAction,
    },
}

#[derive(Debug, Subcommand)]
enum TrashAction {
    /// List items in recycle bin
    List {
        /// Maximum number of items to list
        #[arg(long)]
        limit: Option<usize>,
        /// Include fileId column (default enabled for trash list)
        #[arg(long)]
        json: bool,
    },
    /// Restore items from recycle bin by fileId (from `mcloud trash list`)
    Restore {
        #[arg(required = true, num_args = 1..)]
        file_ids: Vec<String>,
    },
    /// Permanently delete items from recycle bin by fileId (IRREVERSIBLE)
    Delete {
        #[arg(required = true, num_args = 1..)]
        file_ids: Vec<String>,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Empty the entire recycle bin (IRREVERSIBLE)
    Clear {
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum LoginMethod {
    /// Sign in with phone number and SMS verification code
    Sms {
        /// Mobile phone number (prompted interactively if omitted)
        phone: Option<String>,
        /// Already-received SMS code (skips sending a new SMS)
        #[arg(long)]
        code: Option<String>,
        /// Only send the SMS code and exit
        #[arg(long)]
        send_only: bool,
        /// Output session JSON path (defaults to ~/.config/mcloud-cli/session.json)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Timeout in seconds if untrusted-device secondary QR confirmation is required
        #[arg(long, default_value_t = 120)]
        timeout: u64,
    },

    /// Sign in by scanning a QR code rendered in the terminal
    Qr {
        /// Output session JSON path (defaults to ~/.config/mcloud-cli/session.json)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Timeout in seconds waiting for QR scan & confirmation
        #[arg(long, default_value_t = 120)]
        timeout: u64,
    },

    /// Import an existing Basic authorization token (from browser Cookie or desktop)
    Token {
        /// Token string (`Basic <base64>`, raw `<base64>`, or `pc:<account>:<token>`); prompted via stdin if omitted
        token: Option<String>,
        /// Output session JSON path (defaults to ~/.config/mcloud-cli/session.json)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum SessionAction {
    /// Show currently loaded session metadata (token redacted by default)
    Show {
        /// Print raw token (handle with care)
        #[arg(long)]
        show_token: bool,
        /// Output JSON (note: includes raw token when --show-token is set)
        #[arg(long)]
        json: bool,
    },

    /// Export active desktop app session (accountdb.db) into portable session.json for Linux servers
    Export {
        /// Output JSON file path (defaults to ~/.config/mcloud-cli/session.json)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Explicit path to accountdb.db (auto-detected if omitted)
        #[arg(long)]
        from_db: Option<PathBuf>,
    },

    /// Import session from a desktop accountdb.db file into ~/.config/mcloud-cli/session.json
    ImportDb {
        /// Path to accountdb.db
        db_path: PathBuf,
        /// Output session JSON path
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },

    /// Refresh auth token & routing table and persist to session JSON
    Refresh {
        /// Output session JSON path (defaults to --session or ~/.config/mcloud-cli/session.json)
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum FamilyAction {
    /// List accessible Family Cloud spaces
    List {
        #[arg(long)]
        json: bool,
    },
    /// List entries inside a Family Cloud folder
    Ls {
        /// Family cloudID (from `mcloud family list`)
        cloud_id: String,
        /// Family folder path (default: root/<cloud_id>)
        #[arg(default_value = "")]
        path: String,
        /// Catalog type (default 1 = files, 3 = albums)
        #[arg(long, default_value_t = 1)]
        catalog_type: i32,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long)]
        json: bool,
    },
    /// Download a file from Family Cloud by cloud_id, path, and content_id
    Download {
        cloud_id: String,
        path: String,
        content_id: String,
        #[arg(short = 'o', long)]
        output: PathBuf,
        #[arg(long, default_value_t = 1)]
        catalog_type: i32,
        #[arg(short = 'q', long)]
        quiet: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let http_opts = HttpOptions {
        force_ipv4: cli.ipv4,
    };

    match cli.command {
        Commands::Session { action } => {
            handle_session(cli.session.as_deref(), http_opts, action).await
        }
        Commands::Login { method } => handle_login(http_opts, method).await,
        Commands::Quota { json } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let q = client.quota().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&q)?);
            } else {
                print_quota(&q);
            }
            Ok(())
        }
        Commands::Ls {
            target,
            long,
            id,
            sort,
            asc,
            limit,
            json,
        } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resolved = client.resolve_target(&target).await?;
            let items = if resolved.item.is_folder() {
                let opts = ListOptions {
                    page_size: 100,
                    sort_by: sort.into(),
                    sort_dir: if asc {
                        SortDirection::Asc
                    } else {
                        SortDirection::Desc
                    },
                    item_type: None,
                    max_items: limit,
                };
                client.list_dir_all(&resolved.item.file_id, &opts).await?
            } else {
                vec![resolved.item]
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                print_file_list(&items, long || id, id);
            }
            Ok(())
        }
        Commands::Tree { target, max_depth } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resolved = client.resolve_target(&target).await?;
            println!("{}", resolved.display_path);
            if resolved.item.is_folder() {
                let mut visited = HashSet::from([resolved.item.file_id.clone()]);
                print_tree_rec(
                    &client,
                    &resolved.item.file_id,
                    "",
                    0,
                    max_depth,
                    &mut visited,
                )
                .await?;
            }
            Ok(())
        }
        Commands::Search {
            keyword,
            category,
            start,
            limit,
            id,
            json,
        } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resp = client
                .search_files(&keyword, category.as_api_code(), start, limit)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                eprintln!(
                    "Found {} total matches (showing {}):",
                    resp.total.unwrap_or(resp.rows.len() as u64),
                    resp.rows.len()
                );
                print_search_rows(&resp.rows, id);
            }
            Ok(())
        }
        Commands::Stat { target, json } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resolved = client.resolve_target(&target).await?;
            let path_info = if resolved.item.file_id != "/" {
                client.get_file_path(&resolved.item.file_id).await.ok()
            } else {
                None
            };
            if json {
                let out = serde_json::json!({
                    "item": resolved.item,
                    "path": path_info,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                let it = &resolved.item;
                println!("Name:      {}", it.name);
                println!("Type:      {}", it.item_type);
                println!("FileId:    {}", it.file_id);
                println!(
                    "Path:      {}",
                    path_info
                        .as_ref()
                        .and_then(|p| p.name_path.as_deref())
                        .unwrap_or(&resolved.display_path)
                );
                if let Some(sz) = it.size {
                    println!("Size:      {} ({} bytes)", format_size(sz), sz);
                }
                println!("Created:   {}", format_timestamp(it.created_at.as_deref()));
                println!("Updated:   {}", format_timestamp(it.updated_at.as_deref()));
                if let (Some(alg), Some(hash)) = (
                    it.content_hash_algorithm.as_deref(),
                    it.content_hash.as_deref(),
                ) {
                    println!("Hash:      {alg}:{hash}");
                }
            }
            Ok(())
        }
        Commands::Url {
            target,
            cdn,
            expire_sec,
            json,
        } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resolved = client.resolve_target(&target).await?;
            if resolved.item.is_folder() {
                bail!(
                    "'{}' is a folder; `url` only works on files",
                    resolved.display_path
                );
            }
            let dl = client
                .get_download_url(&resolved.item.file_id, cdn, expire_sec)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&dl)?);
            } else if let Some(u) = dl.pick_url(cdn) {
                println!("{u}");
            } else {
                bail!("no download URL returned by server");
            }
            Ok(())
        }
        Commands::Download {
            target,
            output,
            recursive,
            concurrency,
            chunk_mib,
            cdn,
            expire_sec,
            no_resume,
            overwrite,
            no_verify,
            dry_run,
            quiet,
        } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resolved = client.resolve_target(&target).await?;
            let cfg = DownloadConfig {
                concurrency: concurrency.max(1),
                chunk_size_bytes: chunk_mib.max(1) * 1024 * 1024,
                prefer_cdn: cdn,
                expire_sec,
                resume: !no_resume,
                overwrite,
                verify_hash: !no_verify,
                recursive,
                dry_run,
                quiet,
            };
            let summary = download_item(&client, &resolved.item, &output, &cfg).await?;
            if !quiet {
                eprintln!(
                    "Completed: {} downloaded, {} skipped, {} transferred",
                    summary.files_downloaded,
                    summary.files_skipped,
                    format_size(summary.bytes_transferred)
                );
            }
            Ok(())
        }
        Commands::Upload {
            local,
            remote_dir,
            recursive,
            concurrency,
            part_mib,
            rename_mode,
            force,
            dry_run,
            quiet,
        } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let effective_mode = if force {
                RenameMode::ForceRename
            } else {
                rename_mode.into()
            };
            let cfg = UploadConfig {
                concurrency: concurrency.max(1),
                custom_part_size: part_mib.map(|m| m.saturating_mul(1024 * 1024)),
                rename_mode: effective_mode,
                recursive,
                dry_run,
                quiet,
            };
            let summary = upload_path(&client, &local, &remote_dir, &cfg).await?;
            if !quiet {
                eprintln!(
                    "Completed: {} uploaded, {} rapid-uploaded, {} skipped, {} dirs ensured, {} failed, {} sent",
                    summary.files_uploaded,
                    summary.files_rapid_uploaded,
                    summary.files_skipped,
                    summary.dirs_created,
                    summary.files_failed,
                    format_size(summary.bytes_uploaded)
                );
            }
            if summary.files_failed > 0 {
                bail!("{} file(s) failed to upload", summary.files_failed);
            }
            Ok(())
        }
        Commands::Mkdir { path, parents } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let (id, disp) = client.ensure_remote_dir(&path, parents).await?;
            println!("Created directory {disp} (id:{id})");
            Ok(())
        }
        Commands::Rename { target, new_name } => {
            let safe = sanitize_remote_name(&new_name)?;
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let resolved = client.resolve_target(&target).await?;
            client.rename_item(&resolved.item.file_id, safe).await?;
            println!(
                "Renamed '{}' (id:{}) -> '{}'",
                resolved.display_path, resolved.item.file_id, safe
            );
            Ok(())
        }
        Commands::Mv { paths } => {
            let (dest_spec, src_specs) = paths
                .split_last()
                .context("mv requires at least one source and one destination")?;
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let dest = client.resolve_target(dest_spec).await?;
            if !dest.item.is_folder() {
                bail!("destination '{}' is not a folder", dest.display_path);
            }
            let mut ids = Vec::with_capacity(src_specs.len());
            for src in src_specs {
                let r = client.resolve_target(src).await?;
                if r.item.file_id == "/" {
                    bail!("cannot move root directory '/'");
                }
                ids.push(r.item.file_id);
            }
            client.batch_move(&ids, &dest.item.file_id).await?;
            println!(
                "Moved {} item(s) -> {} (id:{})",
                ids.len(),
                dest.display_path,
                dest.item.file_id
            );
            Ok(())
        }
        Commands::Cp { paths } => {
            let (dest_spec, src_specs) = paths
                .split_last()
                .context("cp requires at least one source and one destination")?;
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let dest = client.resolve_target(dest_spec).await?;
            if !dest.item.is_folder() {
                bail!("destination '{}' is not a folder", dest.display_path);
            }
            let mut ids = Vec::with_capacity(src_specs.len());
            for src in src_specs {
                let r = client.resolve_target(src).await?;
                if r.item.file_id == "/" {
                    bail!("cannot copy root directory '/'");
                }
                ids.push(r.item.file_id);
            }
            client.batch_copy(&ids, &dest.item.file_id).await?;
            println!(
                "Copied {} item(s) -> {} (id:{})",
                ids.len(),
                dest.display_path,
                dest.item.file_id
            );
            Ok(())
        }
        Commands::Rm {
            targets,
            permanent,
            yes,
        } => {
            let client = build_client(cli.session.as_deref(), http_opts)?;
            let mut ids = Vec::with_capacity(targets.len());
            let mut names = Vec::with_capacity(targets.len());
            for t in &targets {
                let r = client.resolve_target(t).await?;
                if r.item.file_id == "/" {
                    bail!("refusing to delete root directory '/'");
                }
                ids.push(r.item.file_id);
                names.push(r.display_path);
            }
            if !yes {
                let action_word = if permanent {
                    "PERMANENTLY DELETE (irreversible)"
                } else {
                    "move to recycle bin"
                };
                let answer = prompt_line(&format!(
                    "Confirm {action_word} {} item(s) [{}]? Type 'yes' to continue: ",
                    names.len(),
                    names.join(", ")
                ))?;
                if !answer.eq_ignore_ascii_case("yes") && !answer.eq_ignore_ascii_case("y") {
                    bail!("canceled");
                }
            }
            if permanent {
                client.batch_delete(&ids).await?;
                println!("Permanently deleted {} item(s).", ids.len());
            } else {
                client.batch_trash(&ids).await?;
                println!("Moved {} item(s) to recycle bin.", ids.len());
            }
            Ok(())
        }
        Commands::Trash { action } => handle_trash(cli.session.as_deref(), http_opts, action).await,
        Commands::Family { action } => {
            handle_family(cli.session.as_deref(), http_opts, action).await
        }
    }
}

fn build_client(session_path: Option<&Path>, http_opts: HttpOptions) -> Result<McloudClient> {
    let sess = load_session(session_path)?;
    Ok(McloudClient::new(sess, http_opts)?)
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

async fn handle_session(
    explicit_session: Option<&Path>,
    http_opts: HttpOptions,
    action: SessionAction,
) -> Result<()> {
    match action {
        SessionAction::Show { show_token, json } => {
            let sess = load_session(explicit_session)?;
            if json {
                let mut v = serde_json::to_value(&sess)?;
                if !show_token {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert(
                            "token".to_string(),
                            serde_json::Value::String("<redacted>".to_string()),
                        );
                    }
                }
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_session_info(&sess, show_token);
            }
            Ok(())
        }
        SessionAction::Export { output, from_db } => {
            let db_path = match from_db {
                Some(p) => p,
                None => default_desktop_db_candidates()
                    .into_iter()
                    .find(|p| p.exists())
                    .context("no desktop accountdb.db found; specify --from-db <path>")?,
            };
            let sess = load_from_accountdb(&db_path)?;
            let out_path = output.unwrap_or_else(default_session_path);
            save_to_json(&sess, &out_path)?;
            println!(
                "Exported session for {} -> {} (mode 0600, fresh synthetic device identity)",
                sess.masked_account(),
                out_path.display()
            );
            println!(
                "To copy to a remote Linux server:\n  scp {} user@server:~/.config/mcloud-cli/session.json",
                out_path.display()
            );
            Ok(())
        }
        SessionAction::ImportDb { db_path, output } => {
            let sess = load_from_accountdb(&db_path)?;
            let out_path = output.unwrap_or_else(default_session_path);
            save_to_json(&sess, &out_path)?;
            println!(
                "Imported session for {} -> {} (mode 0600)",
                sess.masked_account(),
                out_path.display()
            );
            Ok(())
        }
        SessionAction::Refresh { output } => {
            let client = build_client(explicit_session, http_opts)?;
            let updated = client.refresh_session().await?;
            let out_path = output
                .or_else(|| {
                    explicit_session
                        .filter(|p| p.extension().and_then(|s| s.to_str()) != Some("db"))
                        .map(PathBuf::from)
                })
                .unwrap_or_else(default_session_path);
            save_to_json(&updated, &out_path)?;
            println!(
                "Refreshed session for {} and saved to {} (mode 0600)",
                updated.masked_account(),
                out_path.display()
            );
            Ok(())
        }
    }
}

async fn handle_login(http_opts: HttpOptions, method: LoginMethod) -> Result<()> {
    match method {
        LoginMethod::Sms {
            phone,
            code,
            send_only,
            output,
            timeout,
        } => {
            let http = McloudClient::unauthenticated_http(http_opts)?;
            let (device_id, device_info) = synthesize_device_identity(DEFAULT_APP_VERSION);

            let phone_num = match phone {
                Some(p) if !p.trim().is_empty() => p.trim().to_string(),
                _ => prompt_line("Mobile phone number: ")?,
            };
            if phone_num.is_empty() {
                bail!("phone number cannot be empty");
            }

            let sms_code = match code {
                Some(c) if !c.trim().is_empty() => c.trim().to_string(),
                _ => {
                    eprintln!("Requesting SMS verification code...");
                    McloudClient::send_sms_code(&http, &phone_num, &device_id, &device_info).await?;
                    eprintln!("SMS verification code sent.");
                    if send_only {
                        return Ok(());
                    }
                    let entered = prompt_line("Enter SMS verification code: ")?;
                    if entered.is_empty() {
                        bail!("SMS verification code cannot be empty");
                    }
                    entered
                }
            };

            let outcome =
                McloudClient::login_with_sms(&http, &phone_num, &sms_code, &device_id, &device_info)
                    .await?;
            let sess = match outcome {
                LoginOutcome::Authenticated(s) => s,
                LoginOutcome::UntrustedDeviceAuth(challenge) => {
                    complete_untrusted_device_auth(&http, &challenge, timeout).await?
                }
            };
            finalize_login_session(sess, output, http_opts).await
        }
        LoginMethod::Qr { output, timeout } => {
            let http = McloudClient::unauthenticated_http(http_opts)?;
            let challenge = McloudClient::create_qr_login_challenge();

            let qr = render_qr_terminal(&challenge.qr_url)?;
            eprintln!("Scan this QR code with the China Mobile Cloud Drive mobile app:\n");
            eprintln!("{qr}");
            eprintln!("QR URL: {}", challenge.qr_url);
            eprintln!("Waiting up to {timeout}s for confirmation...");

            let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout);
            let mut last_scanned_notice = false;

            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_secs(2)).await;
                match McloudClient::poll_qr_login(&http, &challenge).await? {
                    QrPollStatus::WaitingScan => {}
                    QrPollStatus::ScannedWaitingConfirm => {
                        if !last_scanned_notice {
                            eprintln!("QR code scanned! Confirm login on your phone...");
                            last_scanned_notice = true;
                        }
                    }
                    QrPollStatus::Canceled => bail!("login was canceled on mobile device"),
                    QrPollStatus::Expired => bail!("QR code expired; run `mcloud login qr` again"),
                    QrPollStatus::UntrustedDeviceAuth(auth_ch) => {
                        let sess =
                            complete_untrusted_device_auth(&http, &auth_ch, timeout).await?;
                        return finalize_login_session(sess, output, http_opts).await;
                    }
                    QrPollStatus::Authenticated(sess) => {
                        return finalize_login_session(sess, output, http_opts).await;
                    }
                    QrPollStatus::Failed { code, message } => {
                        bail!("QR login failed (code={code}): {message}");
                    }
                }
            }
            bail!("timed out after {timeout}s waiting for QR login confirmation")
        }
        LoginMethod::Token { token, output } => {
            let raw = match token {
                Some(t) if !t.trim().is_empty() => t,
                _ => prompt_line("Paste Basic authorization token: ")?,
            };
            if raw.trim().is_empty() {
                bail!("token cannot be empty");
            }
            eprintln!("Validating token and querying account routes...");
            let sess = McloudClient::login_with_token(&raw, http_opts).await?;
            let out_path = output.unwrap_or_else(default_session_path);
            save_to_json(&sess, &out_path)?;
            println!(
                "Token verified for {}! Session saved to {} (mode 0600)",
                sess.masked_account(),
                out_path.display()
            );
            Ok(())
        }
    }
}

async fn complete_untrusted_device_auth(
    http: &reqwest::Client,
    challenge: &UntrustedDeviceChallenge,
    timeout_secs: u64,
) -> Result<Session> {
    let qr = render_qr_terminal(&challenge.qr_url)?;
    eprintln!(
        "\nNew device authorization required (code 200059525). \
         Scan this authorization QR code with the China Mobile Cloud Drive mobile app:\n"
    );
    eprintln!("{qr}");
    eprintln!("Auth URL: {}", challenge.qr_url);
    eprintln!("Waiting up to {timeout_secs}s for device approval...");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_secs(2)).await;
        match McloudClient::poll_untrusted_device_auth(http, challenge).await? {
            DeviceAuthPollStatus::Waiting => {}
            DeviceAuthPollStatus::Rejected => {
                bail!("device authorization was rejected on mobile device");
            }
            DeviceAuthPollStatus::Approved(sess) => return Ok(sess),
        }
    }
    bail!("timed out after {timeout_secs}s waiting for untrusted-device authorization")
}

async fn finalize_login_session(
    sess: Session,
    output: Option<PathBuf>,
    http_opts: HttpOptions,
) -> Result<()> {
    let sess = McloudClient::ensure_routes(sess, http_opts).await?;
    let out_path = output.unwrap_or_else(default_session_path);
    save_to_json(&sess, &out_path)?;
    println!(
        "Login succeeded for {}! Session saved to {} (mode 0600)",
        sess.masked_account(),
        out_path.display()
    );
    Ok(())
}

async fn handle_family(
    explicit_session: Option<&Path>,
    http_opts: HttpOptions,
    action: FamilyAction,
) -> Result<()> {
    let client = build_client(explicit_session, http_opts)?;
    match action {
        FamilyAction::List { json } => {
            let list = client.list_families().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("(no family cloud spaces)");
            } else {
                for f in list {
                    println!("{}  {}", f.family_id, f.family_name);
                }
            }
            Ok(())
        }
        FamilyAction::Ls {
            cloud_id,
            path,
            catalog_type,
            page,
            json,
        } => {
            let target_path = if path.trim().is_empty() {
                format!("root/{cloud_id}")
            } else {
                path
            };
            let resp = client
                .list_family_dir(&cloud_id, &target_path, catalog_type, page, 100)
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                for dir in resp.cloud_catalog_list {
                    let p = dir.path.as_deref().unwrap_or("-");
                    println!("d  {:<24}  {}  (path: {p})", dir.catalog_id, dir.catalog_name);
                }
                for f in resp.cloud_content_list {
                    println!(
                        "-  {:>10}  {:<24}  {}",
                        format_size(f.content_size.unwrap_or(0)),
                        f.content_id,
                        f.content_name
                    );
                }
            }
            Ok(())
        }
        FamilyAction::Download {
            cloud_id,
            path,
            content_id,
            output,
            catalog_type,
            quiet,
        } => {
            let url = client
                .get_family_download_url(&cloud_id, &path, &content_id, catalog_type)
                .await?;
            let dest = if output.is_dir() {
                let safe = sanitize_remote_name(&content_id)?;
                output.join(safe)
            } else {
                output
            };
            let cfg = DownloadConfig {
                quiet,
                ..Default::default()
            };
            let bytes =
                download_direct_url(client.transfer_http(), &url, &content_id, None, &dest, &cfg)
                    .await?;
            if !quiet {
                eprintln!("Downloaded {} to {}", format_size(bytes), dest.display());
            }
            Ok(())
        }
    }
}

async fn handle_trash(
    explicit_session: Option<&Path>,
    http_opts: HttpOptions,
    action: TrashAction,
) -> Result<()> {
    let client = build_client(explicit_session, http_opts)?;
    match action {
        TrashAction::List { limit, json } => {
            let items = client.list_recyclebin(limit).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                print_file_list(&items, true, true);
            }
            Ok(())
        }
        TrashAction::Restore { file_ids } => {
            let normalized: Vec<String> = file_ids
                .into_iter()
                .map(|s| s.strip_prefix("id:").unwrap_or(&s).trim().to_string())
                .collect();
            client.batch_restore(&normalized).await?;
            println!("Restored {} item(s) from recycle bin.", normalized.len());
            Ok(())
        }
        TrashAction::Delete { file_ids, yes } => {
            let normalized: Vec<String> = file_ids
                .into_iter()
                .map(|s| s.strip_prefix("id:").unwrap_or(&s).trim().to_string())
                .collect();
            if !yes {
                let answer = prompt_line(&format!(
                    "Confirm PERMANENTLY DELETE {} recycle-bin item(s)? Type 'yes' to continue: ",
                    normalized.len()
                ))?;
                if !answer.eq_ignore_ascii_case("yes") && !answer.eq_ignore_ascii_case("y") {
                    bail!("canceled");
                }
            }
            client.batch_delete(&normalized).await?;
            println!(
                "Permanently deleted {} item(s) from recycle bin.",
                normalized.len()
            );
            Ok(())
        }
        TrashAction::Clear { yes } => {
            if !yes {
                let answer = prompt_line(
                    "Confirm EMPTY ENTIRE RECYCLE BIN (irreversible)? Type 'yes' to continue: ",
                )?;
                if !answer.eq_ignore_ascii_case("yes") && !answer.eq_ignore_ascii_case("y") {
                    bail!("canceled");
                }
            }
            client.clear_recyclebin().await?;
            println!("Recycle bin cleared.");
            Ok(())
        }
    }
}

fn print_tree_rec<'a>(
    client: &'a McloudClient,
    folder_id: &'a str,
    prefix: &'a str,
    depth: usize,
    max_depth: usize,
    visited: &'a mut HashSet<String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + 'a>> {
    Box::pin(async move {
        if depth >= max_depth {
            return Ok(());
        }
        let opts = ListOptions {
            page_size: 200,
            sort_by: SortField::Name,
            sort_dir: SortDirection::Asc,
            ..Default::default()
        };
        let entries = client.list_dir_all(folder_id, &opts).await?;
        let total = entries.len();
        for (idx, item) in entries.into_iter().enumerate() {
            let is_last = idx + 1 == total;
            let branch = if is_last { "└── " } else { "├── " };
            if item.is_folder() {
                if !visited.insert(item.file_id.clone()) {
                    println!("{prefix}{branch}{}/ (cycle skipped)", item.name);
                    continue;
                }
                println!("{prefix}{branch}{}/", item.name);
                let next_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
                print_tree_rec(client, &item.file_id, &next_prefix, depth + 1, max_depth, visited)
                    .await?;
            } else {
                println!(
                    "{prefix}{branch}{} ({})",
                    item.name,
                    format_size(item.size.unwrap_or(0))
                );
            }
        }
        Ok(())
    })
}
