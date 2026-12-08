use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE, REFERER, USER_AGENT};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::crypto::{
    basic_auth_header, decrypt_login_payload_hex, parse_authorization_token, random_guid32,
    random_hex_lower,
};
use crate::error::{is_session_expired_code, redact_url_host, McloudError, Result};
use crate::models::{
    ApiResponse, AuthDevInfoData, BatchOpData, CreateFileData, DownloadUrlData, FamilyCloudItem,
    FamilyContentListResponse, FamilyDownloadUrlResponse, FamilyListResponse, FileItem,
    FileListData, FilePathData, LoginUserInfo, QuotaData, RecycleListData, RefreshTokenData,
    RouteEntry, RoutePolicyData, SearchFileResponse, TaskGetData, UploadPartInfo,
    UploadUrlBatchData, UserStatusData,
};
use crate::session::{
    synthesize_device_identity, Session, DEFAULT_APP_VERSION, DEFAULT_USER_BASE_URL,
};

const MAX_LIST_PAGES: usize = 1000;
const API_MAX_RETRIES: usize = 3;
const APP_CHANNEL: &str = "10301000";
const DESKTOP_USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) mCloud/4.3.3";
const XML_REFRESH_URL: &str = "https://aas.caiyun.feixin.10086.cn/tellin/authTokenRefresh.do";

#[derive(Debug, Clone, Copy, Default)]
pub struct HttpOptions {
    pub force_ipv4: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub enum SortField {
    #[default]
    UpdatedAt,
    Name,
    Size,
    CreatedAt,
}

impl SortField {
    pub fn as_api_str(self) -> &'static str {
        match self {
            SortField::UpdatedAt => "updated_at",
            SortField::Name => "name",
            SortField::Size => "size",
            SortField::CreatedAt => "created_at",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub enum SortDirection {
    Asc,
    #[default]
    Desc,
}

impl SortDirection {
    pub fn as_api_str(self) -> &'static str {
        match self {
            SortDirection::Asc => "ASC",
            SortDirection::Desc => "DESC",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ListOptions {
    pub page_size: u32,
    pub sort_by: SortField,
    pub sort_dir: SortDirection,
    pub item_type: Option<String>,
    pub max_items: Option<usize>,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            page_size: 100,
            sort_by: SortField::UpdatedAt,
            sort_dir: SortDirection::Desc,
            item_type: None,
            max_items: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedTarget {
    pub item: FileItem,
    pub display_path: String,
}

#[derive(Debug, Clone)]
pub struct QrLoginChallenge {
    pub session_id: String,
    pub device_id: String,
    pub device_info: String,
    pub qr_url: String,
}

#[derive(Debug, Clone)]
pub struct UntrustedDeviceChallenge {
    pub account: String,
    pub user_domain_id: String,
    pub cutover_status: i32,
    pub routers: Vec<RouteEntry>,
    pub token_valid_secs: i64,
    pub auth_record_id: String,
    pub prim_device_id: String,
    pub device_id: String,
    pub device_info: String,
    pub qr_url: String,
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Authenticated(Session),
    UntrustedDeviceAuth(UntrustedDeviceChallenge),
}

#[derive(Debug, Clone)]
pub enum QrPollStatus {
    WaitingScan,
    ScannedWaitingConfirm,
    Canceled,
    Expired,
    UntrustedDeviceAuth(UntrustedDeviceChallenge),
    Authenticated(Session),
    Failed { code: String, message: String },
}

#[derive(Debug, Clone)]
pub enum DeviceAuthPollStatus {
    Waiting,
    Rejected,
    Approved(Session),
}

#[derive(Clone)]
pub struct McloudClient {
    api_http: reqwest::Client,
    transfer_http: reqwest::Client,
    session: Session,
    http_opts: HttpOptions,
}

impl McloudClient {
    pub fn new(session: Session, http_opts: HttpOptions) -> Result<Self> {
        session.validate()?;
        let api_http = build_http_client(Duration::from_secs(15), Duration::from_secs(30), http_opts)?;
        // Transfer client uses idle read_timeout only (no total request timeout) so multi-GB downloads never time out while making progress.
        let transfer_http =
            build_http_client(Duration::from_secs(15), Duration::from_secs(45), http_opts)?;
        Ok(Self {
            api_http,
            transfer_http,
            session,
            http_opts,
        })
    }

    /// Build an unauthenticated HTTP client for login flows.
    pub fn unauthenticated_http(http_opts: HttpOptions) -> Result<reqwest::Client> {
        build_http_client(Duration::from_secs(15), Duration::from_secs(30), http_opts)
    }

    pub fn transfer_http(&self) -> &reqwest::Client {
        &self.transfer_http
    }

    fn build_headers(&self, extra: &[(&str, &str)]) -> Result<HeaderMap> {
        let mut map = HeaderMap::new();
        let auth = basic_auth_header(&self.session.account, &self.session.token);
        let route_code = format!("routeCode={},type=2", self.session.account);

        let pairs: [(&str, &str); 13] = [
            (CONTENT_TYPE.as_str(), "application/json;charset=utf-8"),
            (USER_AGENT.as_str(), DESKTOP_USER_AGENT),
            (AUTHORIZATION.as_str(), &auth),
            ("x-yun-app-channel", APP_CHANNEL),
            ("x-yun-client-info", &self.session.device_info),
            ("x-DeviceInfo", &self.session.device_info),
            ("x-yun-device-id", &self.session.machine_id),
            ("x-yun-uni", &self.session.user_domain_id),
            ("x-yun-market-source", "000"),
            ("x-yun-module-type", "100"),
            ("x-yun-svc-type", "1"),
            ("x-ExpRoute-Code", &route_code),
            ("x-yun-api-version", "v1"),
        ];

        for (k, v) in pairs {
            insert_header(&mut map, k, v)?;
        }
        for (k, v) in extra {
            insert_header(&mut map, k, v)?;
        }
        Ok(map)
    }

    async fn post_api_opt_once<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
    ) -> Result<Option<T>> {
        let headers = self.build_headers(extra_headers)?;
        let resp = self
            .api_http
            .post(url)
            .headers(headers)
            .json(body)
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(url),
                status: status.as_u16(),
                body: truncate_for_error(&text, 300),
            });
        }

        let envelope: ApiResponse<T> = serde_json::from_str(&text).map_err(|e| McloudError::Api {
            endpoint: redact_url_host(url),
            code: "PARSE_ERROR".to_string(),
            message: format!("{e}; body={}", truncate_for_error(&text, 240)),
        })?;

        let code = envelope.code.clone().unwrap_or_default();
        let message = envelope.message.clone().unwrap_or_default();
        if code != "0000" || envelope.success == Some(false) {
            if is_session_expired_code(&code) {
                return Err(McloudError::SessionExpired { code, message });
            }
            return Err(McloudError::Api {
                endpoint: redact_url_host(url),
                code,
                message,
            });
        }

        Ok(envelope.data)
    }

    async fn post_api_opt<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
        retry_transient: bool,
    ) -> Result<Option<T>> {
        let max_attempts = if retry_transient { API_MAX_RETRIES } else { 1 };
        let mut attempt = 0usize;
        loop {
            match self.post_api_opt_once(url, body, extra_headers).await {
                Ok(val) => return Ok(val),
                Err(err) => {
                    attempt += 1;
                    if attempt >= max_attempts || !err.is_transient() {
                        return Err(err);
                    }
                    tokio::time::sleep(Duration::from_secs(1u64 << (attempt - 1))).await;
                }
            }
        }
    }

    async fn post_api<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
        retry_transient: bool,
    ) -> Result<T> {
        let data = self
            .post_api_opt(url, body, extra_headers, retry_transient)
            .await?;
        data.ok_or_else(|| McloudError::Api {
            endpoint: redact_url_host(url),
            code: "EMPTY_DATA".to_string(),
            message: "response returned code=0000 without data field".to_string(),
        })
    }

    async fn post_raw<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &Value,
        extra_headers: &[(&str, &str)],
        retry_transient: bool,
    ) -> Result<T> {
        let max_attempts = if retry_transient { API_MAX_RETRIES } else { 1 };
        let mut attempt = 0usize;
        loop {
            let res: Result<T> = async {
                let headers = self.build_headers(extra_headers)?;
                let resp = self
                    .api_http
                    .post(url)
                    .headers(headers)
                    .json(body)
                    .send()
                    .await
                    .map_err(|e| McloudError::Network(e.without_url()))?;

                let status = resp.status();
                let text = resp
                    .text()
                    .await
                    .map_err(|e| McloudError::Network(e.without_url()))?;
                if !status.is_success() {
                    return Err(McloudError::HttpStatus {
                        host: redact_url_host(url),
                        status: status.as_u16(),
                        body: truncate_for_error(&text, 300),
                    });
                }

                serde_json::from_str(&text).map_err(|e| McloudError::Api {
                    endpoint: redact_url_host(url),
                    code: "PARSE_ERROR".to_string(),
                    message: format!("{e}; body={}", truncate_for_error(&text, 240)),
                })
            }
            .await;

            match res {
                Ok(val) => return Ok(val),
                Err(err) => {
                    attempt += 1;
                    if attempt >= max_attempts || !err.is_transient() {
                        return Err(err);
                    }
                    tokio::time::sleep(Duration::from_secs(1u64 << (attempt - 1))).await;
                }
            }
        }
    }

    /// Query personal cloud storage quota (`POST /user/disk/quota/detail`).
    pub async fn quota(&self) -> Result<QuotaData> {
        let url = format!("{}/user/disk/quota/detail", self.session.user_base_url());
        let body = json!({
            "userDomainId": self.session.user_domain_id
        });
        self.post_api(&url, &body, &[], true).await
    }

    /// List a single page of a personal cloud folder (`POST /hcy/file/list`).
    pub async fn list_dir_page(
        &self,
        parent_file_id: &str,
        cursor: &str,
        opts: &ListOptions,
    ) -> Result<FileListData> {
        let url = format!("{}/hcy/file/list", self.session.personal_base_url());
        let normalized_parent =
            if parent_file_id.is_empty() || parent_file_id == "00019700101000000001" {
                "/"
            } else {
                parent_file_id
            };
        let mut body = json!({
            "parentFileId": normalized_parent,
            "pageInfo": {
                "pageSize": opts.page_size.clamp(1, 200),
                "pageCursor": cursor,
            },
            "orderBy": opts.sort_by.as_api_str(),
            "orderDirection": opts.sort_dir.as_api_str(),
            "imageThumbnailStyleList": ["Small", "Middle", "Big", "Large"],
        });
        if let Some(ref t) = opts.item_type {
            body["type"] = Value::String(t.clone());
        }
        self.post_api(&url, &body, &[], true).await
    }

    /// List all entries in a personal cloud folder, following `nextPageCursor`.
    /// Continues paging even if a page returns empty `items` while `nextPageCursor` is non-empty,
    /// and guards against cursor loops.
    pub async fn list_dir_all(
        &self,
        parent_file_id: &str,
        opts: &ListOptions,
    ) -> Result<Vec<FileItem>> {
        let mut all = Vec::new();
        let mut cursor = String::new();
        let mut seen_cursors = HashSet::new();

        for _ in 0..MAX_LIST_PAGES {
            let page = self.list_dir_page(parent_file_id, &cursor, opts).await?;
            for item in page.items {
                if item.file_id == "/sbox" {
                    continue;
                }
                all.push(item);
                if let Some(limit) = opts.max_items {
                    if all.len() >= limit {
                        return Ok(all);
                    }
                }
            }
            let next = page.next_page_cursor.unwrap_or_default();
            if next.is_empty() || !seen_cursors.insert(next.clone()) {
                break;
            }
            cursor = next;
        }
        Ok(all)
    }

    /// Fetch metadata for a specific file or folder by `fileId` (`POST /hcy/file/get`).
    pub async fn get_file(&self, file_id: &str) -> Result<FileItem> {
        let url = format!("{}/hcy/file/get", self.session.personal_base_url());
        let body = json!({ "fileId": file_id });
        self.post_api(&url, &body, &[], true).await
    }

    /// Fetch full name/id path for a `fileId` (`POST /hcy/file/getPath`).
    pub async fn get_file_path(&self, file_id: &str) -> Result<FilePathData> {
        let url = format!("{}/hcy/file/getPath", self.session.personal_base_url());
        let body = json!({
            "userId": self.session.user_domain_id,
            "fileId": file_id,
        });
        self.post_api(&url, &body, &[], true).await
    }

    /// Request direct download URL (and optional CDN URL) for a file (`POST /hcy/file/getDownloadUrl`).
    pub async fn get_download_url(
        &self,
        file_id: &str,
        prefer_cdn: bool,
        expire_sec: Option<u32>,
    ) -> Result<DownloadUrlData> {
        let url = format!(
            "{}/hcy/file/getDownloadUrl",
            self.session.personal_base_url()
        );
        let mut body = json!({ "fileId": file_id });
        if let Some(sec) = expire_sec {
            body["expireSec"] = json!(sec.clamp(1, 86400));
        }
        let extra: Vec<(&str, &str)> = if prefer_cdn {
            vec![("x-yun-url-type", "3")]
        } else {
            Vec::new()
        };
        let data: DownloadUrlData = self.post_api(&url, &body, &extra, true).await?;
        if data.pick_url(prefer_cdn).is_none() {
            let err_code = data.err_code.unwrap_or_else(|| "NO_URL".to_string());
            let err_msg = data
                .message
                .unwrap_or_else(|| "server returned empty url and cdnUrl".to_string());
            return Err(McloudError::Api {
                endpoint: redact_url_host(&url),
                code: err_code,
                message: err_msg,
            });
        }
        Ok(data)
    }

    /// Search personal cloud files by keyword (`POST /search/SearchFile`).
    /// `search_type`: 0=all, 1=video, 2=audio, 3=doc, 4=image (verified in `cutoverApi/personalCloud.js`).
    pub async fn search_files(
        &self,
        keyword: &str,
        search_type: u8,
        start_num: u64,
        count: u64,
    ) -> Result<SearchFileResponse> {
        let url = format!("{}/search/SearchFile", self.session.search_base_url());
        let stop_num = start_num
            .saturating_add(count.saturating_sub(1))
            .max(start_num);
        let body = json!({
            "conditions": {
                "owner": self.session.account,
                "keyword": keyword,
                "type": search_type,
            },
            "showInfo": {
                "startNum": start_num,
                "stopNum": stop_num,
            }
        });
        let resp: SearchFileResponse = self.post_raw(&url, &body, &[], true).await?;
        let ok_code = resp.code.as_deref() == Some("0") || resp.result_code == Some(0);
        if !ok_code {
            let code = resp
                .code
                .clone()
                .or_else(|| resp.result_code.map(|c| c.to_string()))
                .unwrap_or_else(|| "SEARCH_ERR".to_string());
            let msg = resp
                .error
                .as_ref()
                .and_then(|e| e.message.clone())
                .unwrap_or_else(|| "search request failed".to_string());
            if is_session_expired_code(&code) {
                return Err(McloudError::SessionExpired { code, message: msg });
            }
            return Err(McloudError::Api {
                endpoint: redact_url_host(&url),
                code,
                message: msg,
            });
        }
        Ok(resp)
    }

    /// Resolve a user-supplied target (`"/"`, `"/path/to/file"`, or `"id:<fileId>"`) into a `FileItem`.
    pub async fn resolve_target(&self, spec: &str) -> Result<ResolvedTarget> {
        let trimmed = spec.trim();
        if let Some(raw_id) = trimmed.strip_prefix("id:") {
            let fid = raw_id.trim();
            if fid.is_empty() {
                return Err(McloudError::InvalidTarget("empty id: specifier".into()));
            }
            if fid == "/" {
                return Ok(ResolvedTarget {
                    item: virtual_root_item(),
                    display_path: "/".to_string(),
                });
            }
            let item = self.get_file(fid).await?;
            let display_path = match self.get_file_path(fid).await {
                Ok(p) => p
                    .name_path
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("/{}", item.name)),
                Err(_) => format!("id:{fid}"),
            };
            return Ok(ResolvedTarget { item, display_path });
        }

        let segments = parse_remote_segments(trimmed)?;
        if segments.is_empty() {
            return Ok(ResolvedTarget {
                item: virtual_root_item(),
                display_path: "/".to_string(),
            });
        }

        let mut current_id = "/".to_string();
        let mut current_item = virtual_root_item();
        let mut built_path = String::new();
        let mut seen_ids = HashSet::from([current_id.clone()]);
        let opts = ListOptions {
            page_size: 200,
            ..Default::default()
        };

        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            let entries = self.list_dir_all(&current_id, &opts).await?;
            let mut matches: Vec<FileItem> = entries
                .into_iter()
                .filter(|it| it.name == *seg && (is_last || it.is_folder()))
                .collect();

            if matches.is_empty() {
                let attempted = format!("{built_path}/{seg}");
                return Err(McloudError::PathNotFound(attempted));
            }
            if matches.len() > 1 {
                let candidates = matches
                    .iter()
                    .map(|m| format!("{} (id:{})", m.item_type, m.file_id))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(McloudError::AmbiguousPath {
                    path: format!("{built_path}/{seg}"),
                    candidates,
                });
            }

            let matched = matches.remove(0);
            if !is_last && !seen_ids.insert(matched.file_id.clone()) {
                return Err(McloudError::InvalidTarget(format!(
                    "directory cycle detected while resolving {built_path}/{seg}"
                )));
            }
            built_path.push('/');
            built_path.push_str(&matched.name);
            current_id = matched.file_id.clone();
            current_item = matched;
        }

        Ok(ResolvedTarget {
            item: current_item,
            display_path: built_path,
        })
    }

    // --- File Management & Recycle Bin APIs ---

    /// Create a single folder under `parent_file_id` (`POST /hcy/file/create`, `type="folder"`).
    /// `rename_mode`: `"refuse"` (default for mkdir), `"auto_rename"`, or `"force_rename"`.
    pub async fn create_folder(
        &self,
        parent_file_id: &str,
        name: &str,
        rename_mode: &str,
    ) -> Result<CreateFileData> {
        let url = format!("{}/hcy/file/create", self.session.personal_base_url());
        let parent = if parent_file_id.is_empty() {
            "/"
        } else {
            parent_file_id
        };
        let body = json!({
            "parentFileId": parent,
            "name": name,
            "description": "",
            "type": "folder",
            "fileRenameMode": rename_mode,
        });
        // Never auto-retry create to avoid duplicate folders on ambiguous responses.
        self.post_api(&url, &body, &[], false).await
    }

    /// Create remote directory path `/a/b/c`.
    /// When `parents` is true, creates missing ancestors and succeeds if the target folder already exists.
    /// Returns `(folder_id, display_path)`.
    pub async fn ensure_remote_dir(
        &self,
        remote_path: &str,
        parents: bool,
    ) -> Result<(String, String)> {
        let segments = parse_remote_segments(remote_path)?;
        if segments.is_empty() {
            if parents {
                return Ok(("/".to_string(), "/".to_string()));
            }
            return Err(McloudError::InvalidTarget(
                "cannot create root directory '/'".to_string(),
            ));
        }

        let mut parent_id = "/".to_string();
        let mut built_path = String::new();
        let mut seen_ids = HashSet::from([parent_id.clone()]);
        let list_opts = ListOptions {
            page_size: 200,
            ..Default::default()
        };

        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            let entries = self.list_dir_all(&parent_id, &list_opts).await?;
            let existing = entries.into_iter().find(|it| it.name == *seg);

            let next_id = match existing {
                Some(it) => {
                    if !it.is_folder() {
                        return Err(McloudError::InvalidTarget(format!(
                            "a file already exists at {built_path}/{seg}"
                        )));
                    }
                    if is_last && !parents {
                        return Err(McloudError::InvalidTarget(format!(
                            "directory already exists: {built_path}/{seg} (use -p to ignore existing)"
                        )));
                    }
                    it.file_id
                }
                None => {
                    if !is_last && !parents {
                        return Err(McloudError::PathNotFound(format!("{built_path}/{seg}")));
                    }
                    let created = self.create_folder(&parent_id, seg, "refuse").await?;
                    created
                        .file_id
                        .filter(|id| !id.is_empty() && id != "/")
                        .ok_or_else(|| McloudError::Api {
                            endpoint: redact_url_host(&self.session.personal_base_url()),
                            code: "EMPTY_ID".to_string(),
                            message: format!("folder creation did not return fileId for '{seg}'"),
                        })?
                }
            };

            if !seen_ids.insert(next_id.clone()) {
                return Err(McloudError::InvalidTarget(format!(
                    "directory cycle detected while creating {built_path}/{seg}"
                )));
            }
            built_path.push('/');
            built_path.push_str(seg);
            parent_id = next_id;
        }

        Ok((parent_id, built_path))
    }

    /// Rename a file or folder (`POST /hcy/file/update`).
    pub async fn rename_item(&self, file_id: &str, new_name: &str) -> Result<()> {
        if file_id.is_empty() || file_id == "/" {
            return Err(McloudError::InvalidTarget(
                "cannot rename root directory '/'".to_string(),
            ));
        }
        let url = format!("{}/hcy/file/update", self.session.personal_base_url());
        let body = json!({
            "fileId": file_id,
            "name": new_name,
            "description": "",
        });
        let _: Option<Value> = self.post_api_opt(&url, &body, &[], false).await?;
        Ok(())
    }

    /// Move one or more files/folders into `to_parent_file_id` (`POST /hcy/file/batchMove`).
    pub async fn batch_move(&self, file_ids: &[String], to_parent_file_id: &str) -> Result<()> {
        let url = format!("{}/hcy/file/batchMove", self.session.personal_base_url());
        let body = json!({
            "fileIds": file_ids,
            "toParentFileId": to_parent_file_id,
        });
        self.exec_batch_mutation(&url, &body).await
    }

    /// Copy one or more files/folders into `to_parent_file_id` (`POST /hcy/file/batchCopy`).
    pub async fn batch_copy(&self, file_ids: &[String], to_parent_file_id: &str) -> Result<()> {
        let url = format!("{}/hcy/file/batchCopy", self.session.personal_base_url());
        let body = json!({
            "fileIds": file_ids,
            "toParentFileId": to_parent_file_id,
        });
        self.exec_batch_mutation(&url, &body).await
    }

    /// Move one or more files/folders to recycle bin (`POST /hcy/recyclebin/batchTrash`).
    pub async fn batch_trash(&self, file_ids: &[String]) -> Result<()> {
        let url = format!(
            "{}/hcy/recyclebin/batchTrash",
            self.session.personal_base_url()
        );
        let body = json!({ "fileIds": file_ids });
        self.exec_batch_mutation(&url, &body).await
    }

    /// Permanently delete one or more files/folders (`POST /hcy/file/batchDelete`).
    pub async fn batch_delete(&self, file_ids: &[String]) -> Result<()> {
        let url = format!("{}/hcy/file/batchDelete", self.session.personal_base_url());
        let body = json!({ "fileIds": file_ids });
        self.exec_batch_mutation(&url, &body).await
    }

    /// List recycle bin items (`POST /hcy/recyclebin/list`).
    pub async fn list_recyclebin(&self, max_items: Option<usize>) -> Result<Vec<FileItem>> {
        let url = format!("{}/hcy/recyclebin/list", self.session.personal_base_url());
        let mut all = Vec::new();
        let mut cursor = String::new();
        let mut seen = HashSet::new();

        for _ in 0..MAX_LIST_PAGES {
            let body = json!({
                "pageInfo": {
                    "pageCursor": cursor,
                    "pageSize": 100,
                }
            });
            let page: RecycleListData = self.post_api(&url, &body, &[], true).await?;
            for item in page.items {
                all.push(item);
                if let Some(limit) = max_items {
                    if all.len() >= limit {
                        return Ok(all);
                    }
                }
            }
            let next = page.next_page_cursor.unwrap_or_default();
            if next.is_empty() || !seen.insert(next.clone()) {
                break;
            }
            cursor = next;
        }
        Ok(all)
    }

    /// Restore items from recycle bin (`POST /hcy/recyclebin/batchRestore`).
    pub async fn batch_restore(&self, file_ids: &[String]) -> Result<()> {
        let url = format!(
            "{}/hcy/recyclebin/batchRestore",
            self.session.personal_base_url()
        );
        let body = json!({ "fileIds": file_ids });
        self.exec_batch_mutation(&url, &body).await
    }

    /// Permanently empty recycle bin (`POST /hcy/recyclebin/clear`).
    pub async fn clear_recyclebin(&self) -> Result<()> {
        let url = format!("{}/hcy/recyclebin/clear", self.session.personal_base_url());
        let body = json!({});
        self.exec_batch_mutation(&url, &body).await
    }

    async fn exec_batch_mutation(&self, url: &str, body: &Value) -> Result<()> {
        let data: Option<BatchOpData> = self.post_api_opt(url, body, &[], false).await?;
        if let Some(task_id) = data
            .and_then(|d| d.task_id)
            .filter(|id| !id.trim().is_empty())
        {
            self.wait_for_task(&task_id).await?;
        }
        Ok(())
    }

    /// Poll an asynchronous batch task (`POST /hcy/task/get`) until completion.
    pub async fn wait_for_task(&self, task_id: &str) -> Result<()> {
        let url = format!("{}/hcy/task/get", self.session.personal_base_url());
        let body = json!({ "taskId": task_id });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);

        loop {
            let data: TaskGetData = self.post_api(&url, &body, &[], true).await?;
            let status = data
                .task_info
                .as_ref()
                .and_then(|t| t.status.as_deref())
                .unwrap_or("");
            let progress = data.task_info.as_ref().and_then(|t| t.progress);

            if status.eq_ignore_ascii_case("Succeed")
                || (status.is_empty() && progress == Some(100))
            {
                return Ok(());
            }

            if status.eq_ignore_ascii_case("Failed")
                || status.eq_ignore_ascii_case("PartialSucceed")
            {
                let item_errs: Vec<String> = data
                    .batch_file_results
                    .iter()
                    .filter(|r| !matches!(r.err_code.as_deref(), None | Some("0000")))
                    .map(|r| {
                        format!(
                            "{}: code={} {}",
                            r.file_id.as_deref().unwrap_or("?"),
                            r.err_code.as_deref().unwrap_or("?"),
                            r.message.as_deref().unwrap_or("")
                        )
                    })
                    .collect();
                let info_msg = data
                    .task_info
                    .as_ref()
                    .and_then(|t| t.message.clone())
                    .unwrap_or_default();
                let msg = if !item_errs.is_empty() {
                    format!("{status}: {}", item_errs.join("; "))
                } else if !info_msg.is_empty() {
                    format!("{status}: {info_msg}")
                } else {
                    format!("async task {task_id} ended with status={status}")
                };
                return Err(McloudError::Api {
                    endpoint: redact_url_host(&url),
                    code: data
                        .task_info
                        .as_ref()
                        .and_then(|t| t.code.clone())
                        .unwrap_or_else(|| status.to_string()),
                    message: msg,
                });
            }

            if tokio::time::Instant::now() >= deadline {
                return Err(McloudError::Api {
                    endpoint: redact_url_host(&url),
                    code: "TASK_TIMEOUT".to_string(),
                    message: format!(
                        "timed out waiting for async task {task_id} (last status={status:?}, progress={progress:?})"
                    ),
                });
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    // --- File Upload Protocol APIs ---

    /// Initialize file upload or trigger SHA-256 rapid upload (`POST /hcy/file/create`, `type="file"`).
    /// Intentionally never retried automatically to prevent creating duplicate cloud entries.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_file_upload(
        &self,
        parent_file_id: &str,
        file_name: &str,
        file_size: u64,
        sha256_hex: &str,
        content_type: &str,
        parallel_upload: bool,
        part_infos: &[Value],
        rename_mode: &str,
    ) -> Result<CreateFileData> {
        let url = format!("{}/hcy/file/create", self.session.personal_base_url());
        let parent = if parent_file_id.is_empty() {
            "/"
        } else {
            parent_file_id
        };
        let body = json!({
            "contentHash": sha256_hex,
            "contentHashAlgorithm": "SHA256",
            "contentType": content_type,
            "parallelUpload": parallel_upload,
            "partInfos": part_infos,
            "size": file_size,
            "parentFileId": parent,
            "name": file_name,
            "type": "file",
            "fileRenameMode": rename_mode,
        });
        self.post_api(&url, &body, &[], false).await
    }

    /// Fetch presigned upload URLs for a batch of parts (`POST /hcy/file/getUploadUrl`, up to 100 parts).
    pub async fn get_upload_urls(
        &self,
        file_id: &str,
        upload_id: &str,
        part_infos: &[Value],
    ) -> Result<Vec<UploadPartInfo>> {
        let url = format!("{}/hcy/file/getUploadUrl", self.session.personal_base_url());
        let body = json!({
            "fileId": file_id,
            "uploadId": upload_id,
            "partInfos": part_infos,
            "commonAccountInfo": {
                "account": self.session.account,
                "accountType": 1,
            }
        });
        let data: UploadUrlBatchData = self.post_api(&url, &body, &[], true).await?;
        Ok(data.part_infos)
    }

    /// Commit a multipart upload (`POST /hcy/file/complete`).
    pub async fn complete_file_upload(
        &self,
        file_id: &str,
        upload_id: &str,
        sha256_hex: &str,
    ) -> Result<()> {
        let url = format!("{}/hcy/file/complete", self.session.personal_base_url());
        let body = json!({
            "contentHash": sha256_hex,
            "contentHashAlgorithm": "SHA256",
            "uploadId": upload_id,
            "fileId": file_id,
        });
        let _: Option<Value> = self.post_api_opt(&url, &body, &[], true).await?;
        Ok(())
    }

    /// Refresh auth token & routing table:
    /// 1. Tries desktop JSON `POST /user/auth/refreshToken`.
    /// 2. If rejected due to expired token, falls back to the XML refresh endpoint
    ///    (`aas.caiyun.feixin.10086.cn/tellin/authTokenRefresh.do`), which can renew an expired token.
    pub async fn refresh_session(&self) -> Result<Session> {
        let refresh_url = format!("{}/user/auth/refreshToken", self.session.user_base_url());
        let body = json!({
            "userDomainId": self.session.user_domain_id
        });

        let (new_token, valid_secs) = match self
            .post_api::<RefreshTokenData>(&refresh_url, &body, &[], false)
            .await
        {
            Ok(data) => {
                let tok = data
                    .token
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| McloudError::Api {
                        endpoint: redact_url_host(&refresh_url),
                        code: "EMPTY_TOKEN".to_string(),
                        message: "refreshToken returned empty token".to_string(),
                    })?;
                let secs = data
                    .expiretime
                    .as_ref()
                    .and_then(json_to_i64)
                    .filter(|&v| v > 0)
                    .unwrap_or(self.session.token_valid_secs);
                (tok, secs)
            }
            Err(McloudError::SessionExpired { .. }) => {
                self.refresh_token_via_tellin_xml().await?
            }
            Err(e) => return Err(e),
        };

        let mut updated = self.session.clone();
        updated.token = new_token;
        updated.token_get_time_ms = chrono::Utc::now().timestamp_millis();
        updated.token_valid_secs = valid_secs;

        let refreshed_client = McloudClient::new(updated.clone(), self.http_opts)?;
        if let Ok(routes) = refreshed_client.query_route_policy().await {
            if !routes.is_empty() {
                updated.routers = routes;
            }
        }
        Ok(updated)
    }

    async fn refresh_token_via_tellin_xml(&self) -> Result<(String, i64)> {
        let xml_body = format!(
            "<root><token>{}</token><account>{}</account><clienttype>656</clienttype></root>",
            escape_xml(&self.session.token),
            escape_xml(&self.session.account),
        );
        let resp = self
            .api_http
            .post(XML_REFRESH_URL)
            .header(CONTENT_TYPE, "application/xml;charset=UTF-8")
            .header(REFERER, "https://yun.139.com/")
            .header(USER_AGENT, DESKTOP_USER_AGENT)
            .body(xml_body)
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(XML_REFRESH_URL),
                status: status.as_u16(),
                body: truncate_for_error(&text, 240),
            });
        }

        let ret_code = extract_xml_tag(&text, "return").unwrap_or_default();
        if ret_code != "0" {
            let desc = extract_xml_tag(&text, "desc").unwrap_or_default();
            return Err(McloudError::Api {
                endpoint: redact_url_host(XML_REFRESH_URL),
                code: ret_code,
                message: desc,
            });
        }
        let token = extract_xml_tag(&text, "token")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| McloudError::Api {
                endpoint: redact_url_host(XML_REFRESH_URL),
                code: "EMPTY_TOKEN".to_string(),
                message: "authTokenRefresh.do returned empty <token>".to_string(),
            })?;
        let expire_secs = extract_xml_tag(&text, "expiretime")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(2_592_000);
        Ok((token, expire_secs))
    }

    pub async fn query_route_policy(&self) -> Result<Vec<RouteEntry>> {
        let url = format!(
            "{}/user/route/qryRoutePolicy",
            self.session.user_base_url()
        );
        let body = json!({
            "userInfo": { "accountName": self.session.account },
            "modAddrType": 1,
        });
        let data: RoutePolicyData = self.post_api(&url, &body, &[], true).await?;
        Ok(data.route_policy_list)
    }

    // --- Family Cloud APIs ---

    pub async fn list_families(&self) -> Result<Vec<FamilyCloudItem>> {
        let url = format!(
            "{}/hcy/family/adapter/andAlbum/openApi/queryFamilyCloud",
            self.session.family_base_url()
        );
        let body = json!({
            "commonAccountInfo": {
                "userDomainId": self.session.user_domain_id,
                "accountType": "1",
            },
            "pageInfo": {
                "pageNum": 1,
                "pageSize": 100,
            }
        });
        let resp: FamilyListResponse = self.post_raw(&url, &body, &[], true).await?;
        check_family_result(&url, resp.result.as_ref())?;
        Ok(resp.family_cloud_list)
    }

    pub async fn list_family_dir(
        &self,
        cloud_id: &str,
        path: &str,
        catalog_type: i32,
        page_num: u32,
        page_size: u32,
    ) -> Result<FamilyContentListResponse> {
        let url = format!(
            "{}/hcy/family/adapter/andAlbum/openApi/queryContentListV3",
            self.session.family_base_url()
        );
        let body = json!({
            "catalogSortType": 0,
            "contentSortType": 0,
            "catalogType": catalog_type,
            "cloudID": cloud_id,
            "cloudType": 1,
            "sortDirection": 1,
            "path": path,
            "pageInfo": {
                "pageNum": page_num,
                "pageSize": page_size,
            },
            "commonAccountInfo": {
                "userDomainId": self.session.user_domain_id,
                "accountType": "1",
            }
        });
        let resp: FamilyContentListResponse = self.post_raw(&url, &body, &[], true).await?;
        check_family_result(&url, resp.result.as_ref())?;
        Ok(resp)
    }

    pub async fn get_family_download_url(
        &self,
        cloud_id: &str,
        path: &str,
        content_id: &str,
        catalog_type: i32,
    ) -> Result<String> {
        let url = format!(
            "{}/hcy/family/adapter/andAlbum/openApi/getFileDownLoadURLV2",
            self.session.family_base_url()
        );
        let body = json!({
            "commonAccountInfo": {
                "userDomainId": self.session.user_domain_id,
                "accountType": 1,
            },
            "contentID": content_id,
            "extInfo": {
                "isReturnCdnDownloadUrl": 1
            },
            "cloudID": cloud_id,
            "path": path,
            "catalogType": catalog_type,
            "cloudType": 1,
        });
        let resp: FamilyDownloadUrlResponse = self.post_raw(&url, &body, &[], true).await?;
        check_family_result(&url, resp.result.as_ref())?;
        resp.cdn_download_url
            .filter(|s| !s.trim().is_empty())
            .or(resp.download_url.filter(|s| !s.trim().is_empty()))
            .ok_or_else(|| McloudError::Api {
                endpoint: redact_url_host(&url),
                code: "NO_URL".to_string(),
                message: "family download API returned empty downloadURL".to_string(),
            })
    }

    // --- SMS Verification Code Login ---

    /// Send an SMS login verification code to `phone` (`POST /user/sms/getSmsCode`).
    /// If the server requires an interactive slider CAPTCHA (`code == "200059554"`),
    /// returns `McloudError::CaptchaRequired` without attempting to bypass it.
    pub async fn send_sms_code(
        http: &reqwest::Client,
        phone: &str,
        device_id: &str,
        device_info: &str,
    ) -> Result<()> {
        let url = format!("{DEFAULT_USER_BASE_URL}/user/sms/getSmsCode");
        let body = json!({
            "phoneNumber": phone.trim(),
            "random": random_hex_lower(12),
            "mode": 0,
            "reqType": 3,
            "clientType": "710",
        });

        let headers = build_unauth_desktop_headers(device_id, device_info)?;
        let resp = http
            .post(&url)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(&url),
                status: status.as_u16(),
                body: truncate_for_error(&text, 300),
            });
        }

        let envelope: ApiResponse<Value> = serde_json::from_str(&text)?;
        let code = envelope.code.unwrap_or_default();
        let message = envelope.message.unwrap_or_default();
        if code == "0000" || code == "200" {
            return Ok(());
        }
        if code == "200059554" {
            return Err(McloudError::CaptchaRequired {
                code,
                message: if message.is_empty() {
                    "server requested interactive slider verification before sending SMS; use `mcloud login qr` or `mcloud login token` instead".to_string()
                } else {
                    message
                },
            });
        }
        let friendly = match code.as_str() {
            "200050437" => "SMS rate limit reached; wait and try again later".to_string(),
            _ => message,
        };
        Err(McloudError::Api {
            endpoint: redact_url_host(&url),
            code,
            message: friendly,
        })
    }

    /// Authenticate with phone number + SMS verification code (`POST /user/thirdlogin`, `pintype="5"`).
    /// Returns either an authenticated `Session` or an `UntrustedDeviceChallenge` (`200059525`).
    pub async fn login_with_sms(
        http: &reqwest::Client,
        phone: &str,
        sms_code: &str,
        device_id: &str,
        device_info: &str,
    ) -> Result<LoginOutcome> {
        let url = format!("{DEFAULT_USER_BASE_URL}/user/thirdlogin");
        let body = json!({
            "clientType": "710",
            "cpid": "332",
            "dycpwd": sms_code.trim(),
            "extInfo": {
                "ifOpenAccount": 1
            },
            "loginMode": "0",
            "msisdn": phone.trim(),
            "pintype": "5",
            "verType": "2",
            "version": DEFAULT_APP_VERSION,
        });

        let headers = build_unauth_desktop_headers(device_id, device_info)?;
        let resp = http
            .post(&url)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(&url),
                status: status.as_u16(),
                body: truncate_for_error(&text, 300),
            });
        }

        let envelope: ApiResponse<Value> = serde_json::from_str(&text)?;
        let code = envelope.code.unwrap_or_default();
        let message = envelope.message.unwrap_or_default();

        match code.as_str() {
            "0000" => {
                let user_info = decode_thirdlogin_data(&url, envelope.data.as_ref())?;
                let session = build_session_from_login(
                    user_info,
                    device_id.to_string(),
                    device_info.to_string(),
                    "sms-login",
                )?;
                Ok(LoginOutcome::Authenticated(session))
            }
            "200059525" => {
                let user_info = decode_thirdlogin_data(&url, envelope.data.as_ref())?;
                let challenge = build_untrusted_challenge(
                    user_info,
                    device_id.to_string(),
                    device_info.to_string(),
                )?;
                Ok(LoginOutcome::UntrustedDeviceAuth(challenge))
            }
            "9441" => Err(McloudError::Api {
                endpoint: redact_url_host(&url),
                code,
                message: "invalid SMS verification code".to_string(),
            }),
            "9442" => Err(McloudError::Api {
                endpoint: redact_url_host(&url),
                code,
                message: "SMS verification code expired; request a new code".to_string(),
            }),
            _ => Err(McloudError::Api {
                endpoint: redact_url_host(&url),
                code,
                message,
            }),
        }
    }

    /// Poll secondary authorization QR status for untrusted devices (`POST /user/device/getUserAuthDevInfo`).
    pub async fn poll_untrusted_device_auth(
        http: &reqwest::Client,
        challenge: &UntrustedDeviceChallenge,
    ) -> Result<DeviceAuthPollStatus> {
        let url = format!("{DEFAULT_USER_BASE_URL}/user/device/getUserAuthDevInfo");
        let body = json!({
            "queryType": 1,
            "authRecordID": challenge.auth_record_id,
            "deviceID": challenge.prim_device_id,
            "phoneNumber": challenge.account,
        });

        let headers = build_unauth_desktop_headers(&challenge.device_id, &challenge.device_info)?;
        let resp = http
            .post(&url)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(&url),
                status: status.as_u16(),
                body: truncate_for_error(&text, 300),
            });
        }

        let envelope: ApiResponse<AuthDevInfoData> = serde_json::from_str(&text)?;
        let code = envelope.code.unwrap_or_default();
        if code != "0000" && code != "200" {
            return Err(McloudError::Api {
                endpoint: redact_url_host(&url),
                code,
                message: envelope.message.unwrap_or_default(),
            });
        }

        if let Some(data) = envelope.data {
            for item in data.user_auth_dev_info_list {
                if item.device_id.as_deref() == Some(challenge.prim_device_id.as_str()) {
                    let result_num = item.auth_result.as_ref().and_then(json_to_i64);
                    if result_num == Some(1) {
                        if let Some(tok) = item.token.filter(|t| !t.trim().is_empty()) {
                            let session = Session {
                                account: challenge.account.clone(),
                                token: tok,
                                user_domain_id: challenge.user_domain_id.clone(),
                                cutover_status: challenge.cutover_status,
                                routers: challenge.routers.clone(),
                                machine_id: challenge.device_id.clone(),
                                device_info: challenge.device_info.clone(),
                                app_version: DEFAULT_APP_VERSION.to_string(),
                                token_get_time_ms: chrono::Utc::now().timestamp_millis(),
                                token_valid_secs: challenge.token_valid_secs,
                                source: Some("device-auth".to_string()),
                            };
                            session.validate()?;
                            return Ok(DeviceAuthPollStatus::Approved(session));
                        }
                    } else if result_num == Some(2) {
                        return Ok(DeviceAuthPollStatus::Rejected);
                    }
                }
            }
        }
        Ok(DeviceAuthPollStatus::Waiting)
    }

    // --- QR Code Login ---

    pub fn create_qr_login_challenge() -> QrLoginChallenge {
        let session_id = random_guid32();
        let (device_id, device_info) = synthesize_device_identity(DEFAULT_APP_VERSION);
        let qr_url = format!(
            "https://yun.139.com/w/#/qrcLogin?dID={device_id}&sID={session_id}&cType=11&ver={DEFAULT_APP_VERSION}"
        );
        QrLoginChallenge {
            session_id,
            device_id,
            device_info,
            qr_url,
        }
    }

    pub async fn poll_qr_login(
        http: &reqwest::Client,
        challenge: &QrLoginChallenge,
    ) -> Result<QrPollStatus> {
        let url = format!("{DEFAULT_USER_BASE_URL}/user/thirdlogin");
        let body = json!({
            "clientType": "710",
            "cpid": "332",
            "dycpwd": challenge.session_id,
            "extInfo": {
                "ifOpenAccount": 0
            },
            "loginMode": "0",
            "msisdn": "",
            "pintype": "21",
            "verType": "2",
            "version": DEFAULT_APP_VERSION,
        });

        let headers = build_unauth_desktop_headers(&challenge.device_id, &challenge.device_info)?;
        let resp = http
            .post(&url)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(&url),
                status: status.as_u16(),
                body: truncate_for_error(&text, 300),
            });
        }

        let envelope: ApiResponse<Value> = serde_json::from_str(&text)?;
        let code = envelope.code.unwrap_or_default();
        let message = envelope.message.unwrap_or_default();

        match code.as_str() {
            "0000" => {
                let user_info = decode_thirdlogin_data(&url, envelope.data.as_ref())?;
                let session = build_session_from_login(
                    user_info,
                    challenge.device_id.clone(),
                    challenge.device_info.clone(),
                    "qr-login",
                )?;
                Ok(QrPollStatus::Authenticated(session))
            }
            "200059541" | "200059544" => Ok(QrPollStatus::WaitingScan),
            "200059548" => Ok(QrPollStatus::ScannedWaitingConfirm),
            "200059549" => Ok(QrPollStatus::Canceled),
            "-10062" | "200059542" => Ok(QrPollStatus::Expired),
            "200059525" => {
                let user_info = decode_thirdlogin_data(&url, envelope.data.as_ref())?;
                let auth_ch = build_untrusted_challenge(
                    user_info,
                    challenge.device_id.clone(),
                    challenge.device_info.clone(),
                )?;
                Ok(QrPollStatus::UntrustedDeviceAuth(auth_ch))
            }
            _ => Ok(QrPollStatus::Failed { code, message }),
        }
    }

    // --- Token / Cookie Login (verifies token online, resolves userDomainId & routes) ---

    pub async fn login_with_token(raw_token: &str, http_opts: HttpOptions) -> Result<Session> {
        let (account, token) = parse_authorization_token(raw_token)?;
        let (machine_id, device_info) = synthesize_device_identity(DEFAULT_APP_VERSION);
        let http = Self::unauthenticated_http(http_opts)?;

        // Step 1: Query `/user/status/query` to obtain userDomainId & cutoverStatus and validate token.
        let status_url = format!("{DEFAULT_USER_BASE_URL}/user/status/query");
        let auth = basic_auth_header(&account, &token);
        let route_code = format!("routeCode={account},type=2");
        let mut hdrs = HeaderMap::new();
        for (k, v) in [
            (CONTENT_TYPE.as_str(), "application/json;charset=utf-8"),
            (USER_AGENT.as_str(), DESKTOP_USER_AGENT),
            (AUTHORIZATION.as_str(), auth.as_str()),
            ("x-yun-app-channel", APP_CHANNEL),
            ("x-yun-client-info", device_info.as_str()),
            ("x-DeviceInfo", device_info.as_str()),
            ("x-yun-device-id", machine_id.as_str()),
            ("x-yun-market-source", "000"),
            ("x-yun-module-type", "100"),
            ("x-yun-svc-type", "1"),
            ("x-ExpRoute-Code", route_code.as_str()),
            ("x-yun-api-version", "v1"),
        ] {
            insert_header(&mut hdrs, k, v)?;
        }

        let resp = http
            .post(&status_url)
            .headers(hdrs)
            .json(&json!({ "account": account }))
            .send()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| McloudError::Network(e.without_url()))?;
        if !status.is_success() {
            return Err(McloudError::HttpStatus {
                host: redact_url_host(&status_url),
                status: status.as_u16(),
                body: truncate_for_error(&text, 300),
            });
        }
        let env: ApiResponse<UserStatusData> = serde_json::from_str(&text)?;
        let code = env.code.unwrap_or_default();
        if code != "0000" {
            let msg = env.message.unwrap_or_default();
            if is_session_expired_code(&code) {
                return Err(McloudError::SessionExpired { code, message: msg });
            }
            return Err(McloudError::Api {
                endpoint: redact_url_host(&status_url),
                code,
                message: msg,
            });
        }
        let status_data = env.data.ok_or_else(|| McloudError::Api {
            endpoint: redact_url_host(&status_url),
            code: "EMPTY_DATA".to_string(),
            message: "/user/status/query returned empty data".to_string(),
        })?;

        let mut session = Session {
            account,
            token,
            user_domain_id: status_data.user_domain_id,
            cutover_status: status_data.cutover_status,
            routers: Vec::new(),
            machine_id,
            device_info,
            app_version: DEFAULT_APP_VERSION.to_string(),
            token_get_time_ms: chrono::Utc::now().timestamp_millis(),
            token_valid_secs: 2_592_000,
            source: Some("token-login".to_string()),
        };
        session.validate()?;

        // Step 2: Fetch dynamic routing policy and verify quota call succeeds.
        let client = McloudClient::new(session.clone(), http_opts)?;
        if let Ok(routes) = client.query_route_policy().await {
            if !routes.is_empty() {
                session.routers = routes;
            }
        }
        // Online verification that token works on authenticated API
        let verified_client = McloudClient::new(session.clone(), http_opts)?;
        let _ = verified_client.quota().await?;
        Ok(session)
    }

    /// Ensure `routers` are populated for freshly logged-in sessions.
    pub async fn ensure_routes(mut session: Session, http_opts: HttpOptions) -> Result<Session> {
        if session.routers.is_empty() {
            let client = McloudClient::new(session.clone(), http_opts)?;
            if let Ok(routes) = client.query_route_policy().await {
                if !routes.is_empty() {
                    session.routers = routes;
                }
            }
        }
        Ok(session)
    }
}

fn build_http_client(
    connect_timeout: Duration,
    read_timeout: Duration,
    http_opts: HttpOptions,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .pool_idle_timeout(Duration::from_secs(60));
    if http_opts.force_ipv4 {
        builder = builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    Ok(builder.build()?)
}

fn build_unauth_desktop_headers(device_id: &str, device_info: &str) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (k, v) in [
        (CONTENT_TYPE.as_str(), "application/json;charset=utf-8"),
        (USER_AGENT.as_str(), DESKTOP_USER_AGENT),
        ("x-yun-client-info", device_info),
        ("x-DeviceInfo", device_info),
        ("x-yun-device-id", device_id),
        ("x-MM-Source", "000"),
        ("x-huawei-channelSrc", "10200153"),
        ("x-UserAgent", "PC"),
    ] {
        insert_header(&mut headers, k, v)?;
    }
    Ok(headers)
}

fn decode_thirdlogin_data(url: &str, data: Option<&Value>) -> Result<LoginUserInfo> {
    let cipher_hex = data.and_then(|v| v.as_str()).ok_or_else(|| McloudError::Api {
        endpoint: redact_url_host(url),
        code: "EMPTY_DATA".to_string(),
        message: "login response missing encrypted data field".to_string(),
    })?;
    let plain_json = decrypt_login_payload_hex(cipher_hex)?;
    Ok(serde_json::from_str(&plain_json)?)
}

fn build_session_from_login(
    user_info: LoginUserInfo,
    machine_id: String,
    device_info: String,
    source: &str,
) -> Result<Session> {
    let token_valid_secs = user_info
        .expiretime
        .as_ref()
        .and_then(json_to_i64)
        .filter(|&v| v > 0)
        .unwrap_or(2_592_000);
    let session = Session {
        account: user_info.account,
        token: user_info.token,
        user_domain_id: user_info.user_domain_id,
        cutover_status: user_info.cutover_status,
        routers: user_info.router_info,
        machine_id,
        device_info,
        app_version: DEFAULT_APP_VERSION.to_string(),
        token_get_time_ms: chrono::Utc::now().timestamp_millis(),
        token_valid_secs,
        source: Some(source.to_string()),
    };
    session.validate()?;
    Ok(session)
}

fn build_untrusted_challenge(
    user_info: LoginUserInfo,
    device_id: String,
    device_info: String,
) -> Result<UntrustedDeviceChallenge> {
    let ext = user_info.ext_info.ok_or_else(|| McloudError::Api {
        endpoint: "user-njs.yun.139.com".to_string(),
        code: "200059525".to_string(),
        message: "untrusted device authorization response missing extInfo".to_string(),
    })?;
    let auth_record_id = ext
        .log_in_auth_info_record_id
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| McloudError::Api {
            endpoint: "user-njs.yun.139.com".to_string(),
            code: "200059525".to_string(),
            message: "untrusted device authorization missing logInAuthInfoRecordId".to_string(),
        })?;
    let prim_device_id = ext
        .prim_devce_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| device_id.trim_end_matches("-ENDIN").to_string());

    let qr_payload = json!({
        "account": user_info.account,
        "deviceID": prim_device_id,
        "authRecordID": auth_record_id,
    });
    let b64 = BASE64_STANDARD.encode(qr_payload.to_string().as_bytes());
    let qr_url = format!(
        "https://caiyun.feixin.10086.cn:7071/portal/app/launch.html?userInfo={b64}&url=mcloud://untrustedDeviceAuthorize"
    );
    let token_valid_secs = user_info
        .expiretime
        .as_ref()
        .and_then(json_to_i64)
        .filter(|&v| v > 0)
        .unwrap_or(2_592_000);

    Ok(UntrustedDeviceChallenge {
        account: user_info.account,
        user_domain_id: user_info.user_domain_id,
        cutover_status: user_info.cutover_status,
        routers: user_info.router_info,
        token_valid_secs,
        auth_record_id,
        prim_device_id,
        device_id,
        device_info,
        qr_url,
    })
}

fn check_family_result(
    endpoint: &str,
    hdr: Option<&crate::models::FamilyResultHeader>,
) -> Result<()> {
    let Some(h) = hdr else {
        return Err(McloudError::Api {
            endpoint: redact_url_host(endpoint),
            code: "MISSING_RESULT".to_string(),
            message: "family API response missing result header".to_string(),
        });
    };
    if h.result_code != "0" {
        let msg = h.result_desc.clone().unwrap_or_default();
        if is_session_expired_code(&h.result_code) {
            return Err(McloudError::SessionExpired {
                code: h.result_code.clone(),
                message: msg,
            });
        }
        return Err(McloudError::Api {
            endpoint: redact_url_host(endpoint),
            code: h.result_code.clone(),
            message: msg,
        });
    }
    Ok(())
}

pub fn virtual_root_item() -> FileItem {
    FileItem {
        file_id: "/".to_string(),
        parent_file_id: None,
        name: "/".to_string(),
        item_type: "folder".to_string(),
        file_extension: None,
        category: None,
        created_at: None,
        updated_at: None,
        size: None,
        starred: None,
        system_dir: Some(true),
        content_hash: None,
        content_hash_algorithm: None,
        revision_id: None,
    }
}

pub fn parse_remote_segments(path: &str) -> Result<Vec<String>> {
    let mut segs = Vec::new();
    for part in path.split('/') {
        let p = part.trim();
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." {
            return Err(McloudError::InvalidTarget(format!(
                "path traversal '..' is not allowed in remote path: {path}"
            )));
        }
        segs.push(p.to_string());
    }
    Ok(segs)
}

fn insert_header(map: &mut HeaderMap, key: &str, val: &str) -> Result<()> {
    let name = HeaderName::from_bytes(key.as_bytes())
        .map_err(|e| McloudError::InvalidSession(format!("invalid header name '{key}': {e}")))?;
    let value = HeaderValue::from_str(val)
        .map_err(|e| McloudError::InvalidSession(format!("invalid header value for '{key}': {e}")))?;
    map.insert(name, value);
    Ok(())
}

fn json_to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn truncate_for_error(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Safe lightweight XML tag extractor (rejects DOCTYPE/ENTITY to prevent XXE).
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return None;
    }
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_remote_segments() {
        assert_eq!(parse_remote_segments("/").unwrap(), Vec::<String>::new());
        assert_eq!(parse_remote_segments("").unwrap(), Vec::<String>::new());
        assert_eq!(
            parse_remote_segments("/Videos/2026/demo.mp4").unwrap(),
            vec!["Videos", "2026", "demo.mp4"]
        );
        assert_eq!(
            parse_remote_segments("docs//sub/./a.pdf/").unwrap(),
            vec!["docs", "sub", "a.pdf"]
        );
        assert!(parse_remote_segments("/a/../b").is_err());
    }

    #[test]
    fn test_extract_xml_tag() {
        let xml = "<root><return>0</return><token>abc123</token><expiretime>2592000</expiretime></root>";
        assert_eq!(extract_xml_tag(xml, "return").as_deref(), Some("0"));
        assert_eq!(extract_xml_tag(xml, "token").as_deref(), Some("abc123"));
        assert_eq!(extract_xml_tag(xml, "expiretime").as_deref(), Some("2592000"));

        let xxe = "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><Error><Message>&xxe;</Message></Error>";
        assert_eq!(extract_xml_tag(xxe, "Message"), None);
    }
}
