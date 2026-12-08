use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    #[serde(default)]
    pub success: Option<bool>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    pub data: Option<T>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RouteEntry {
    #[serde(default)]
    pub mod_name: String,
    #[serde(default)]
    pub https_url: String,
    #[serde(default)]
    pub http_url: Option<String>,
    #[serde(default)]
    pub hash_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserStatusData {
    #[serde(default)]
    pub cutover_status: i32,
    #[serde(default)]
    pub user_domain_id: String,
    #[serde(default)]
    pub phone_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaData {
    #[serde(default)]
    pub free_disk_size: u64,
    #[serde(default)]
    pub disk_size: u64,
    #[serde(default)]
    pub quota_list: Vec<DriveQuota>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveQuota {
    #[serde(default)]
    pub drive_type: i32,
    #[serde(default)]
    pub drive_name: String,
    #[serde(default)]
    pub used_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileListData {
    #[serde(default)]
    pub items: Vec<FileItem>,
    #[serde(default)]
    pub next_page_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileItem {
    #[serde(default)]
    pub file_id: String,
    #[serde(default)]
    pub parent_file_id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub item_type: String,
    #[serde(default)]
    pub file_extension: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub starred: Option<bool>,
    #[serde(default)]
    pub system_dir: Option<bool>,
    #[serde(default)]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub content_hash_algorithm: Option<String>,
    #[serde(default)]
    pub revision_id: Option<String>,
}

impl FileItem {
    pub fn is_folder(&self) -> bool {
        self.item_type.eq_ignore_ascii_case("folder")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilePathData {
    #[serde(rename = "type", default)]
    pub item_type: Option<String>,
    #[serde(default)]
    pub name_path: Option<String>,
    #[serde(default)]
    pub id_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadUrlData {
    #[serde(default)]
    pub file_id: String,
    #[serde(default)]
    pub err_code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub expiration: Option<String>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub cdn_url: Option<String>,
    #[serde(default)]
    pub cdn_switch: Option<serde_json::Value>,
    #[serde(default)]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub content_hash_algorithm: Option<String>,
}

impl DownloadUrlData {
    /// Choose the best download URL: prefer `cdnUrl` if requested and non-empty, else `url`.
    pub fn pick_url(&self, prefer_cdn: bool) -> Option<&str> {
        let cdn = self.cdn_url.as_deref().filter(|s| !s.trim().is_empty());
        let direct = self.url.as_deref().filter(|s| !s.trim().is_empty());
        if prefer_cdn {
            cdn.or(direct)
        } else {
            direct.or(cdn)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshTokenData {
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub expiretime: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutePolicyData {
    #[serde(default)]
    pub route_policy_list: Vec<RouteEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginExtInfo {
    #[serde(default)]
    pub log_in_auth_info_record_id: Option<String>,
    #[serde(rename = "primDevceID", default)]
    pub prim_devce_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginUserInfo {
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub user_domain_id: String,
    #[serde(default)]
    pub cutover_status: i32,
    #[serde(default)]
    pub router_info: Vec<RouteEntry>,
    #[serde(default)]
    pub expiretime: Option<serde_json::Value>,
    #[serde(default)]
    pub ext_info: Option<LoginExtInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthDevInfoData {
    #[serde(default)]
    pub user_auth_dev_info_list: Vec<AuthDevInfoItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthDevInfoItem {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub auth_result: Option<serde_json::Value>,
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchError {
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchFileResponse {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub result_code: Option<i64>,
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub count: Option<u64>,
    #[serde(default)]
    pub rows: Vec<SearchRow>,
    #[serde(default)]
    pub error: Option<SearchError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchRow {
    #[serde(default)]
    pub file_id: String,
    #[serde(default)]
    pub parent_file_id: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub name_path: Option<String>,
    #[serde(default)]
    pub id_path: Option<String>,
    #[serde(rename = "type", default)]
    pub row_type: Option<String>,
    #[serde(default)]
    pub size: Option<serde_json::Value>,
    #[serde(default)]
    pub extension: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub content_hash: Option<String>,
}

impl SearchRow {
    pub fn is_folder(&self) -> bool {
        self.row_type.as_deref() == Some("2")
    }

    pub fn size_bytes(&self) -> u64 {
        match &self.size {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
            Some(serde_json::Value::String(s)) => s.parse::<u64>().unwrap_or(0),
            _ => 0,
        }
    }

    pub fn full_path(&self) -> String {
        let base = self.name_path.as_deref().unwrap_or("").trim();
        if base.is_empty() {
            return format!("/{}", self.name);
        }
        let prefixed = if base.starts_with('/') {
            base.to_string()
        } else {
            format!("/{base}")
        };
        if prefixed.ends_with(&format!("/{}", self.name)) || prefixed == format!("/{}", self.name) {
            prefixed
        } else if prefixed == "/" {
            format!("/{}", self.name)
        } else {
            format!("{prefixed}/{}", self.name)
        }
    }
}

// --- Family Cloud models ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyResultHeader {
    #[serde(default)]
    pub result_code: String,
    #[serde(default)]
    pub result_desc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyListResponse {
    pub result: Option<FamilyResultHeader>,
    #[serde(default)]
    pub family_cloud_list: Vec<FamilyCloudItem>,
    #[serde(default)]
    pub total_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyCloudItem {
    #[serde(rename = "familyID", alias = "cloudID", default)]
    pub family_id: String,
    #[serde(rename = "familyName", alias = "cloudName", default)]
    pub family_name: String,
    #[serde(default)]
    pub member_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyContentListResponse {
    pub result: Option<FamilyResultHeader>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub cloud_catalog_list: Vec<FamilyCatalogItem>,
    #[serde(default)]
    pub cloud_content_list: Vec<FamilyContentItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyCatalogItem {
    #[serde(rename = "catalogID", default)]
    pub catalog_id: String,
    #[serde(default)]
    pub catalog_name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub catalog_type: Option<i32>,
    #[serde(default)]
    pub last_update_time: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyContentItem {
    #[serde(rename = "contentID", default)]
    pub content_id: String,
    #[serde(default)]
    pub content_name: String,
    #[serde(default)]
    pub content_size: Option<u64>,
    #[serde(default)]
    pub content_suffix: Option<String>,
    #[serde(default)]
    pub last_update_time: Option<String>,
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyDownloadUrlResponse {
    pub result: Option<FamilyResultHeader>,
    #[serde(rename = "downloadURL", default)]
    pub download_url: Option<String>,
    #[serde(rename = "cdnDownloadURL", default)]
    pub cdn_download_url: Option<String>,
}

// --- File Management, Async Task, Recycle Bin & Upload models ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateFileData {
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub parent_file_id: Option<String>,
    #[serde(default)]
    pub upload_id: Option<String>,
    #[serde(default)]
    pub rapid_upload: Option<bool>,
    #[serde(default)]
    pub exist: Option<bool>,
    #[serde(default)]
    pub part_infos: Option<Vec<UploadPartInfo>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadPartInfo {
    pub part_number: i32,
    #[serde(default)]
    pub part_size: Option<u64>,
    #[serde(default)]
    pub upload_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadUrlBatchData {
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub upload_id: Option<String>,
    #[serde(default)]
    pub part_infos: Vec<UploadPartInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchOpData {
    #[serde(default)]
    pub task_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskGetData {
    #[serde(default)]
    pub task_info: Option<TaskInfo>,
    #[serde(default)]
    pub batch_file_results: Vec<BatchFileResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskInfo {
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub progress: Option<i64>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchFileResult {
    #[serde(default)]
    pub file_id: Option<String>,
    #[serde(default)]
    pub err_code: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecycleListData {
    #[serde(default)]
    pub items: Vec<FileItem>,
    #[serde(default)]
    pub next_page_cursor: Option<String>,
}
