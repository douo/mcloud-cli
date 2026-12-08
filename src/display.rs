use chrono::{DateTime, FixedOffset, Utc};
use qrcode::{Color, QrCode};

use crate::models::{FileItem, QuotaData, SearchRow};
use crate::session::Session;

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.2} {}", UNITS[idx])
}

pub fn format_timestamp(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "-".to_string();
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        let cst = FixedOffset::east_opt(8 * 3600).unwrap();
        return dt.with_timezone(&cst).format("%Y-%m-%d %H:%M:%S").to_string();
    }
    if s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit()) {
        return format!(
            "{}-{}-{} {}:{}:{}",
            &s[0..4],
            &s[4..6],
            &s[6..8],
            &s[8..10],
            &s[10..12],
            &s[12..14]
        );
    }
    s.to_string()
}

pub fn format_epoch_ms(ms: i64) -> String {
    if ms <= 0 {
        return "-".to_string();
    }
    let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ms) else {
        return ms.to_string();
    };
    let cst = FixedOffset::east_opt(8 * 3600).unwrap();
    dt.with_timezone(&cst)
        .format("%Y-%m-%d %H:%M:%S +08:00")
        .to_string()
}

pub fn print_file_list(items: &[FileItem], long: bool, show_id: bool) {
    if items.is_empty() {
        println!("(empty)");
        return;
    }
    if !long && !show_id {
        for item in items {
            if item.is_folder() {
                println!("{}/", item.name);
            } else {
                println!("{}", item.name);
            }
        }
        return;
    }

    for item in items {
        let kind = if item.is_folder() { "d" } else { "-" };
        let size = if item.is_folder() {
            "-".to_string()
        } else {
            format_size(item.size.unwrap_or(0))
        };
        let mtime = format_timestamp(item.updated_at.as_deref());
        let name = if item.is_folder() {
            format!("{}/", item.name)
        } else {
            item.name.clone()
        };
        if show_id {
            println!("{kind}  {size:>10}  {mtime:<19}  {:<44}  {name}", item.file_id);
        } else {
            println!("{kind}  {size:>10}  {mtime:<19}  {name}");
        }
    }
}

pub fn print_search_rows(rows: &[SearchRow], show_id: bool) {
    if rows.is_empty() {
        println!("(no matches)");
        return;
    }
    for row in rows {
        let kind = if row.is_folder() { "d" } else { "-" };
        let size = if row.is_folder() {
            "-".to_string()
        } else {
            format_size(row.size_bytes())
        };
        let mtime = format_timestamp(row.updated_at.as_deref());
        let full = row.full_path();
        if show_id {
            println!("{kind}  {size:>10}  {mtime:<19}  {:<44}  {full}", row.file_id);
        } else {
            println!("{kind}  {size:>10}  {mtime:<19}  {full}");
        }
    }
}

pub fn print_quota(q: &QuotaData) {
    // Quota sizes from `/user/disk/quota/detail` are returned in MiB.
    // `diskSize`, `freeDiskSize`, and `quotaList[].usedSize` are reported in MiB.
    const MIB: u64 = 1024 * 1024;
    let total_bytes = q.disk_size.saturating_mul(MIB);
    let free_bytes = q.free_disk_size.saturating_mul(MIB);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    let pct = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };
    println!("Total: {}", format_size(total_bytes));
    println!("Used:  {} ({pct:.2}%)", format_size(used_bytes));
    println!("Free:  {}", format_size(free_bytes));
    if !q.quota_list.is_empty() {
        println!("\nBreakdown:");
        for d in &q.quota_list {
            println!(
                "  - {:<16} {}",
                d.drive_name,
                format_size(d.used_size.saturating_mul(MIB))
            );
        }
    }
}

pub fn print_session_info(session: &Session, show_token: bool) {
    println!("Account:        {}", session.masked_account());
    println!("UserDomainId:   {}", session.user_domain_id);
    println!("CutoverStatus:  {}", session.cutover_status);
    println!(
        "Source:         {}",
        session.source.as_deref().unwrap_or("-")
    );
    println!("SessionId:      {}", session.machine_id);
    println!(
        "TokenAcquired:  {}",
        format_epoch_ms(session.token_get_time_ms)
    );
    if let Some(exp_ms) = session.token_expiry_ms() {
        let now_ms = Utc::now().timestamp_millis();
        let rem_days = (exp_ms - now_ms) as f64 / (86400.0 * 1000.0);
        if rem_days >= 0.0 {
            println!(
                "TokenExpires:   {} ({rem_days:.1} days remaining)",
                format_epoch_ms(exp_ms)
            );
        } else {
            println!("TokenExpires:   {} (EXPIRED)", format_epoch_ms(exp_ms));
        }
    }
    if show_token {
        println!("Token:          {}", session.token);
    } else {
        println!(
            "Token:          <redacted, len={}> (pass --show-token to reveal)",
            session.token.len()
        );
    }
    println!("Routes:");
    println!("  personal:     {}", session.personal_base_url());
    println!("  user:         {}", session.user_base_url());
    println!("  search:       {}", session.search_base_url());
    println!("  family:       {}", session.family_base_url());
}

/// Render a compact UTF-8 half-block QR code suitable for SSH/Linux terminals.
pub fn render_qr_terminal(content: &str) -> Result<String, qrcode::types::QrError> {
    let code = QrCode::new(content.as_bytes())?;
    let width = code.width();
    let quiet = 2usize;
    let total = width + quiet * 2;

    let is_dark = |x: usize, y: usize| -> bool {
        if x < quiet || y < quiet || x >= width + quiet || y >= width + quiet {
            false
        } else {
            code[(x - quiet, y - quiet)] == Color::Dark
        }
    };

    let mut out = String::new();
    let mut y = 0;
    while y < total {
        for x in 0..total {
            let top = is_dark(x, y);
            let bottom = if y + 1 < total {
                is_dark(x, y + 1)
            } else {
                false
            };
            let ch = match (top, bottom) {
                (false, false) => '█',
                (false, true) => '▀',
                (true, false) => '▄',
                (true, true) => ' ',
            };
            out.push(ch);
        }
        out.push('\n');
        y += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_size() {
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1024), "1.00 KiB");
        assert_eq!(format_size(1024 * 1024 * 3 / 2), "1.50 MiB");
    }

    #[test]
    fn test_format_timestamp() {
        assert_eq!(
            format_timestamp(Some("20261207221651")),
            "2026-12-07 22:16:51"
        );
        assert_eq!(
            format_timestamp(Some("2026-12-07T14:16:51.123Z")),
            "2026-12-07 22:16:51"
        );
    }

    #[test]
    fn test_render_qr_terminal() {
        let qr = render_qr_terminal("https://yun.139.com/w/#/qrcLogin?sID=TEST").unwrap();
        assert!(!qr.is_empty());
        assert!(qr.contains('█'));
    }
}
