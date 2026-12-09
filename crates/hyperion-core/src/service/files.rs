//! The per-hosting file manager and log viewer.

use super::*;

impl<A: AdapterPort + 'static> HostingService<A> {
    /// List one directory inside a hosting's htdocs root. Returns the
    /// (echoed) relative path + the entries. All entries are RELATIVE
    /// to htdocs — operators can navigate without leaking the absolute
    /// filesystem layout.
    pub async fn hosting_file_list(
        &self,
        sel: HostingSelector,
        rel_path: String,
    ) -> Result<(String, Vec<hyperion_types::HostingFileEntry>), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let abs = hyperion_adapters::files::resolve_inside_jail(&jail, &rel_path)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        let mut entries = Vec::new();
        let mut rd = tokio::fs::read_dir(&abs)
            .await
            .map_err(|e| RpcError::Validation {
                message: format!("read_dir: {e}"),
            })?;
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| RpcError::Internal_with(format!("read entry: {e}")))?
        {
            let name = entry.file_name().to_string_lossy().to_string();
            // Skip dotfiles starting with .. (paranoia — they shouldn't
            // be there) and hidden control files like .DS_Store noise.
            if name.starts_with("..") {
                continue;
            }
            let md = match entry.metadata().await {
                Ok(m) => m,
                Err(_) => continue,
            };
            let kind = if md.is_dir() {
                "dir"
            } else if md.file_type().is_symlink() {
                "symlink"
            } else if md.is_file() {
                "file"
            } else {
                "other"
            };
            let mime = if kind == "file" {
                hyperion_adapters::files::guess_mime(&name).to_string()
            } else {
                String::new()
            };
            // Offered for anything that is not a known binary type: the
            // extension says nothing about `.htaccess`, `.env` or a
            // `Makefile`, and those are the files an operator comes here
            // for. The read looks at the bytes and refuses real binaries.
            let inline_viewable = kind == "file"
                && md.len() <= hyperion_adapters::files::MAX_INLINE_BYTES
                && !hyperion_adapters::files::is_known_binary(&mime);
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                md.permissions().mode() & 0o7777
            };
            let rel = if rel_path.is_empty() || rel_path == "/" {
                name.clone()
            } else {
                format!("{}/{}", rel_path.trim_end_matches('/'), name)
            };
            let modified_at = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            entries.push(hyperion_types::HostingFileEntry {
                name,
                rel_path: rel,
                kind: kind.to_string(),
                size: md.len(),
                modified_at,
                mime,
                inline_viewable,
                mode,
            });
        }
        // Directories first, then by name the way a person reads it:
        // `README` does not sort ahead of `index.php` for being uppercase.
        entries.sort_by(|a, b| {
            (a.kind != "dir")
                .cmp(&(b.kind != "dir"))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok((rel_path, entries))
    }

    pub async fn hosting_file_download(
        &self,
        sel: HostingSelector,
        rel_path: String,
    ) -> Result<(String, String, String), RpcError> {
        use base64::Engine;
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let (bytes, name) = hyperion_adapters::files::read_raw_in_jail(&jail, &rel_path)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        let mime = hyperion_adapters::files::guess_mime(&name).to_string();
        let bytes_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok((rel_path, bytes_b64, mime))
    }

    pub async fn hosting_file_write(
        &self,
        sel: HostingSelector,
        rel_path: String,
        bytes_b64: String,
        expect_version: Option<String>,
        create_only: bool,
    ) -> Result<(), RpcError> {
        use base64::Engine;
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(bytes_b64.as_bytes())
            .map_err(|e| RpcError::Validation {
                message: format!("base64 decode: {e}"),
            })?;
        let opts = hyperion_adapters::files::WriteOpts {
            // An empty version is "the reader could not tell" (an older
            // master), not a version to compare against.
            expect_version: expect_version.filter(|v| !v.is_empty()),
            create_only,
        };
        hyperion_adapters::files::write_file_in_jail(&jail, &rel_path, &bytes, &opts)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        // The agent runs as root, so the file just written is root-owned
        // — chown it to the hosting's system user so PHP/WordPress and
        // FTP (running as that user) can rewrite/delete it. Best-effort.
        let _ =
            hyperion_adapters::files::chown_in_jail(&jail, &rel_path, &detail.system_user).await;
        self.append_audit(
            "hosting.file.write",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "rel_path": rel_path,
                "bytes": bytes.len(),
            })
            .to_string(),
            "ok",
        )
        .await;
        Ok(())
    }

    pub async fn hosting_file_delete(
        &self,
        sel: HostingSelector,
        rel_path: String,
        recursive: bool,
    ) -> Result<(), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        hyperion_adapters::files::delete_in_jail(&jail, &rel_path, recursive)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        self.append_audit(
            "hosting.file.delete",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "rel_path": rel_path,
                "recursive": recursive,
            })
            .to_string(),
            "ok",
        )
        .await;
        Ok(())
    }

    pub async fn hosting_file_mkdir(
        &self,
        sel: HostingSelector,
        rel_path: String,
    ) -> Result<(), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        hyperion_adapters::files::mkdir_in_jail(&jail, &rel_path)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        // Root-owned otherwise — chown to the hosting user so WP plugin/
        // theme installs into this dir (and FTP) work. Best-effort.
        let _ =
            hyperion_adapters::files::chown_in_jail(&jail, &rel_path, &detail.system_user).await;
        self.append_audit(
            "hosting.file.mkdir",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "rel_path": rel_path,
            })
            .to_string(),
            "ok",
        )
        .await;
        Ok(())
    }

    pub async fn hosting_file_rename(
        &self,
        sel: HostingSelector,
        from: String,
        to: String,
    ) -> Result<(), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        hyperion_adapters::files::rename_in_jail(&jail, &from, &to)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        self.append_audit(
            "hosting.file.rename",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "from": from,
                "to": to,
            })
            .to_string(),
            "ok",
        )
        .await;
        Ok(())
    }

    /// Copy a file, folder or link. Returns (copied, skipped).
    pub async fn hosting_file_copy(
        &self,
        sel: HostingSelector,
        from: String,
        to: String,
    ) -> Result<(u64, u64), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let out = hyperion_adapters::file_ops::copy_in_jail(&jail, &from, &to)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        self.append_audit(
            "hosting.file.copy",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "from": from,
                "to": to,
                "copied": out.copied,
                "skipped": out.skipped,
            })
            .to_string(),
            "ok",
        )
        .await;
        Ok((out.copied, out.skipped))
    }

    /// Pack files and folders into one .zip, base64-encoded. A read: not
    /// audited, like a single download.
    pub async fn hosting_file_zip(
        &self,
        sel: HostingSelector,
        paths: Vec<String>,
    ) -> Result<String, RpcError> {
        use base64::Engine;
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let bytes = hyperion_adapters::file_ops::zip_in_jail(&jail, &paths)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        Ok(base64::engine::general_purpose::STANDARD.encode(&bytes))
    }

    /// Unpack an archive into the folder it sits in. Returns
    /// (files, dirs, skipped).
    pub async fn hosting_file_unpack(
        &self,
        sel: HostingSelector,
        rel_path: String,
        overwrite: bool,
    ) -> Result<(u64, u64, u64), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let res = hyperion_adapters::file_ops::unpack_in_jail(&jail, &rel_path, overwrite).await;
        // Audited either way: a refused archive may have been an attempt,
        // and one that failed half-way did write files.
        self.append_audit(
            "hosting.file.unpack",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "rel_path": rel_path,
                "overwrite": overwrite,
                "files": res.as_ref().map(|o| o.files).unwrap_or(0),
                "error": res.as_ref().err().map(|e| e.to_string()),
            })
            .to_string(),
            if res.is_ok() { "ok" } else { "error" },
        )
        .await;
        let out = res.map_err(|e| RpcError::Validation {
            message: e.to_string(),
        })?;
        Ok((out.files, out.dirs, out.skipped))
    }

    /// Set permissions on a file or folder. Returns (changed, skipped).
    pub async fn hosting_file_chmod(
        &self,
        sel: HostingSelector,
        rel_path: String,
        mode: u32,
        dir_mode: Option<u32>,
        recursive: bool,
    ) -> Result<(u64, u64), RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let dir_mode = dir_mode.unwrap_or(mode);
        let out =
            hyperion_adapters::file_ops::chmod_in_jail(&jail, &rel_path, mode, dir_mode, recursive)
                .await
                .map_err(|e| RpcError::Validation {
                    message: e.to_string(),
                })?;
        self.append_audit(
            "hosting.file.chmod",
            Some(detail.id.as_str()),
            &serde_json::json!({
                "domain": detail.domain,
                "rel_path": rel_path,
                "mode": format!("{mode:o}"),
                "dir_mode": format!("{dir_mode:o}"),
                "recursive": recursive,
                "changed": out.changed,
                "skipped": out.skipped,
            })
            .to_string(),
            "ok",
        )
        .await;
        Ok((out.changed, out.skipped))
    }

    pub async fn hosting_file_read(
        &self,
        sel: HostingSelector,
        rel_path: String,
    ) -> Result<hyperion_types::HostingFileContent, RpcError> {
        let detail = self.get(sel).await?;
        let jail = std::path::PathBuf::from(&detail.root_dir);
        let abs = hyperion_adapters::files::resolve_inside_jail(&jail, &rel_path)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })?;
        let md = tokio::fs::symlink_metadata(&abs)
            .await
            .map_err(|e| RpcError::Validation {
                message: format!("stat: {e}"),
            })?;
        if !md.is_file() {
            return Err(RpcError::Validation {
                message: "not a regular file".into(),
            });
        }
        let mime = hyperion_adapters::files::guess_mime(
            abs.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        )
        .to_string();
        let version = hyperion_adapters::files::file_version(&md);
        if md.len() > hyperion_adapters::files::MAX_INLINE_BYTES {
            return Ok(hyperion_types::HostingFileContent {
                rel_path,
                mime,
                size: md.len(),
                content: String::new(),
                truncated: true,
                version,
                lossy: false,
                crlf: false,
            });
        }
        let bytes = tokio::fs::read(&abs)
            .await
            .map_err(|e| RpcError::Internal_with(format!("read: {e}")))?;
        // By content, not by extension: the names that matter most on a web
        // host (`.htaccess`, `.env`, `.htpasswd`) have none.
        if hyperion_adapters::files::is_known_binary(&mime)
            || hyperion_adapters::files::looks_binary(&bytes)
        {
            return Err(RpcError::Validation {
                message: "this is a binary file — download it instead".into(),
            });
        }
        // Text in a legacy encoding (Windows-1250 is common on old Czech
        // sites) is shown as best we can and flagged: saving the
        // approximation back would destroy every accented letter.
        let (content, lossy) = match String::from_utf8(bytes) {
            Ok(s) => (s, false),
            Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
        };
        let crlf = content.contains("\r\n");
        Ok(hyperion_types::HostingFileContent {
            rel_path,
            mime,
            size: md.len(),
            content,
            truncated: false,
            version,
            lossy,
            crlf,
        })
    }

    // ================================================================
    //  Restore from backup archive
    // ================================================================

    // ================================================================
    //  Per-hosting logs
    // ================================================================

    /// Return the tail of a log file for the given hosting.
    /// `log_kind` ∈ {"access", "error", "slow"}.
    pub async fn hosting_logs(
        &self,
        sel: HostingSelector,
        log_kind: &str,
        lines: i64,
    ) -> Result<String, RpcError> {
        let detail = self.get(sel).await?;
        let lines = lines.clamp(10, 5000);
        if log_kind == "slow" {
            // The PHP-FPM slow-request log: root-owned, outside the site's
            // tree (see the pool template), one file per pool.
            if detail.system_user.trim().is_empty() {
                return Ok("(this hosting has no PHP pool)".into());
            }
            let path = hyperion_adapters::phpfpm::slowlog_path(&detail.system_user);
            if !path.exists() {
                return Ok(format!(
                    "(no request has run longer than {} s since slow-request logging started)",
                    hyperion_adapters::phpfpm::SLOWLOG_SECS
                ));
            }
            return hyperion_adapters::fs::tail_lines(&path, lines as usize)
                .await
                .map_err(|e| RpcError::Validation {
                    message: e.to_string(),
                });
        }
        let filename = match log_kind {
            "access" => "access.log",
            "error" => "error.log",
            other => {
                return Err(RpcError::Validation {
                    message: format!(
                        "unknown log_kind {other:?}; want \"access\", \"error\" or \"slow\""
                    ),
                })
            }
        };
        let path = std::path::PathBuf::from(&self.paths.home_root)
            .join(&detail.system_user)
            .join(&detail.domain)
            .join("logs")
            .join(filename);
        if !path.exists() {
            return Ok(format!("(no {} log yet at {})", log_kind, path.display()));
        }
        // Read from a file descriptor opened O_NOFOLLOW, not by handing a
        // PATH to `tail`. `logs/` is owned by the SITE USER — it is created
        // 0750 under their uid — so they can replace access.log with a link
        // to /etc/shadow and have root read it out through this very panel.
        // `tail` resolves the path itself, after any check made here.
        hyperion_adapters::fs::tail_lines(&path, lines as usize)
            .await
            .map_err(|e| RpcError::Validation {
                message: e.to_string(),
            })
    }
}
