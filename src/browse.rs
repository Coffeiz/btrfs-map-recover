// SPDX-License-Identifier: GPL-3.0-or-later
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use tiny_http::{Method, Response, Server};

const KINDS: [&str; 5] = ["entries", "versions", "aliases", "conflicts", "provenance"];
const PAGE: i64 = 100;

fn build(dir: &Path) -> Result<Connection> {
    // SQLite owns this private temporary file and deletes it on close.
    let mut db = Connection::open("")?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE nodes(path TEXT PRIMARY KEY,parent TEXT,folder INTEGER);
        CREATE TABLE records(path TEXT,kind TEXT,payload TEXT);",
    )?;
    {
        let mut record = tx.prepare("INSERT INTO records VALUES(?,?,?)")?;
        let mut node=tx.prepare("INSERT INTO nodes VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET folder=1 WHERE excluded.folder AND NOT nodes.folder")?;
        for kind in KINDS {
            let file = dir.join(format!("{kind}.jsonl"));
            let f = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&file)
            {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && kind != "entries" => continue,
                result => result.with_context(|| file.display().to_string())?,
            };
            ensure!(
                f.metadata()?.is_file(),
                "{}: not a regular file",
                file.display()
            );
            for (i, line) in BufReader::new(f).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let item: Value =
                    serde_json::from_str(&line).with_context(|| format!("{kind}:{}", i + 1))?;
                let raw = item["composed_path"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or_else(|| item["path"].as_str())
                    .filter(|s| !s.is_empty())
                    .with_context(|| format!("{kind}:{}: missing path", i + 1))?;
                let full = format!("/{}", raw.trim_matches('/'));
                let mut path = full.as_str();
                record.execute(params![path, kind, line])?;
                let mut folder = matches!(item["file_type"].as_str(), Some("directory" | "dir"));
                while path != "/" {
                    let (parent, name) = path.rsplit_once('/').unwrap();
                    ensure!(
                        !matches!(name, "" | "." | "..") && !name.contains('\0'),
                        "{kind}:{}: invalid path",
                        i + 1
                    );
                    let parent = if parent.is_empty() { "/" } else { parent };
                    if node.execute(params![path, parent, folder])? == 0 {
                        break;
                    }
                    path = parent;
                    folder = true;
                }
            }
        }
    }
    tx.execute_batch(
        "CREATE INDEX children ON nodes(parent,folder DESC,path);
        CREATE INDEX details ON records(path); CREATE INDEX kinds ON records(kind,path);",
    )?;
    tx.commit()?;
    db.execute_batch("PRAGMA query_only=ON")?;
    Ok(db)
}

fn query(db: &Connection, args: &str) -> Result<Value> {
    let mut path = "/".to_string();
    let mut search = String::new();
    let mut kind = String::new();
    let mut offset = 0i64;
    let mut detail = false;
    for (k, v) in form_urlencoded::parse(args.as_bytes()) {
        match k.as_ref() {
            "path" => path = v.into_owned(),
            "q" => search = v.into_owned(),
            "kind" => kind = v.into_owned(),
            "offset" => offset = v.parse()?,
            "detail" => detail = v == "1",
            _ => {}
        }
    }
    ensure!(
        offset >= 0 && (kind.is_empty() || KINDS.contains(&kind.as_str())),
        "invalid query"
    );
    let mut rows = Vec::new();
    if detail {
        let mut stmt = db.prepare(
            "SELECT kind,payload FROM records WHERE path=? ORDER BY rowid LIMIT ? OFFSET ?",
        )?;
        let mut result = stmt.query(params![path, PAGE + 1, offset])?;
        while let Some(row) = result.next()? {
            // Preserve exact 64-bit IDs in the raw JSON, even in JS.
            rows.push(json!([row.get::<_, String>(0)?, row.get::<_, String>(1)?]));
        }
    } else {
        let (sql, arg) = if !kind.is_empty() {
            ("SELECT DISTINCT r.path,n.folder FROM records r JOIN nodes n ON r.path=n.path WHERE r.kind=?1 AND instr(r.path,?2) ORDER BY r.path",kind)
        } else if search.is_empty() {
            (
                "SELECT path,folder FROM nodes WHERE parent=?1 ORDER BY folder DESC,path",
                path,
            )
        } else {
            (
                "SELECT path,folder FROM nodes WHERE instr(path,?1) ORDER BY path",
                search.clone(),
            )
        };
        let mut stmt = db.prepare(&format!("{sql} LIMIT ?3 OFFSET ?4"))?;
        let mut result = stmt.query(params![arg, search, PAGE + 1, offset])?;
        while let Some(row) = result.next()? {
            rows.push(json!([row.get::<_, String>(0)?, row.get::<_, bool>(1)?]));
        }
    }
    let more = rows.len() > PAGE as usize;
    rows.truncate(PAGE as usize);
    Ok(json!({"rows":rows,"more":more}))
}

pub fn serve(dir: &Path, port: u16, zh: bool) -> Result<()> {
    let server = Server::http(("127.0.0.1", port)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let addr = server.server_addr().to_ip().unwrap();
    let localhost = format!("localhost:{}", addr.port());
    let host = addr.to_string();
    eprintln!(
        "{}",
        if zh {
            "正在建立临时目录索引…"
        } else {
            "Building temporary catalog index…"
        }
    );
    let db = build(dir).context(if zh {
        "无法读取恢复目录"
    } else {
        "Cannot read catalog"
    })?;
    let mut counts = serde_json::Map::new();
    for k in KINDS {
        let n: i64 = db.query_row("SELECT count(*) FROM records WHERE kind=?", [k], |r| {
            r.get(0)
        })?;
        counts.insert(k.into(), json!(n));
    }
    let html = include_str!("browse.html")
        .replace("__LANG__", if zh { "zh-CN" } else { "en" })
        .replace("__COUNTS__", &Value::Object(counts).to_string());
    println!(
        "http://{host}  {}",
        if zh {
            "按 Ctrl+C 停止"
        } else {
            "Ctrl+C to stop"
        }
    );
    for req in server.incoming_requests() {
        let mut hosts = req
            .headers()
            .iter()
            .filter(|h| h.field.equiv("Host"))
            .map(|h| h.value.as_str());
        let allowed =
            hosts.next().is_some_and(|h| h == host || h == localhost) && hosts.next().is_none();
        let (route, args) = req.url().split_once('?').unwrap_or((req.url(), ""));
        let (status, mime, body) = if !allowed || req.method() != &Method::Get {
            (403, "text/plain", String::new())
        } else {
            match route {
                "/" => (200, "text/html", html.clone()),
                "/api" => match query(&db, args) {
                    Ok(v) => (200, "application/json", v.to_string()),
                    Err(_) => (400, "text/plain", String::new()),
                },
                _ => (404, "text/plain", String::new()),
            }
        };
        let mut response = Response::from_string(body).with_status_code(status);
        for header in [format!("Content-Type: {mime}; charset=UTF-8"),"Cache-Control: no-store".into(),"X-Content-Type-Options: nosniff".into(),"Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'".into()]{
            response.add_header(header.parse::<tiny_http::Header>().unwrap());
        }
        let _ = req.respond(response);
    }
    Ok(())
}
