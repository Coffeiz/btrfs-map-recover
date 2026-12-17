use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    process::{Child, Command, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_btrfs-map-recover");
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn languages_and_help() {
    for (args, label) in [
        (vec!["--help"], "在本机分页"),
        (vec!["browse", "--lang=en", "--help"], "Local HTTP port"),
        (vec!["--lang", "zh-CN", "browse", "--help"], "本地端口"),
    ] {
        let out = Command::new(BIN)
            .args(args)
            .env("BMR_LANG", "zh")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8(out.stdout).unwrap().contains(label));
    }
}

#[test]
fn loopback_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let entries = (0..101)
        .map(|n| format!(r#"{{"composed_path":"资料/f{n:03}"}}"#))
        .collect::<Vec<_>>()
        .join("\n");
    let source = dir.path().join("entries.jsonl");
    fs::write(&source, &entries).unwrap();
    fs::write(
        dir.path().join("versions.jsonl"),
        "{\"path\":\"资料/f000\",\"inode\":18446744073709551615}\n".repeat(100),
    )
    .unwrap();
    let mut server = Server(
        Command::new(BIN)
            .arg("browse")
            .arg(dir.path())
            .args(["--port", "0"])
            .env("BMR_LANG", "zh")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let host = line
        .split_whitespace()
        .next()
        .unwrap()
        .strip_prefix("http://")
        .unwrap();
    assert!(host.starts_with("127.0.0.1:"));
    let get = |route: &str, h: &str, status: &str| {
        let mut s = TcpStream::connect(host).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(4)))
            .unwrap();
        write!(
            s,
            "GET {route} HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{response}"
        );
        response.split_once("\r\n\r\n").unwrap().1.to_string()
    };
    assert!(get("/", host, "200").contains("lang=\"zh-CN\""));
    get("/api", "example.invalid", "403");
    get("/api?offset=-1", host, "400");
    let api =
        |q: &str| serde_json::from_str::<Value>(&get(&format!("/api?{q}"), host, "200")).unwrap();
    assert_eq!(api("")["rows"][0], serde_json::json!(["/资料", true]));
    let path = "path=/%E8%B5%84%E6%96%99";
    let mut names = vec![];
    for n in [0, 100] {
        let result = api(&format!("{path}&offset={n}"));
        assert_eq!(result["more"], n == 0);
        names.extend(
            result["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r[0].as_str().unwrap().to_owned()),
        );
    }
    assert_eq!(
        names,
        (0..101)
            .map(|n| format!("/资料/f{n:03}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        api("kind=versions&q=f000")["rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let last = api(&format!("{path}/f000&detail=1&offset=100"));
    assert_eq!(last["rows"][0][0], "versions");
    assert!(last["rows"][0][1]
        .as_str()
        .unwrap()
        .contains("18446744073709551615"));
    assert_eq!(fs::read_to_string(source).unwrap(), entries);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
}
