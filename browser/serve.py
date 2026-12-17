#!/usr/bin/env python3
"""Index trusted compose JSONL once; serve paged directories on loopback."""
import argparse
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PAGE = 100


def build(catalog, index):
    # Atomically publish, never replace an existing index or source file.
    with tempfile.TemporaryDirectory(dir=index.parent) as temp:
        db = Path(temp) / "browser.sqlite"
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.executescript("""
                CREATE TABLE nodes(parent TEXT, path TEXT PRIMARY KEY, folder INTEGER);
                CREATE TABLE records(path TEXT, kind TEXT, payload TEXT);
            """)
            for kind in ("entries", "versions", "aliases", "conflicts"):
                source = catalog / (kind + ".jsonl")
                if kind != "entries" and not source.exists():
                    continue
                with source.open(encoding="utf-8") as stream:
                    for line in stream:
                        if not line.strip():
                            continue
                        item = json.loads(line)
                        raw = item.get("composed_path") or item.get("path")
                        if not raw or not isinstance(raw, str):
                            raise ValueError(f"{source}: missing path")
                        path = "/" + raw.strip("/")
                        if path != "/" and any(x in ("", ".", "..") for x in path[1:].split("/")):
                            raise ValueError(f"{source}: invalid path")
                        conn.execute("INSERT INTO records VALUES (?,?,?)", (path, kind, line))
                        folder = item.get("file_type") in ("directory", "dir")
                        while path != "/":
                            parent = path.rpartition("/")[0] or "/"
                            changed = conn.execute("""
                                INSERT INTO nodes VALUES (?,?,?)
                                ON CONFLICT(path) DO UPDATE SET folder=1
                                WHERE excluded.folder AND NOT nodes.folder
                            """, (parent, path, int(folder))).rowcount
                            if not changed:
                                break
                            path, folder = parent, True
            conn.execute("CREATE INDEX children ON nodes(parent,folder DESC,path)")
            conn.execute("CREATE INDEX details ON records(path)")
        os.link(db, index)


def page(conn, path, offset, detail, search):
    if detail:
        rows = conn.execute("SELECT kind,payload FROM records WHERE path=? ORDER BY rowid LIMIT ? OFFSET ?",
                            (path, PAGE, offset))
        return [[kind, json.loads(payload)] for kind, payload in rows]
    if search:
        return list(conn.execute("SELECT path,folder FROM nodes WHERE instr(path,?) ORDER BY path LIMIT ? OFFSET ?",
                                 (search, PAGE, offset)))
    return list(conn.execute("SELECT path,folder FROM nodes WHERE parent=? ORDER BY folder DESC,path LIMIT ? OFFSET ?",
                             (path, PAGE, offset)))


HTML = """<!doctype html><meta charset=utf-8><title>Recovery catalog</title>
<style>body{font:16px system-ui;margin:2em;overflow-wrap:anywhere}
button,input{padding:.45em;margin:.2em}pre{white-space:pre-wrap}button{cursor:pointer}</style>
<h2>Recovery catalog</h2><form><input placeholder="Search / 搜索"><button>Search</button></form>
<h3></h3><main></main><script>
const main=document.querySelector('main');let request=0;
function button(label,fn){const b=document.createElement('button');b.textContent=label;b.onclick=fn;main.append(b)}
async function show(path='/',offset=0,detail=false,q=''){
 const id=++request;main.replaceChildren();document.querySelector('h3').textContent=path;
 button('⌂',()=>show());button('↑',()=>show(path.slice(0,path.lastIndexOf('/'))||'/'));
 if(offset)button('←',()=>show(path,offset-100,detail,q));
 const r=await fetch('/api?'+new URLSearchParams({path,offset,detail:+detail,q}));
 if(id!==request)return;
 if(!r.ok){main.append('Request failed');return}
 const rows=await r.json();if(id!==request)return;
 if(rows.length===100)button('→',()=>show(path,offset+100,detail,q));
 if(!detail)button('ⓘ',()=>show(path,0,true));
 for(const [p,f] of rows){
   main.append(document.createElement('br'));
   if(detail){const pre=document.createElement('pre');pre.textContent=p+' '+JSON.stringify(f,null,2);main.append(pre)}
   else {button((f?'📁 ':'')+(q?p:p.split('/').pop()),()=>show(p,0,!f));if(f)button('ⓘ',()=>show(p,0,true))}
 }
 if(!rows.length)main.append(' —');
}
document.querySelector('form').onsubmit=e=>{e.preventDefault();show('/',0,false,document.querySelector('input').value)};
show()</script>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host") not in (f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"):
            return self.send_error(403)
        url = urlsplit(self.path)
        if url.path == "/":
            mime, data = "text/html", HTML.encode()
        elif url.path == "/api":
            args = parse_qs(url.query)
            try:
                offset = int(args.get("offset", ["0"])[0])
                if not 0 <= offset <= 2**63-1:
                    raise ValueError()
            except ValueError:
                return self.send_error(400)
            with closing(sqlite3.connect(self.server.db, uri=True)) as conn:
                rows = page(conn, args.get("path", ["/"])[0], offset,
                            args.get("detail") == ["1"], args.get("q", [""])[0])
            mime, data = "application/json", json.dumps(rows, ensure_ascii=False).encode()
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass  # avoid printing recovered names


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("--build", type=Path, metavar="CATALOG_DIR")
    parser.add_argument("--port", type=int, default=8899)
    args = parser.parse_args()
    if args.build:
        build(args.build, args.index)
    else:
        with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
            server.db = args.index.resolve(strict=True).as_uri() + "?mode=ro"
            print(f"http://127.0.0.1:{server.server_port}", flush=True)
            server.serve_forever()
