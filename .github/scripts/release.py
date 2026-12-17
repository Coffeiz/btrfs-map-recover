"""Validate bilingual changesets and render notes without writing repository files."""
import argparse
import datetime
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CATEGORIES = {
    "Breaking Changes": "不兼容变更",
    "New Features": "新功能",
    "Improvements": "改进",
    "Fixes": "修复",
    "Security": "安全更新",
    "Contributors": "贡献者",
    "Feedback & Issue Reporters": "反馈与问题报告者",
}
BUMPS = ["patch", "minor", "major"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pending(root):
    rows = []
    bumps = []
    for path in sorted((root / ".changeset").glob("*.md")):
        if path.name == "README.md":
            continue
        text = path.read_text(encoding="utf-8")
        header = re.match(r'^---\n"btrfs-map-recover": (patch|minor|major)\n---\n', text)
        require(header, f"{path.name}: invalid changeset header")
        bump = header[1]
        bumps.append(bump)
        lines = text[header.end():].strip().splitlines()
        require(lines, f"{path.name}: empty changeset")
        for line in lines:
            fields = [part.strip() for part in line[2:].split("|")]
            require(line.startswith("- ") and len(fields) == 3 and fields[0] in CATEGORIES,
                    f"{path.name}: expected - Category | English | 中文")
            category, en, zh = fields
            require(re.search("[a-zA-Z]", en) and re.search("[一-鿿]", zh),
                    f"{path.name}: missing translation")
            minimum = {"Breaking Changes": "major", "New Features": "minor"}.get(category, "patch")
            require(BUMPS.index(bump) >= BUMPS.index(minimum), f"{path.name}: requires {minimum}")
            rows.append((category, en, zh))
    return max(bumps, key=BUMPS.index, default=None), rows


def render(rows):
    parts = []
    for lang, title in enumerate(("What's New", "更新内容"), 1):
        parts.append("### " + title)
        for category, translated in CATEGORIES.items():
            bullets = ["- " + row[lang] for row in rows if row[0] == category]
            if bullets:
                parts.extend(["#### " + (category if lang == 1 else translated), "\n".join(bullets)])
    return "\n\n".join(parts)


def archived(text):
    sections = re.split(r"^## ", text, flags=re.M)
    require(len(sections) >= 3 and sections[1].startswith("[Unreleased]\n"), "Missing Unreleased or release")
    releases = {}
    for section in sections[2:]:
        heading, _, body = section.partition("\n")
        match = re.fullmatch(r"\[(\d+\.\d+\.\d+(?:-[\w.-]+)?)\] - (\d{4}-\d{2}-\d{2})", heading)
        require(match, f"Invalid release heading: {heading}")
        version, date = match.groups()
        datetime.date.fromisoformat(date)
        require(version not in releases, f"Duplicate version: {version}")
        en, sep, zh = body.strip().partition("\n### 更新内容\n")
        require(sep and en.startswith("### What's New\n"), f"{version}: missing bilingual sections")
        rows = []
        for category, translated in CATEGORIES.items():
            def bullets(block, title):
                group = block.partition("#### " + title + "\n")[2].split("\n#### ", 1)[0]
                return re.findall(r"^- (.+)$", group, re.M)
            left, right = bullets(en, category), bullets(zh, translated)
            require(len(left) == len(right), f"{version}: unmatched {category}")
            for a, b in zip(left, right):
                require(re.search("[a-zA-Z]", a) and re.search("[一-鿿]", b), f"{version}: missing translation")
                rows.append((category, a, b))
        require(rows and render(rows) == body.strip(), f"{version}: invalid format or category order")
        releases[version] = body.strip()
    return releases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["check", "preview", "notes"])
    parser.add_argument("--version")
    args = parser.parse_args()
    bump, rows = pending(ROOT)
    releases = archived((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))
    if args.action == "notes":
        require(not rows, "Archive pending changesets before tagging")
        require(args.version == next(iter(releases)), "Expected the latest archived Cargo version")
        print(releases[args.version])
    elif args.action == "preview":
        print(render(rows) if rows else "No pending changes.")
    else:
        print(f"{len(releases)} releases; {len(rows)} pending changes; bump: {bump or 'none'}")


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        raise SystemExit(str(error))
