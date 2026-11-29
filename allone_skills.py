"""All and One — Skills & Playbooks pro Koenigin (Dateisystem-CRUD).

Jede Koenigin (red/blue/yellow) hat einen eigenen Raum. Gebrandete Builtins
werden beim Install hierher geseedet; der Nutzer darf pro Koenigin EIGENE
Skills ODER Playbooks hinzufuegen, erstellen, aktualisieren und loeschen.
Builtins (builtin: true) sind schreibgeschuetzt und werden nicht geloescht.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

QUEEN_IDS = ("red", "blue", "yellow")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,78}[a-z0-9]$")
_FM_RE = re.compile(r"^---\n(.*?)\n---\n?(.*)$", re.DOTALL)


class SkillError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _root() -> Path:
    env = os.environ.get("ALLONE_HOME")
    if env:
        return Path(env)
    here = Path(__file__).resolve().parent
    # Ursprung: Datei lag unter addons/, Repo-Root ist dann parent.
    # Im Framework-Root (PYTHONPATH /opt/antbb) ist here bereits das Root.
    if here.name == "addons":
        return here.parent
    return here


def skills_dir() -> Path:
    return Path(os.environ.get("ALLONE_SKILLS_DIR", _root() / "data" / "skills"))


def playbooks_dir() -> Path:
    return Path(os.environ.get("ALLONE_PLAYBOOKS_DIR", _root() / "data" / "custom-playbooks"))


def _check_queen(queen: str) -> str:
    q = (queen or "").lower()
    if q not in QUEEN_IDS:
        raise SkillError(404, f"Unbekannte Koenigin '{queen}'. Erlaubt: {', '.join(QUEEN_IDS)}.")
    return q


def _slug(raw: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (raw or "").lower()).strip("-")
    return s[:80]


def _check_id(sid: str) -> str:
    sid = (sid or "").strip()
    if not _ID_RE.match(sid):
        raise SkillError(400, "Ungueltige id. Erlaubt: a-z 0-9 '-', 2-80 Zeichen.")
    return sid


def _qdir(base: Path, queen: str) -> Path:
    d = base / queen
    d.mkdir(parents=True, exist_ok=True)
    return d


# ---------------------------------------------------------------- Skills (md)
def _parse_skill(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    meta: dict = {}
    body = text
    m = _FM_RE.match(text)
    if m:
        body = m.group(2)
        for line in m.group(1).splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                v = v.strip()
                if v.lower() in ("true", "false"):
                    v = v.lower() == "true"
                elif v.startswith('"') and v.endswith('"'):
                    try:
                        v = json.loads(v)
                    except Exception:
                        v = v.strip('"')
                meta[k.strip()] = v
    meta.setdefault("id", path.stem)
    meta.setdefault("title", path.stem)
    meta["builtin"] = bool(meta.get("builtin", False))
    meta["body"] = body
    return meta


def list_skills(queen: str) -> list[dict]:
    queen = _check_queen(queen)
    d = _qdir(skills_dir(), queen)
    out = []
    for p in sorted(d.glob("*.md")):
        m = _parse_skill(p)
        out.append({k: v for k, v in m.items() if k != "body"})
    return out


def get_skill(queen: str, sid: str) -> dict:
    queen = _check_queen(queen)
    sid = _check_id(sid)
    p = _qdir(skills_dir(), queen) / f"{sid}.md"
    if not p.is_file():
        raise SkillError(404, "Diesen Skill kenne ich bei dieser Koenigin nicht.")
    return _parse_skill(p)


def create_skill(queen: str, title: str, body: str, sid: str | None = None) -> dict:
    queen = _check_queen(queen)
    title = (title or "").strip()
    if not title:
        raise SkillError(400, "Ein Skill braucht einen Titel.")
    sid = _check_id(sid) if sid else _check_id(_slug(title))
    p = _qdir(skills_dir(), queen) / f"{sid}.md"
    if p.exists():
        raise SkillError(409, f"Skill '{sid}' existiert bei {queen} schon.")
    _write_skill(p, queen, sid, title, body, builtin=False)
    return get_skill(queen, sid)


def update_skill(queen: str, sid: str, title: str | None, body: str | None) -> dict:
    cur = get_skill(queen, sid)
    if cur.get("builtin"):
        raise SkillError(403, "Gebrandete Builtin-Skills sind schreibgeschuetzt. Lege eine eigene Kopie an.")
    new_title = title if title is not None else cur.get("title", sid)
    new_body = body if body is not None else cur.get("body", "")
    p = _qdir(skills_dir(), _check_queen(queen)) / f"{_check_id(sid)}.md"
    _write_skill(p, queen, sid, new_title, new_body, builtin=False)
    return get_skill(queen, sid)


def delete_skill(queen: str, sid: str) -> dict:
    cur = get_skill(queen, sid)
    if cur.get("builtin"):
        raise SkillError(403, "Gebrandete Builtin-Skills koennen nicht geloescht werden.")
    (_qdir(skills_dir(), _check_queen(queen)) / f"{_check_id(sid)}.md").unlink()
    return {"deleted": sid, "queen": queen, "kind": "skill"}


def _write_skill(p: Path, queen: str, sid: str, title: str, body: str, builtin: bool) -> None:
    fm = (
        "---\n"
        f"id: {sid}\n"
        f"queen: {queen}\n"
        f"title: {json.dumps(title, ensure_ascii=False)}\n"
        "brand: All and One - RED-BLUE-Yellow-Ant-Team\n"
        f"builtin: {'true' if builtin else 'false'}\n"
        f"updated: {int(time.time())}\n"
        "---\n"
    )
    p.write_text(fm + (body or ""), encoding="utf-8")


# ------------------------------------------------------------- Playbooks (json)
def list_playbooks(queen: str) -> list[dict]:
    queen = _check_queen(queen)
    d = _qdir(playbooks_dir(), queen)
    out = []
    for p in sorted(d.glob("*.json")):
        try:
            out.append(json.loads(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    return out


def get_playbook(queen: str, pid: str) -> dict:
    queen = _check_queen(queen)
    pid = _check_id(pid)
    p = _qdir(playbooks_dir(), queen) / f"{pid}.json"
    if not p.is_file():
        raise SkillError(404, "Dieses Playbook kenne ich bei dieser Koenigin nicht.")
    return json.loads(p.read_text(encoding="utf-8"))


_FORBIDDEN = ("brute", "flood", "loadtest", "exploit", "payload", "dos-attack")


def create_playbook(queen: str, title: str, summary: str = "", kind: str = "custom",
                    pid: str | None = None) -> dict:
    queen = _check_queen(queen)
    title = (title or "").strip()
    if not title:
        raise SkillError(400, "Ein Playbook braucht einen Titel.")
    pid = _check_id(pid) if pid else _check_id(_slug(title))
    if any(bad in pid or bad in title.lower() or bad in (kind or "").lower() for bad in _FORBIDDEN):
        raise SkillError(400, "Dieses Playbook klingt nach Last/Angriff. Default-deny — abgelehnt.")
    p = _qdir(playbooks_dir(), queen) / f"{pid}.json"
    if p.exists():
        raise SkillError(409, f"Playbook '{pid}' existiert bei {queen} schon.")
    obj = {
        "playbook_id": pid, "title": title, "kind": kind or "custom",
        "summary": (summary or "")[:400], "destructive": False,
        "requires_oversight": True, "stub": True,
        "stub_note": "Nutzer-Playbook. Nicht destruktiv, nur mit Oversight.",
        "needs_probe": False, "brand": "All and One - RED-BLUE-Yellow-Ant-Team",
        "builtin": False, "updated": int(time.time()),
    }
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    return obj


def update_playbook(queen: str, pid: str, fields: dict) -> dict:
    cur = get_playbook(queen, pid)
    if cur.get("builtin"):
        raise SkillError(403, "Gebrandete Builtin-Playbooks sind schreibgeschuetzt. Lege eine eigene Kopie an.")
    allowed = {"title", "summary", "kind", "needs_probe"}
    for k, v in (fields or {}).items():
        if k in allowed:
            cur[k] = v
    cur["destructive"] = False
    cur["requires_oversight"] = True
    cur["updated"] = int(time.time())
    p = _qdir(playbooks_dir(), _check_queen(queen)) / f"{_check_id(pid)}.json"
    p.write_text(json.dumps(cur, ensure_ascii=False, indent=2), encoding="utf-8")
    return cur


def delete_playbook(queen: str, pid: str) -> dict:
    cur = get_playbook(queen, pid)
    if cur.get("builtin"):
        raise SkillError(403, "Gebrandete Builtin-Playbooks koennen nicht geloescht werden.")
    (_qdir(playbooks_dir(), _check_queen(queen)) / f"{_check_id(pid)}.json").unlink()
    return {"deleted": pid, "queen": queen, "kind": "playbook"}


def summary() -> dict:
    out = {}
    for q in QUEEN_IDS:
        sk = list_skills(q)
        pb = list_playbooks(q)
        out[q] = {
            "skills_total": len(sk),
            "skills_custom": sum(0 if s.get("builtin") else 1 for s in sk),
            "playbooks_total": len(pb),
            "playbooks_custom": sum(0 if p.get("builtin") else 1 for p in pb),
        }
    return out
