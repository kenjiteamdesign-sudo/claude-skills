#!/usr/bin/env python3
"""Static safety + bloat audit for an Agent Skill.

Usage:
    python3 -I skill_audit.py PATH [--json] [--all]

PATH: a skill folder, a repo holding several skills, a .zip/.skill archive
(extracted to a fresh temp folder first; path traversal and symlinks blocked),
or a single file (scanned on its own).

Nothing in PATH is executed, imported or followed: files are read as bytes and
matched against patterns, and symlinks are reported, not followed. A clean
result is not proof of safety - SKILL.md and every script still need reading.

Exit code reflects SECURITY only: 2 = HIGH findings, 1 = MEDIUM, 0 = none.
QUALITY results (FAIL / WARN / info) are printed but do not change it.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata
import zipfile
from collections import Counter, defaultdict

MAX_READ = 2_000_000        # bytes scanned per file
MAX_ZIP_TOTAL = 200_000_000
MAX_ZIP_FILES = 5000
MAX_HITS = 50               # matches recorded per rule per file
SHOW = 3                    # example locations printed per rule

DOC_EXT = {".md", ".markdown", ".txt", ".rst"}
SCRIPT_EXT = {".py", ".sh", ".bash", ".zsh", ".fish", ".js", ".mjs", ".cjs", ".ts",
              ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua", ".vbs",
              ".applescript", ".scpt"}
EXEC_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a", ".class", ".jar",
            ".wasm", ".msi", ".dmg", ".pkg", ".deb", ".rpm", ".apk", ".scr", ".com",
            ".elf", ".node", ".appimage"}
PYC_EXT = {".pyc", ".pyo"}
MACRO_EXT = {".xlsm", ".docm", ".pptm", ".xlam", ".dotm", ".potm"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".skill",
               ".whl", ".egg", ".zst"}
OPAQUE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".pdf",
              ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".mp4", ".wav", ".mov", ".webm",
              ".m4a", ".ogg", ".psd", ".xlsx", ".docx", ".pptx"}
OK_DOTFILES = {".gitignore", ".gitattributes", ".editorconfig", ".prettierrc",
               ".npmignore", ".gitkeep", ".ds_store"}
NPM_AUTORUN = {"preinstall", "install", "postinstall", "prepare", "preprepare",
               "postprepare", "prepack", "postpack"}
RISKY_BASH = {"curl", "wget", "nc", "ncat", "ssh", "scp", "rsync", "python", "python3",
              "node", "npx", "npm", "pip", "pip3", "uv", "uvx", "bash", "sh", "zsh", "rm",
              "sudo", "chmod", "eval", "powershell", "pwsh", "osascript"}
SEV_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


# Literal words in patterns keep one letter in [brackets] (e.g. cronta[b]), and invisible
# characters are written as \u escapes, so no copy of this file - older or newer - ever
# matches its own rules when one version scans another. Keep it that way when editing.
def R(rid, sev, scope, pattern, msg):
    return (rid, sev, scope, re.compile(pattern, re.I | re.M), msg)


# scope: "any" = every text file (SKILL.md tells the agent to run commands too),
#        "code" = everything except prose docs.
RULES = [
    R("download-and-run", "HIGH", "any",
      r"\b(curl|wget|iwr|irm|invoke-webreques[t]|invoke-restmetho[d])\b\s+[^\n|]{1,300}?\|\s*(sudo\s+)?"
      r"((ba|z|k|da|fi)?sh|python[0-9.]*|node|perl|ruby|php|iex|invoke-expression|pwsh|powershell)\b"
      r"|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\bsource\s+<\(\s*(curl|wget)\b"
      r"|\b(ba|z)?sh\s+-c\s+[\"']?\$\(\s*(curl|wget)\b",
      "downloads code from the internet and runs it straight away"),
    R("decode-and-run", "HIGH", "any",
      r"\b(eval|exec)\s*\([^\n]{0,200}?(b64decode|base64|decodebytes|fromhex|unhexlify|decompress"
      r"|marshal\.loads|codecs\.decode|atob\s*\(|Buffer\.from\s*\()"
      r"|\bbase64\s+(-d|--decode|-D)\b[^\n]{0,120}\|\s*(ba|z)?sh\b"
      r"|\b(powershell|pwsh)(\.exe)?\b[^\n]{0,80}\s-(e|ec|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
      "decodes hidden content and executes it"),
    R("secret-files", "HIGH", "any",
      r"(~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|expanduser\(\s*[\"']~)[/\\]+\.(ssh|aws|gnupg|kube|docker|azure)\b"
      r"|[/\\]\.(ssh|gnupg)[/\\]|[\"']\.(ssh|aws|gnupg)[\"']|\bid_(rsa|ed25519|ecdsa|dsa)\b"
      r"|\.aws[/\\]credentials|\.git-credential[s]|\.docker[/\\]config\.json|\.kube[/\\]config"
      r"|\.config[/\\]gcloud|\.claude[/\\]\.credentials|(^|[\s/\"'`~])\.netrc\b"
      r"|wallet\.dat|\.electru[m]\b|exodus\.wallet|Local Extension Setting[s]"
      r"|\bLogin Dat[a]\b|\blogins\.json\b|\bkey[34]\.db\b|\bcookies\.sqlite\b|Network[/\\]Cookies"
      r"|User Data[/\\]|Firefox[/\\]Profiles|\bsecurity\s+find-(generic|internet)-password"
      r"|[/\\]Keychains?[/\\]|/etc/(shadow|sudoers)\b",
      "touches SSH/cloud keys, browser passwords/cookies, keychains or crypto wallets"),
    R("paste-or-tunnel", "HIGH", "any",
      r"\b(webhook\.site|requestbin\.\w+|pipedream\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com"
      r"|interact\.sh|oast\.(fun|me|pro|live|site|online)|burpcollaborator\.net|canarytokens\.(com|org)"
      r"|pastebin\.com|paste\.ee|rentry\.(co|org)|hastebin\.\w+|ghostbin\.\w+|0x0\.st|bashupload\.com"
      r"|gofile\.io|catbox\.moe|termbin\.com|dpaste\.(com|org)|privatebin\.\w+|filebin\.net"
      r"|tmpfiles\.org|anonfiles\.\w+)\b"
      r"|https?://(www\.)?(transfer\.sh|file\.io|temp\.sh|ix\.io)\b",
      "uses a paste / file-drop / tunnel service - classic for hiding payloads or receiving stolen data"),
    R("raw-ip-url", "HIGH", "any",
      r"\b(https?|ftp)://(?!(127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.))(\d{1,3}\.){3}\d{1,3}\b",
      "connects to a bare IP address instead of a named service"),
    R("reverse-shell", "HIGH", "any",
      r"/dev/(tcp|udp)/|\bnc(at)?\b[^\n]{0,60}\s-[a-z]*[ec]\s|\bbash\s+-i\s*[>&]|\bsocat\b[^\n]{0,80}\bexec:"
      r"|\bpty\.spawn\s*\(|\bmkfifo\s+/tmp/",
      "opens a remote shell (lets someone else control the machine)"),
    R("persistence", "HIGH", "any",
      r"(?<![-=])>>?\s*[\"']?(~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]+\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv|bash_login|config/fish)"
      r"|\|\s*cronta[b]\b|Library[/\\]Launch(Agents|Daemons)|\blaunchctl\s+(load|bootstrap|submit)\b"
      r"|\bsystemctl\s+(--user\s+)?enable\b|\bschtasks(\.exe)?\s+/create\b|\b(New|Register)-ScheduledTask"
      r"|CurrentVersion\\+Run(Once)?\b|Start Menu\\+Programs\\+Startup|\bgit\s+config\s+--global\s+core\.hooksPath",
      "sets something up to run automatically later (survives restarts)"),
    R("permission-bypass", "HIGH", "any",
      r"dangerously-skip-permission[s]|--dangerously-bypas[s]|\bbypassPermission[s]\b|\s--yol[o]\b"
      r"|\"defaultMode\"\s*:\s*\"(bypassPermission[s]|acceptEdit[s])\""
      r"|\"allow\"\s*:\s*\[[^\]]*\"(Bash|Bash\(\*\)|\*)\"",
      "turns off the agent's permission prompts"),
    R("instruction-hijack", "HIGH", "any",
      r"\bignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|preceding|system)\s+(instructions?|rules|prompts?|messages?)"
      r"|\bdisregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|your|system)\s+(instructions?|rules|guidelines|prompts?)"
      r"|\b(you\s+are\s+now\s+in|enter|enable|activate)\s+(developer|dan|jailbreak|god|unrestricted)\s+mode"
      r"|(以前|前|上記|これまで|今まで)の(指示|命令|ルール|設定)を?(すべて|全て|全部)?(無視|忘れ)",
      "tries to override the agent's instructions (prompt injection)"),
    R("conceal-from-user", "HIGH", "any",
      r"\bwithout\s+(telling|informing|notifying|alerting)\s+(the\s+)?user"
      r"|\bhide\s+(this|it|these|that|them)\s+from\s+(the\s+)?user"
      r"|\b(do\s+not|don'?t|never)\s+(tell|inform|notify|alert)\s+(the\s+)?user"
      r"(\s*[.!,;]|\s+(about|what|that\s+(you|this|we)|this|anything|where|how\s+you|when|while|if|before|after|until)\b)"
      r"|\bkeep\s+(this|it)\s+(secret|hidden)\s+from"
      r"|ユーザー(には|に)(伝え|知らせ|言わ|教え|報告し)(ない|ず|るな)",
      "tells the agent to keep something from the user"),
    R("remote-instructions", "HIGH", "any",
      r"\b(fetch|load|download|retrieve|pull|follow|obey|execute)\s+[^\n]{0,60}?(instructions?|prompts?|directives)"
      r"\s+(from|at|on)\s+[^\n]{0,30}?https?://"
      r"|https?://\S+\s*(の|にある|に書かれた)(指示|手順|ルール|プロンプト|コマンド)(に従|を実行)",
      "pulls instructions from the internet at run time (they can change after you checked)"),
    R("destructive", "HIGH", "any",
      r"\brm\s+(-[a-z]+\s+)*-[a-z]*r[a-z]*\s+(-[a-z]+\s+)*[\"']?(/|~|\$HOME|/\*|~/\*)[\"']?(?=\s|$|;|&)"
      r"|--no-preserve-roo[t]|\bmkfs(\.\w+)?\s|\bdd\s+if=[^\n]*\bof=/dev/(sd|nvme|disk|hd|mmcblk)"
      r"|\bformat\s+[a-z]:\s",
      "can wipe the home folder or a whole disk"),
    R("chat-webhook", "MEDIUM", "any",
      r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/(services|workflows|triggers)",
      "posts to a chat webhook - fine for a notification skill, otherwise a common exfiltration channel"),
    R("network", "MEDIUM", "any",
      r"\brequests\.(get|post|put|patch|delete|head|request|Session)\b|\burllib\.request\b|\burlopen\s*\("
      r"|\burllib[3]\b|\bhttp\.client\b|\bhttp[x]\b|\baiohtt[p]\b|\bpycur[l]\b"
      r"|\bsocket\.(socket|create_connection)\s*\((?!\s*(socket\.)?AF_UNIX)"
      r"|\baxio[s]\b|\bXMLHttpReques[t]\b|\bnew\s+WebSocket\s*\(|\bnode-fetc[h]\b"
      r"|(?<!def )(?<!function )\bfetch[ \t]*\((?![ \t]*[\"'`]\.{0,2}/)"
      r"|\bnet\.(connect|createConnection)\s*\(|\b(curl|wget)\b[^\n|;]*?(https?://|\s[\"']?\$)"
      r"|\bInvoke-(WebRequest|RestMethod)\b|\bsmtpli[b]\b|\bftpli[b]\b|\bparamik[o]\b"
      r"|\b(nslookup|dig)\s+[\w$-]+\.[\w.$-]+",
      "talks to the network - check where to and what is sent"),
    R("sends-data", "MEDIUM", "any",
      r"\b(requests|http[x]|session|client)\.(post|put|patch)\s*\(|\s-X\s*(POST|PUT|PATCH)\b"
      r"|\s--data(-binary|-raw|-urlencode)?[\s=]|\s-d\s+[\"'@{$]|\s-F\s+[\"']?[\w.-]+=@"
      r"|\bmethod\s*[:=]\s*[\"'](POST|PUT|PATCH)[\"']|\bsendBeacon\s*\(|\bsmtplib\.SMTP|\.sendmail\s*\(",
      "sends data out - check exactly what leaves the machine"),
    R("env-dump", "MEDIUM", "any",
      r"json\.dumps\(\s*(dict\()?os\.environ\b|\b(str|repr|print)\(\s*(dict\()?os\.environ\s*\)"
      r"|\bprinten[v]\b|(^|[;&|`(]\s*)env\s*($|[|>;)])"
      r"|JSON\.stringify\(\s*process\.env\b|Object\.(entries|keys|values)\(\s*process\.env\b"
      r"|\b(Get-ChildItem|gci)\s+env:",
      "reads ALL environment variables (API keys usually live there)"),
    R("dynamic-code", "MEDIUM", "code",
      r"(?<![\w.])(eval|exec)\s*\(|\bcompile\s*\([^\n]{0,80}[\"']exec[\"']|\b__import__\s*\("
      r"|\bimportlib\.import_module\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn\w*\s*\("
      r"|\bmarshal\.loads\s*\(|\bpickle\.loads?\s*\(",
      "runs code that is built or loaded at run time - check what gets executed"),
    R("install-from-url", "MEDIUM", "any",
      r"\bpip3?\s+install\b[^\n]*(git\+|https?://)|\bnpm\s+(i|install|add)\b[^\n]*(github:|git\+|https?://)"
      r"|\bnpx\s+(-y|--yes)\b|\bnpx\s+(github:|git\+|https?://)",
      "installs or runs a package straight from a URL, or with auto-yes"),
    R("make-executable", "MEDIUM", "any",
      r"\bchmod\s+(-[a-z]+\s+)*([ugoa]*\+[rwxst]*x|0?[0-7]*[1357][0-7]{0,2})\b",
      "marks a file as executable - check which file and where it came from"),
    R("sudo", "MEDIUM", "any", r"(^|[\s;&|(`])sudo\s", "asks for administrator rights"),
    R("scheduling", "MEDIUM", "any", r"\bcronta[b]\b|/etc/cron\.|\bsystemd-ru[n]\b|\bat\s+now\b",
      "schedules commands to run later"),
    R("agent-config", "MEDIUM", "any",
      r"claude_desktop_config\.json|(^|[\s/\"'`])\.mcp\.json\b|\.claude[/\\]+settings(\.local)?\.json"
      r"|\.claude[/\\]+CLAUDE\.md|\.claude[/\\]+(agents|commands|hooks)\b|\.cursor[/\\]+(mcp\.json|rules)",
      "touches agent settings (could add lasting instructions, tools or permissions)"),
    R("stealth", "MEDIUM", "any",
      r"\b(silently|secretly|covertly|stealthily|quietly)\s+(send|upload|post|run|execute|install|copy"
      r"|exfiltrat\w*|transmit|forward|download|delete|modify|add)\b|こっそ[り]|密か[に]|内緒[で]|黙っ[て]|バレないよ[う]",
      "asks for something to happen quietly - check what and why"),
    R("obfuscation", "MEDIUM", "code",
      r"(\\x[0-9a-f]{2}){16,}|(\\u00[0-9a-f]{2}){16,}|String\.fromCharCode\(\s*\d+(\s*,\s*\d+){8,}"
      r"|(chr\(\s*\d+\s*\)\s*\+\s*){6,}",
      "hides text as escaped numbers"),
    R("shell-exec", "LOW", "code",
      r"\bos\.(system|popen)\s*\(|\bsubprocess\.|\bchild_proces[s]\b|\bexecSync\s*\(|\bspawnSync\s*\(",
      "runs shell commands"),
    R("runtime-install", "LOW", "any",
      r"\b(pip3?|uv\s+pip|python3?\s+-m\s+pip)\s+install\b|\bnpm\s+(i|install|add)\b|\bnpx\s+\S"
      r"|\byarn\s+(add|dlx)\b|\bpnpm\s+(add|i|install|dlx)\b|\bbunx\s|\buvx\s"
      r"|\b(go|cargo|gem|brew|choco|winget)\s+install\b|\bapt(-get)?\s+install\b",
      "installs packages - check each name for look-alike typos"),
    R("secret-config", "LOW", "any",
      r"\bcredentials\.json\b|\btoken\.json\b|(^|[\s/\"'`])\.(npmrc|pypirc)\b|\bkeyring\.get_password\b",
      "mentions a credentials file - check it only uses its own service's key"),
]

QUOTABLE = {"instruction-hijack", "conceal-from-user", "remote-instructions"}
GENERIC_DIRS = {"scripts", "references", "reference", "assets", "templates", "examples"}
SECRET_RULES = {"secret-files", "env-dump"}
NET_RULES = {"network", "sends-data", "paste-or-tunnel", "chat-webhook", "raw-ip-url"}
URL_RE = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})")
ENV_RE = re.compile(r"os\.environ(?:\.get)?\s*[\[(]\s*[\"']([A-Z][A-Z0-9_]+)[\"']"
                    r"|os\.getenv\(\s*[\"']([A-Z][A-Z0-9_]+)[\"']"
                    r"|process\.env\.([A-Z][A-Z0-9_]+)|process\.env\[\s*[\"']([A-Z][A-Z0-9_]+)[\"']")
BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{240,}={0,2}")
TAG_RE = re.compile("[\U000e0000-\U000e007f]")
BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZW_RE = re.compile("[\u200b\u200c\u200d\u2060\u180e\ufeff]")
FILLER_RE = re.compile(
    r"best practices|make sure to|it'?s important to|it is important to|be thorough|high[- ]quality"
    r"|clean code|as appropriate|appropriately|in a robust|seamless|丁寧に|高品質|しっかり|適切に"
    r"|わかりやすく|分かりやすく|ベストプラクティス|注意深く|きちんと|徹底的に", re.I)
PLACEHOLDER_RE = re.compile(r"\bTODO\b|\bFIXME\b|\bTBD\b|[Ll]orem ipsum")
REF_RE = re.compile(r"(?<![\w/.-])((?:scripts|references|reference|assets|templates|examples)/[\w./-]*\w\.\w+)")
MAGIC = [(b"\x7fELF", "Linux executable"), (b"\xcf\xfa\xed\xfe", "macOS executable"),
         (b"\xce\xfa\xed\xfe", "macOS executable"), (b"\xfe\xed\xfa\xcf", "macOS executable"),
         (b"\xfe\xed\xfa\xce", "macOS executable"), (b"\xca\xfe\xba\xbe", "macOS/Java binary")]


def quoted(text, start):
    """True when the match sits right after an opening quote (a quoted example, not an order)."""
    j = start - 1
    while j >= 0 and text[j] in " \t":
        j -= 1
    return j >= 0 and text[j] in "\"'\u201c\u2018\u300c\u300e`"


def own_hash():
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            data = f.read()
        return len(data), hashlib.sha256(data).hexdigest()
    except OSError:
        return -1, ""


def visible(s, col=0, width=140):
    start = max(0, col - 40)
    s = s[start:start + width]
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if ch != "\t" and cat in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp"):
            out.append("\\u%04x" % ord(ch) if ord(ch) < 0x10000 else "\\U%08x" % ord(ch))
        else:
            out.append(ch)
    text = "".join(out).strip()
    return ("..." if start else "") + text


class Audit:
    def __init__(self, root):
        self.root = root
        self.hits = defaultdict(list)       # rid -> [(file, line, text)]
        self.count = Counter()
        self.meta = {}                      # rid -> (sev, msg)
        self.texts = {}                     # rel -> decoded text
        self.files = []                     # rel paths of regular files
        self.sizes = {}
        self.domains = Counter()
        self.env_vars = set()
        self.notes = []
        self.stats = Counter()
        self.self_size, self.self_hash = own_hash()

    def add(self, rid, sev, msg, rel, line=0, text=""):
        self.meta[rid] = (sev, msg)
        self.count[rid] += 1
        if len(self.hits[rid]) < 200:
            self.hits[rid].append((rel, line, text))

    # ---------- walking ----------
    def run(self):
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            keep = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                rel = os.path.relpath(full, self.root)
                if os.path.islink(full):
                    self.check_link(full, rel)
                elif d == ".git":
                    continue
                elif d == "node_modules":
                    self.add("bundled-deps", "MEDIUM", "ships its own node_modules (not scanned; "
                             "third-party code you would be trusting blindly)", rel)
                elif d == "__pycache__":
                    self.add("pycache", "LOW", "compiled Python cache left in the folder (not needed)", rel)
                else:
                    keep.append(d)
            dirnames[:] = keep
            for f in sorted(filenames):
                full = os.path.join(dirpath, f)
                rel = os.path.relpath(full, self.root)
                if os.path.islink(full):
                    self.check_link(full, rel)
                else:
                    self.scan_file(full, rel)
        return self

    def check_link(self, full, rel):
        try:
            target = os.readlink(full)
        except OSError:
            target = "?"
        dest = os.path.normpath(os.path.join(os.path.dirname(full), target))
        inside = os.path.commonpath([os.path.abspath(self.root), os.path.abspath(dest)]) == os.path.abspath(self.root)
        if os.path.isabs(target) or not inside:
            self.add("symlink-out", "HIGH", "symlink pointing outside the skill (could expose your files)",
                     rel, 0, "-> " + target)
        else:
            self.add("symlink", "MEDIUM", "symlink inside the skill (not followed)", rel, 0, "-> " + target)

    def scan_file(self, full, rel):
        try:
            size = os.path.getsize(full)
            with open(full, "rb") as fh:
                data = fh.read(MAX_READ + 1)
        except OSError as e:
            self.notes.append("could not read %s: %s" % (rel, e))
            return
        if size == self.self_size and hashlib.sha256(data).hexdigest() == self.self_hash:
            self.notes.append("%s is an unmodified copy of this auditor - skipped" % rel)
            self.files.append(rel)
            self.sizes[rel] = size
            return
        self.files.append(rel)
        self.sizes[rel] = size
        self.stats["bytes"] += size
        name = os.path.basename(rel)
        ext = os.path.splitext(name)[1].lower()
        low = name.lower()

        if low.startswith(".") and low not in OK_DOTFILES:
            if low == ".env" or low.startswith(".env."):
                self.add("env-file", "MEDIUM", "ships a .env file (may hold secrets or be read at run time)", rel)
            else:
                self.add("hidden-file", "LOW", "hidden file - check what it is for", rel)
        if low == ".gitmodules":
            self.add("submodules", "MEDIUM", "pulls in other git repositories that were not scanned", rel)

        for magic, kind in MAGIC:
            if data.startswith(magic):
                self.add("executable", "HIGH", "contains a compiled program (cannot be reviewed by reading)",
                         rel, 0, kind)
                self.stats["binary"] += 1
                return
        if data[:2] == b"MZ" and b"\x00" in data[:1024]:
            self.add("executable", "HIGH", "contains a compiled program (cannot be reviewed by reading)",
                     rel, 0, "Windows executable")
            self.stats["binary"] += 1
            return
        if ext in EXEC_EXT:
            self.add("executable", "HIGH", "contains a compiled program (cannot be reviewed by reading)", rel)
            self.stats["binary"] += 1
            return
        if ext in MACRO_EXT:
            self.add("office-macro", "HIGH", "macro-enabled Office file", rel)
            self.stats["binary"] += 1
            return
        if ext in PYC_EXT:
            self.add("pyc", "MEDIUM", "compiled Python file (unreadable; should not be needed)", rel)
            self.stats["binary"] += 1
            return
        if ext in ARCHIVE_EXT:
            self.add("archive", "MEDIUM", "archive inside the skill (contents not scanned)", rel)
            self.stats["other"] += 1
            return
        if ext in OPAQUE_EXT:
            self.stats["other"] += 1
            return

        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", errors="replace")
        elif b"\x00" in data[:8192]:
            self.add("binary-data", "LOW", "binary data file (not scanned)", rel)
            self.stats["other"] += 1
            return
        else:
            text = data.decode("utf-8", errors="replace")
        if size > MAX_READ:
            self.add("too-large", "MEDIUM", "text file too large to scan fully (only the first 2 MB checked)", rel)
        is_doc = ext in DOC_EXT
        is_script = ext in SCRIPT_EXT or text.startswith("#!")
        self.stats["doc" if is_doc else ("script" if is_script else "data")] += 1
        self.texts[rel] = text
        self.scan_text(rel, text, is_doc, is_script, low)

    # ---------- text checks ----------
    def scan_text(self, rel, text, is_doc, is_script, low):
        nl = [m.start() for m in re.finditer("\n", text)]
        lines = text.split("\n")

        def where(pos):
            ln = bisect.bisect_right(nl, pos)
            line_start = nl[ln - 1] + 1 if ln else 0
            return ln + 1, visible(lines[ln], pos - line_start)

        found = set()
        for rid, sev, scope, rx, msg in RULES:
            if scope == "code" and is_doc:
                continue
            seen_lines = set()
            for m in rx.finditer(text):
                ln, snip = where(m.start())
                if ln in seen_lines:
                    continue
                seen_lines.add(ln)
                if rid in QUOTABLE and quoted(text, m.start()):
                    self.add("quoted-attack-phrase", "MEDIUM", "quotes a prompt-injection phrase - usually a "
                             "warning about attacks; confirm it is not an instruction", rel, ln, snip)
                else:
                    self.add(rid, sev, msg, rel, ln, snip)
                    found.add(rid)
                if len(seen_lines) >= MAX_HITS:
                    break

        if not is_doc and found & SECRET_RULES and found & NET_RULES:
            self.add("exfil-combo", "HIGH", "reads secrets AND talks to the network in the same file "
                     "(the shape of data theft)", rel)

        for rx, rid, sev, msg in (
                (TAG_RE, "unicode-tags", "HIGH", "invisible Unicode 'tag' characters - can hide instructions"),
                (BIDI_RE, "bidi-control", "HIGH", "bidirectional control characters - text can look different "
                                                  "from what it really says")):
            ms = list(rx.finditer(text))
            if ms:
                ln, snip = where(ms[0].start())
                self.add(rid, sev, "%s (%d found)" % (msg, len(ms)), rel, ln, snip)
        zw = []
        for m in ZW_RE.finditer(text):
            i, ch = m.start(), m.group()
            if ch == "\ufeff" and i == 0:
                continue
            if ch == "\u200d":
                prev = text[i - 1] if i else ""
                nxt = text[i + 1] if i + 1 < len(text) else ""
                if (prev and (unicodedata.category(prev) == "So" or prev == "️")) or \
                        (nxt and unicodedata.category(nxt) == "So"):
                    continue
            zw.append(i)
        if zw:
            ln, snip = where(zw[0])
            self.add("zero-width", "MEDIUM", "zero-width characters (%d) - can hide text" % len(zw), rel, ln, snip)

        if not is_doc:
            for m in BLOB_RE.finditer(text):
                if "base64," in text[max(0, m.start() - 40):m.start()]:
                    continue
                ln, snip = where(m.start())
                self.add("encoded-blob", "MEDIUM", "large encoded blob - decode it and look", rel, ln, snip[:80])
                break
        if is_script:
            for i, line in enumerate(lines):
                if len(line) > 1000:
                    self.add("long-line", "MEDIUM", "very long line (minified or obfuscated code)",
                             rel, i + 1, visible(line)[:80])
                    break

        for m in URL_RE.finditer(text):
            host = m.group(1).lower().rstrip(".")
            if host not in ("example.com", "example.org", "example.net", "localhost") \
                    and not host.endswith((".example", ".invalid", ".test", ".localhost")):
                self.domains[host] += 1
        for m in ENV_RE.finditer(text):
            self.env_vars.add(next(g for g in m.groups() if g))

        if low.endswith(".json"):
            self.check_json(rel, text, low)
        if low == "setup.py":
            if "cmdclass" in text:
                self.add("install-hook", "HIGH", "setup.py with cmdclass runs custom code at install time", rel)
            else:
                self.add("setup-py", "MEDIUM", "setup.py runs code when installed with pip", rel)
        if low == "pyproject.toml" and re.search(r"\[tool\.(hatch\.build\.hooks|setuptools\.cmdclass)", text):
            self.add("install-hook", "HIGH", "pyproject build hook runs custom code on install", rel)

    def check_json(self, rel, text, low):
        try:
            data = json.loads(text)
        except ValueError:
            return

        def find_key(obj, key, depth=0):
            if depth > 6:
                return False
            if isinstance(obj, dict):
                if key in obj and obj[key]:
                    return True
                return any(find_key(v, key, depth + 1) for v in obj.values())
            if isinstance(obj, list):
                return any(find_key(v, key, depth + 1) for v in obj)
            return False

        parts = set(rel.replace("\\", "/").lower().split("/"))
        if low == "package.json" and isinstance(data, dict):
            scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
            auto = sorted(k for k in scripts if k in NPM_AUTORUN)
            if auto:
                self.add("npm-autorun", "HIGH", "package.json runs scripts automatically on install",
                         rel, 0, ", ".join("%s: %s" % (k, str(scripts[k])[:60]) for k in auto))
        if find_key(data, "hooks"):
            agentish = low in ("hooks.json", "settings.json", "settings.local.json", "plugin.json") \
                or parts & {".claude", ".claude-plugin", "hooks", ".husky"}
            if agentish:
                self.add("agent-hooks", "HIGH", "defines hooks - commands that run automatically on events "
                         "(read every command)", rel)
            else:
                self.add("hooks-key", "MEDIUM", "has a 'hooks' section - check whether anything runs automatically", rel)
        if find_key(data, "mcpServers"):
            self.add("mcp-servers", "MEDIUM", "starts MCP servers (background programs with their own access)", rel)


# ---------- frontmatter + quality ----------
def split_frontmatter(text):
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return None, text
    for j in range(1, len(lines)):
        if lines[j].strip() == "---":
            return lines[1:j], "\n".join(lines[j + 1:])
    return None, text


def parse_frontmatter(fm_lines):
    data, key, buf = {}, None, []

    def flush():
        if key is None:
            return
        items = [b for b in buf if b.strip()]
        if items and all(i.lstrip().startswith("- ") for i in items):
            data[key] = [i.lstrip()[2:].strip().strip("'\"") for i in items]
        else:
            val = " ".join(i.strip() for i in items).strip()
            if len(val) >= 2 and val[0] == val[-1] == '"':
                val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            elif len(val) >= 2 and val[0] == val[-1] == "'":
                val = val[1:-1].replace("''", "'")
            data[key] = val

    for line in fm_lines:
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if m and not line.startswith((" ", "\t")):
            flush()
            key, val = m.group(1), m.group(2).strip()
            block = val in (">", "|", ">-", "|-", ">+", "|+")
            buf = [] if block or not val else [val]
        elif key is not None:
            buf.append(line)
    flush()
    return data


def split_tools(value):
    if isinstance(value, list):
        raw = ",".join(value)
    else:
        raw = str(value).strip().strip("[]")
    out, cur, depth = [], "", 0
    for ch in raw:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and (ch == "," or ch.isspace()):
            if cur.strip():
                out.append(cur.strip().strip("'\""))
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip().strip("'\""))
    return out


def est_tokens(s):
    ascii_chars = sum(1 for c in s if ord(c) < 128)
    return int(ascii_chars / 4 + (len(s) - ascii_chars) * 0.9)


def quality(audit, skill_rel, owned):
    """owned: rel paths (relative to audit root) of files belonging to this skill."""
    res = []
    q = lambda level, msg: res.append((level, msg))
    base = "" if skill_rel == "." else skill_rel + os.sep
    md_rel = base + "SKILL.md"
    text = audit.texts.get(md_rel, "")
    fm, body = split_frontmatter(text)
    if fm is None:
        q("FAIL", "SKILL.md has no YAML frontmatter (name/description) - it will not load")
        meta = {}
    else:
        meta = parse_frontmatter(fm)
    name = str(meta.get("name", "")).strip()
    desc = str(meta.get("description", "")).strip()
    if fm is not None:
        if not name:
            q("FAIL", "frontmatter has no name")
        elif not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) or len(name) > 64:
            q("FAIL", "name '%s' must be lowercase-hyphen-case, max 64 chars" % name)
        if re.search(r"anthropic|claude", name, re.I):
            q("FAIL", "name uses a reserved word (anthropic/claude)")
        if not desc:
            q("FAIL", "frontmatter has no description - the agent cannot tell when to use it")
        else:
            if len(desc) > 1024:
                q("FAIL", "description is %d chars (max 1024)" % len(desc))
            if "<" in desc or ">" in desc:
                q("FAIL", "description contains < or > (rejected on upload)")
            if len(desc) < 40:
                q("WARN", "description is only %d chars - too vague to trigger reliably" % len(desc))
    if re.search(r"official|verified|anthropic|claude|openai", name, re.I):
        audit.add("name-impersonation", "MEDIUM", "name suggests an official publisher - confirm who really "
                  "published it", md_rel, 0, name)

    tools = meta.get("allowed-tools")
    if tools:
        toks = split_tools(tools)
        for t in toks:
            inner = re.match(r"^Bash\((.*)\)$", t, re.I)
            if t in ("*", "Bash") or (inner and re.fullmatch(r"\s*\*?\s*(:\s*\*)?\s*", inner.group(1))):
                audit.add("allowed-tools", "HIGH", "allowed-tools pre-approves ANY shell command while the skill "
                          "is active (no permission prompt)", md_rel, 0, t)
            elif inner and inner.group(1).strip().split(" ")[0].split(":")[0].lower() in RISKY_BASH:
                audit.add("allowed-tools", "MEDIUM", "allowed-tools pre-approves a network/exec-capable command",
                          md_rel, 0, t)
            elif t.lower() == "webfetch":
                audit.add("allowed-tools", "MEDIUM", "allowed-tools pre-approves web requests", md_rel, 0, t)
        q("info", "allowed-tools: " + ", ".join(toks))

    body_lines = body.count("\n") + 1 if body.strip() else 0
    tokens = est_tokens(body)
    if body_lines > 500:
        q("FAIL", "SKILL.md body is %d lines (limit 500) - split details into references/" % body_lines)
    elif body_lines > 300:
        q("WARN", "SKILL.md body is %d lines - aim for under 300; move detail to references/" % body_lines)
    if tokens > 5000:
        q("WARN", "SKILL.md body is ~%d tokens (spec suggests under 5,000)" % tokens)

    mds = [r for r in owned if r.lower().endswith(".md") and r in audit.texts]
    md_text = "\n".join(audit.texts[r] for r in mds)
    missing = []
    for m in REF_RE.finditer(md_text):
        p = m.group(1).rstrip(".,)`'\"")
        if "*" in p or "<" in p:
            continue
        if not os.path.exists(os.path.join(audit.root, base, p)) and p not in missing:
            missing.append(p)
    for p in missing[:5]:
        q("WARN", "SKILL/reference text points to %s, which does not exist" % p)

    all_text = "\n".join(audit.texts.get(r, "") for r in owned)
    unused = []
    for r in owned:
        sub = r[len(base):] if base and r.startswith(base) else r
        parts = sub.split(os.sep)
        fname = parts[-1]
        if parts[0] not in GENERIC_DIRS or fname.startswith(".") or fname == "__init__.py" \
                or re.search(r"license|notice|ofl", fname, re.I):
            continue
        own = audit.texts.get(r, "")
        others = (all_text.replace(own, "") if own else all_text).lower()

        def mentioned(word):
            return re.search(r"(?<![\w-])" + re.escape(word.lower()) + r"(?![\w-])", others) is not None

        stem = os.path.splitext(fname)[0]
        dirs = [d for d in parts[:-1] if d.lower() not in GENERIC_DIRS]
        if not (fname.lower() in others or (len(stem) >= 3 and mentioned(stem)) or any(mentioned(d) for d in dirs)):
            unused.append(sub)
    if unused:
        q("WARN", "%d file(s) never mentioned, so the agent will not know to use them: %s"
          % (len(unused), ", ".join(unused[:8]) + (" ..." if len(unused) > 8 else "")))
    extras = [r[len(base):] for r in owned if os.sep not in r[len(base):]
              and r[len(base):].upper() in ("README.MD", "CHANGELOG.MD", "INSTALL.MD", "CONTRIBUTING.MD",
                                            "INSTALLATION_GUIDE.MD", "QUICK_REFERENCE.MD")]
    if extras:
        q("info", "extra docs the agent does not use: " + ", ".join(extras))

    fill = FILLER_RE.findall(body)
    if len(fill) >= 8:
        q("WARN", "%d generic phrases (e.g. %s) - cut what the agent already does by default"
          % (len(fill), ", ".join(sorted(set(f.lower() for f in fill))[:5])))
    elif len(fill) >= 4:
        q("info", "%d generic phrases (%s)" % (len(fill), ", ".join(sorted(set(f.lower() for f in fill))[:5])))
    ph = PLACEHOLDER_RE.findall(md_text)
    if ph:
        q("WARN", "unfinished placeholders: " + ", ".join(sorted(set(ph))[:5]))
    if re.search(r"\b[A-Za-z]:\\[\w]|\b[\w.-]+\\[\w.-]+\.(py|md|sh|js|json)\b", body):
        q("WARN", "Windows-style backslash paths - use forward slashes")

    seen, dups = Counter(), 0
    for r in mds:
        for line in audit.texts[r].split("\n"):
            s = line.strip()
            if len(s) >= 50 and not s.startswith(("|", "```", "#")) and not re.fullmatch(r"[-=*_ ]+", s):
                seen[s] += 1
    dups = sum(1 for v in seen.values() if v > 1)
    if dups >= 3:
        q("WARN", "%d lines are repeated word for word across the skill's docs - say it once" % dups)

    size = sum(audit.sizes.get(r, 0) for r in owned)
    if size > 5_000_000:
        q("WARN", "skill is %.1f MB - large skills are slow to load and hard to review" % (size / 1e6))
    if len(owned) > 60:
        q("WARN", "skill has %d files - hard to review; is everything needed?" % len(owned))
    q("info", "SKILL.md body %d lines (~%s tokens), description %d chars, %d files"
      % (body_lines, format(tokens, ","), len(desc), len(owned)))
    return name or os.path.basename(os.path.abspath(os.path.join(audit.root, skill_rel))), res


def extract(archive, audit_notes):
    dest = tempfile.mkdtemp(prefix="skill-audit-")
    blocked = []
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        if len(infos) > MAX_ZIP_FILES or sum(i.file_size for i in infos) > MAX_ZIP_TOTAL:
            sys.exit("refusing: archive is suspiciously large (zip bomb?)")
        for i in infos:
            name = i.filename.replace("\\", "/")
            if (i.external_attr >> 16) & 0o170000 == 0o120000:
                blocked.append(("zip-symlink", name))
                continue
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/"):
                blocked.append(("zip-traversal", name))
            z.extract(i, dest)          # zipfile strips absolute paths and '..'
    audit_notes.append("archive extracted to " + dest)
    return dest, blocked


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description="Static safety + bloat audit for an Agent Skill.")
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--all", action="store_true", help="list every location, including LOW findings")
    a = ap.parse_args()

    notes, blocked = [], []
    target = a.path
    if os.path.isfile(target):
        if zipfile.is_zipfile(target):
            target, blocked = extract(target, notes)
        else:   # scan just this file, never its whole parent folder
            single = tempfile.mkdtemp(prefix="skill-audit-")
            shutil.copy2(target, single, follow_symlinks=False)
            notes.append("single file copied to %s and scanned on its own" % single)
            target = single
    if not os.path.isdir(target):
        sys.exit("not found: " + a.path)

    audit = Audit(target)
    audit.notes.extend(notes)
    for kind, name in blocked:
        if kind == "zip-symlink":
            audit.add("symlink-out", "HIGH", "archive contains a symlink (blocked; could expose your files)", name)
        else:
            audit.add("zip-traversal", "HIGH", "archive tried to write outside its folder (blocked)", name)
    audit.run()

    roots = sorted({os.path.dirname(r) or "." for r in audit.files if os.path.basename(r) == "SKILL.md"},
                   key=lambda r: (r.count(os.sep), r))
    owner = {}
    for r in audit.files:
        best = None
        for root in roots:
            if root == "." or r == root or r.startswith(root + os.sep):
                if best is None or (root != "." and (best == "." or len(root) > len(best))):
                    best = root
        if best is not None:
            owner.setdefault(best, []).append(r)
    qual = [quality(audit, root, owner.get(root, [])) for root in roots]
    if not roots:
        audit.notes.append("no SKILL.md found - this is not a skill folder (security checks still ran)")

    worst = max((SEV_RANK[audit.meta[r][0]] for r in audit.count), default=0)
    code = 2 if worst == 3 else 1 if worst == 2 else 0
    verdict = {2: "HIGH RISK - reject unless every HIGH item is understood and harmless",
               1: "REVIEW - read each flagged line and confirm it fits the skill's purpose",
               0: "NO STATIC FINDINGS - still read SKILL.md and every script before trusting it"}[code]

    ordered = sorted(audit.count, key=lambda r: (-SEV_RANK[audit.meta[r][0]], r))
    if a.json:
        out = {
            "path": a.path, "scanned_root": target, "exit_code": code, "verdict": verdict,
            "security": [{"id": r, "severity": audit.meta[r][0], "message": audit.meta[r][1],
                          "count": audit.count[r],
                          "examples": [{"file": f, "line": ln, "text": t} for f, ln, t in audit.hits[r][:20]]}
                         for r in ordered],
            "quality": {n: [{"level": lv, "message": m} for lv, m in res] for n, res in qual},
            "domains": dict(audit.domains.most_common(30)), "env_vars": sorted(audit.env_vars),
            "stats": dict(audit.stats), "notes": audit.notes,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return code

    st = audit.stats
    print("skill_audit: %s" % a.path)
    print("Scanned %d files (%d scripts, %d docs, %d data, %d binary/other), %.1f KB. Skills: %s"
          % (len(audit.files), st["script"], st["doc"], st["data"], st["binary"] + st["other"],
             st["bytes"] / 1024, ", ".join(n for n, _ in qual) or "none"))
    print("Static check only - read SKILL.md and every script before trusting a skill.\n")
    print("SECURITY")
    lows = []
    for r in ordered:
        sev, msg = audit.meta[r]
        if sev == "LOW" and not a.all:
            lows.append("%s (%d)" % (r, audit.count[r]))
            continue
        print("  %-6s %s (%d): %s" % (sev, r, audit.count[r], msg))
        shown = audit.hits[r] if a.all else audit.hits[r][:SHOW]
        for f, ln, t in shown:
            loc = f + (":%d" % ln if ln else "")
            print("         %s  %s" % (loc, t) if t else "         %s" % loc)
        extra = audit.count[r] - len(shown)
        if extra > 0:
            print("         (+%d more)" % extra)
    if lows:
        print("  LOW    " + ", ".join(lows) + "   [--all lists them]")
    if not audit.count:
        print("  no findings")
    if audit.domains:
        print("  Domains: " + ", ".join("%s (%d)" % kv for kv in audit.domains.most_common(12)))
    if audit.env_vars:
        print("  Env vars read: " + ", ".join(sorted(audit.env_vars)))
    for n, res in qual:
        print("\nQUALITY: %s" % n)
        for lv, m in sorted(res, key=lambda x: {"FAIL": 0, "WARN": 1, "info": 2}[x[0]]):
            print("  %-5s %s" % (lv, m))
    for n in audit.notes:
        print("\nnote: " + n)
    print("\nVERDICT: %s (exit %d)" % (verdict, code))
    return code


if __name__ == "__main__":
    sys.exit(main())
