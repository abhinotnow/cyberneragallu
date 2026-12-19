"""Static analysis for any file that is not an Android APK (Owner: Developer 1).

Formats with a dedicated parser:
  ELF (pyelftools) · Windows PE / EXE / DLL (pefile) · Mach-O (header) · Android DEX · scripts
  (PowerShell, shell, batch, JS, VBS, Python, HTA...) · PDF (keyword scan, pdfid-style) · Office
  (oletools olevba: VBA/XLM macros, plus OOXML external templates / DDE) · Java JAR · ZIP-style archives
Everything else: entropy, strings and indicator extraction.

Common to all: hashes, entropy, ASCII/UTF-16 strings, URLs/IPs, behaviour rules matched on strings
and imports, disguised-extension checks. The file is only read as bytes; it is NEVER executed.
Findings use the same Finding model and evidence IDs as the APK engine, so scoring, the AI explanation,
the web report and the PDF work unchanged.
"""
from __future__ import annotations

import io
import math
import re
import struct
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .schemas import AppInfo, Finding, StaticAnalysis
from .static.androguard_engine import IPV4_RE, URL_RE, _clean_url, _interesting_ip, _is_noise_url, assign_ids
from .static.rules import CODE_INDICATORS, SUSPICIOUS_ENDPOINTS

ENGINE_ID = "file-static/3"          # bump when rules change: cached results from older rule sets are re-analysed
MAX_SCAN = 64 * 1024 * 1024          # bytes scanned for strings
MAX_STRINGS = 60000
ENTROPY_SAMPLE = 8 * 1024 * 1024

FORMAT_LABEL = {
    "elf": "ELF executable (Linux / Android native / IoT)", "pe": "Windows executable (PE)", "macho": "macOS / iOS executable (Mach-O)",
    "dex": "Android DEX bytecode", "script": "Script", "pdf": "PDF document", "office": "Office document",
    "java_archive": "Java archive (JAR)", "java_class": "Java class file", "archive": "Archive", "text": "Text file", "binary": "Binary data",
}
SCRIPT_EXT = {".ps1": "PowerShell", ".psm1": "PowerShell", ".sh": "Shell", ".bash": "Shell", ".bat": "Batch", ".cmd": "Batch",
              ".js": "JavaScript", ".jse": "JScript (encoded)", ".vbs": "VBScript", ".vbe": "VBScript (encoded)", ".py": "Python",
              ".pl": "Perl", ".rb": "Ruby", ".php": "PHP", ".hta": "HTML Application", ".wsf": "Windows Script File", ".lua": "Lua",
              ".html": "HTML", ".htm": "HTML", ".svg": "SVG (can contain script)"}
DOC_EXT = {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg", ".png",
           ".gif", ".mp3", ".mp4", ".avi", ".csv", ".apk", ".zip"}
EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".msi", ".jar", ".lnk", ".elf", ".bin", ".sh"}


# ----------------------------------------------------------------- detection
def detect(data: bytes, name: str) -> tuple[str, str]:
    """Return (artifact, human label) from magic bytes first, extension second."""
    ext = Path(name).suffix.lower()
    head = data[:8]
    if head[:4] == b"\x7fELF":
        return "elf", FORMAT_LABEL["elf"]
    if head[:2] == b"MZ":
        return "pe", FORMAT_LABEL["pe"]
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho", FORMAT_LABEL["macho"]
    if head[:4] == b"\xca\xfe\xba\xbe":
        # Java class (major version 45..80) vs universal Mach-O (small arch count)
        major = struct.unpack(">H", data[6:8])[0] if len(data) >= 8 else 0
        return ("java_class", FORMAT_LABEL["java_class"]) if major >= 45 else ("macho", FORMAT_LABEL["macho"] + " (universal)")
    if head[:4] == b"dex\n":
        return "dex", FORMAT_LABEL["dex"]
    if b"%PDF-" in data[:1024]:
        return "pdf", FORMAT_LABEL["pdf"]
    if head == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "office", "Office document (legacy OLE: .doc/.xls/.ppt/.msi)"
    if head[:5] == b"{\\rtf":
        return "office", "Rich Text Format document (RTF)"
    if head[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
        except Exception:
            return "archive", "ZIP archive (damaged)"
        low = [n.lower() for n in names]
        if "[content_types].xml" in low and any(n.startswith(("word/", "xl/", "ppt/")) for n in low):
            kind = "Word" if any(n.startswith("word/") for n in low) else "Excel" if any(n.startswith("xl/") for n in low) else "PowerPoint"
            return "office", f"Office document ({kind}, OOXML)"
        if any(n.endswith(".class") for n in low) or "meta-inf/manifest.mf" in low:
            return "java_archive", FORMAT_LABEL["java_archive"]
        return "archive", "ZIP archive"
    if head[:4] == b"Rar!":
        return "archive", "RAR archive"
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "archive", "7-Zip archive"
    if head[:2] == b"\x1f\x8b":
        return "archive", "GZIP archive"
    if head[:4] == b"L\x00\x00\x00":
        return "binary", "Windows shortcut (.lnk)"
    sample = data[:8192]
    if sample.startswith(b"#!") or ext in SCRIPT_EXT:
        lang = SCRIPT_EXT.get(ext) or _shebang_lang(sample)
        return "script", f"Script ({lang})"
    if _is_text(sample):
        lang = _guess_script(sample.decode("utf-8", "ignore"))
        return ("script", f"Script ({lang})") if lang else ("text", FORMAT_LABEL["text"])
    return "binary", FORMAT_LABEL["binary"]


def _is_text(sample: bytes) -> bool:
    if not sample:
        return True
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample) > 0.9


def _shebang_lang(sample: bytes) -> str:
    first = sample.split(b"\n", 1)[0].decode("utf-8", "ignore").lower()
    for key, lang in (("python", "Python"), ("bash", "Shell"), ("/sh", "Shell"), ("perl", "Perl"), ("node", "JavaScript"), ("ruby", "Ruby")):
        if key in first:
            return lang
    return "unknown"


def _guess_script(text: str) -> Optional[str]:
    t = text.lower()
    if re.search(r"\b(invoke-expression|iex|new-object\s+net\.webclient|\$env:|write-host|get-childitem)\b", t):
        return "PowerShell"
    if re.search(r"\b(wscript\.|createobject\(|dim\s+\w+)", t):
        return "VBScript"
    if re.search(r"<script|function\s*\(|\bvar\s+\w+\s*=|activexobject", t):
        return "JavaScript / HTML"
    if re.search(r"^\s*@echo\s+off|\bset\s+\w+=|%~dp0", t, re.M):
        return "Batch"
    if re.search(r"\b(wget|curl)\b.*\|\s*(ba)?sh|\bchmod\s+[+0-7]", t):
        return "Shell"
    if re.search(r"^\s*(import\s+\w+|from\s+\w+\s+import|def\s+\w+\()", t, re.M):
        return "Python"
    return None


# ----------------------------------------------------------------- common helpers
ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:ENTROPY_SAMPLE]
    counts = Counter(sample)
    n = len(sample)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 3)


def extract_strings(data: bytes) -> list[str]:
    chunk = data[:MAX_SCAN]
    out = [m.decode("ascii") for m in ASCII_RE.findall(chunk)[:MAX_STRINGS]]
    out += [m.decode("utf-16le", "ignore") for m in UTF16_RE.findall(chunk)[:MAX_STRINGS // 3]]
    return out


def _sev(weight: float) -> str:
    return "critical" if weight >= 14 else "high" if weight >= 7 else "medium" if weight >= 3 else "low" if weight > 0 else "info"


class _F:
    """Finding collector."""

    def __init__(self, source: str):
        self.items: list[Finding] = []
        self.source = source

    def add(self, type_, title, description, evidence, capability, weight, severity=None):
        self.items.append(Finding(evidence_id="", type=type_, severity=severity or _sev(weight), title=title[:150],
                                  description=description, source=self.source, capability=capability, weight=weight,
                                  technical_evidence=[str(e)[:200] for e in evidence][:8]))


# ----------------------------------------------------------------- behaviour rules
# Each rule: groups = list of alternatives; every group must match (regex, case-insensitive) somewhere in the
# strings/imports text. Weight -> severity; category "behaviour" (cap 40) unless type says otherwise.
R = dict
BEHAVIOUR_RULES: list[dict] = [
    # ---- any file type
    R(id="miner", title="Cryptocurrency mining", weight=12, groups=[[r"stratum\+(tcp|ssl)://", r"\bxmrig\b", r"cryptonight", r"--donate-level", r"\bnicehash\b", r"randomx"]],
      desc="Contains cryptocurrency-mining pool or miner references. Hidden miners use the device's CPU and power."),
    R(id="ransom_note", title="Ransomware-style note or demand", weight=15,
      groups=[[r"your (important )?files (have been|are) encrypted", r"decrypt(ion)? (key|tool|your files)", r"pay .{0,40}(bitcoin|btc|monero)",
               r"\.onion\b.{0,80}(decrypt|key|pay)", r"all your files", r"ransom"]],
      desc="Contains text typical of a ransom note (encrypted files, payment for a decryption key)."),
    R(id="shadow_delete", title="Deletes backups / shadow copies", weight=14,
      groups=[[r"vssadmin(\.exe)?\s+delete\s+shadows", r"wmic\s+shadowcopy\s+delete", r"bcdedit.{0,30}recoveryenabled\s+no", r"wbadmin\s+delete\s+catalog",
               r"delete\s+shadows\s+/all"]],
      desc="Contains commands that delete Windows backups and restore points, a hallmark of ransomware."),
    R(id="cred_theft", title="Targets saved passwords, cookies or wallets", weight=12,
      groups=[[r"\\login data\b", r"logins\.json", r"key4\.db", r"wallet\.dat", r"google\\chrome\\user data", r"mozilla\\firefox\\profiles",
               r"cookies\.sqlite", r"telegram desktop\\tdata", r"\.ssh/id_rsa", r"/etc/shadow", r"\\local state\b", r"exodus\\exodus\.wallet",
               r"metamask", r"filezilla\\recentservers"]],
      desc="References browser password/cookie stores, crypto wallets or SSH keys, which info-stealers read and upload."),
    R(id="reverse_shell", title="Reverse shell / remote command access", weight=14,
      groups=[[r"/dev/tcp/\S+", r"\bnc(at)?\s+(-\w+\s+)*-e\s", r"bash\s+-i\s*>&", r"pty\.spawn", r"socat\s+exec", r"0<&\d+;exec", r"sh\s+-i\s+2>&1"]],
      desc="Contains a pattern that gives a remote attacker a command shell on the machine."),
    R(id="download_exec", title="Downloads and runs other files", weight=12,
      groups=[[r"\bwget\b", r"\bcurl\b", r"\btftp\b", r"invoke-webrequest", r"\biwr\b", r"downloadstring", r"downloadfile", r"urldownloadtofile",
               r"certutil(\.exe)?\s+.{0,20}-urlcache", r"bitsadmin\s+/transfer", r"msxml2\.xmlhttp", r"winhttprequest"],
              [r"chmod\s+(\+x|[0-7]*7[0-7]{2})", r"\|\s*(ba)?sh\b", r"\bsh\s+-c\b", r"start-process", r"\biex\b", r"invoke-expression",
               r"\bwinexec\b", r"shellexecute", r"createprocess", r"wscript\.shell", r"\.exe\b", r"\./\w+"]],
      desc="Combines a download mechanism with a way to execute the downloaded file. This is how droppers and loaders install further malware."),
    R(id="persist_linux", title="Persistence on Linux (survives reboot)", weight=7,
      groups=[[r"crontab", r"/etc/cron", r"/etc/rc\.local", r"/etc/init\.d/", r"systemctl\s+enable", r"/etc/systemd/system/", r"\.bashrc", r"/etc/profile\b",
               r"/etc/inittab"]],
      desc="Writes or references startup locations so the program runs again after a reboot."),
    R(id="persist_windows", title="Persistence on Windows (survives reboot)", weight=7,
      groups=[[r"currentversion\\run", r"schtasks(\.exe)?\s+/create", r"new-scheduledtask", r"currentversion\\winlogon", r"\\start menu\\programs\\startup",
               r"currentversion\\policies\\explorer\\run", r"image file execution options"]],
      desc="References Windows auto-start locations (Run keys, scheduled tasks, Winlogon, Startup folder)."),
    R(id="defense_evasion", title="Disables security tools or hides traces", weight=8,
      groups=[[r"iptables\s+-f", r"ufw\s+disable", r"setenforce\s+0", r"set-mppreference", r"add-mppreference\s+-exclusion", r"disablerealtimemonitoring",
               r"netsh\s+advfirewall\s+set\s+\w+\s+state\s+off", r"history\s+-c", r"unset\s+histfile", r"disableantispyware", r"wevtutil\s+cl", r"rm\s+-rf\s+/var/log"]],
      desc="Contains commands that turn off antivirus/firewalls or erase logs and command history."),
    R(id="iot_botnet", title="IoT botnet indicators (Mirai-like)", weight=12,
      groups=[[r"/dev/watchdog", r"/dev/misc/watchdog", r"\bxc3511\b", r"\bvizxv\b", r"\bhi3518\b", r"\bjuantech\b", r"7ujmko0admin", r"\bklv123\b",
               r"\b(zte|anko|dreambox)\b", r"/bin/busybox\s+\w{4,}"]],
      desc="Contains watchdog tampering or default IoT passwords used by Mirai-family botnets to spread over Telnet/SSH."),
    R(id="ddos", title="Denial-of-service attack functions", weight=10,
      groups=[[r"\b(udp|syn|tcp|http|ack|gre|icmp|std)\s*[-_ ]?flood", r"attack_(udp|tcp|app|gre)", r"\bslowloris\b", r"\bhulk\b", r"dns amplification",
               r"\bvse\b.{0,20}flood", r"killer_kill"]],
      desc="Contains names of flooding/DDoS attack routines used by botnet malware."),
    R(id="anti_analysis", title="Checks for sandboxes, VMs or debuggers", weight=4, min_hits=2,
      groups=[[r"\bvmware", r"virtualbox", r"\bvbox", r"\bqemu\b", r"sandboxie", r"sbiedll", r"wireshark", r"procmon", r"x64dbg", r"ollydbg",
               r"isdebuggerpresent", r"checkremotedebuggerpresent", r"tracerpid", r"\bhyper-v\b", r"vmtoolsd"]],
      desc="Looks for analysis tools, virtual machines or debuggers, which malware does to avoid being studied."),
    R(id="kill_competitors", title="Kills other processes", weight=3,
      groups=[[r"\bpkill\b", r"\bkillall\b", r"kill\s+-9", r"taskkill(\.exe)?\s+/f"]],
      desc="Contains commands to forcibly stop other programs (often security tools or competing malware)."),
    R(id="self_delete", title="Deletes itself after running", weight=4,
      groups=[[r"/proc/self/exe", r"del\s+%0", r"cmd(\.exe)?\s+/c\s+(ping.{0,30}&\s*)?del\b", r"remove-item\s+\$myinvocation"],
              [r"\bunlink\b", r"\brm\s+-f", r"\bdel\b", r"remove-item", r"deletefile"]],
      desc="References its own executable together with a delete operation, a technique to remove evidence."),
    R(id="privilege", title="Requests elevated privileges", weight=4,
      groups=[[r"sedebugprivilege", r"adjusttokenprivileges", r"\bsetuid\b", r"\bsetgid\b", r"runas\s+/user", r"bypassuac|uacbypass"]],
      desc="Tries to gain or adjust elevated privileges."),
    R(id="tor", title="Tor / onion network use", weight=6, type="network",
      groups=[[r"[a-z2-7]{16,56}\.onion\b", r"tor2web", r"\btor\.exe\b", r"socks5h?://127\.0\.0\.1:9050"]],
      desc="References the Tor anonymity network, often used for command-and-control or ransom payment portals."),
    R(id="wallet_address", title="Cryptocurrency wallet address", weight=4,
      groups=[[r"\b(bc1[ac-hj-np-z02-9]{25,39})\b", r"\b4[0-9ab][1-9a-hj-np-za-km-z]{93}\b"], [r"bitcoin|btc|wallet|monero|xmr|payment"]],
      desc="Contains what looks like a cryptocurrency wallet address together with payment wording."),
    R(id="keylog_generic", title="Keyboard capture", weight=8,
      groups=[[r"setwindowshookex", r"getasynckeystate", r"pynput", r"keyboard\.on_press", r"/dev/input/event"]],
      desc="References APIs or libraries used to capture keystrokes."),

    R(id="raw_http_get", title="Builds its own HTTP download request", weight=5, artifacts={"elf", "binary", "macho"},
      groups=[[r"\bget /[\w./-]{0,80} http/1\.[01]\b"]],
      desc="Contains a hand-written HTTP request line. Normal programs use an HTTP library; tiny malware loaders build the request "
           "themselves to fetch their payload."),
    R(id="arch_payload", title="Fetches CPU-specific payloads (IoT botnet loader pattern)", weight=8,
      groups=[[r"(?:get\s+|https?://[^\s/]+|tftp\s.{0,40}?|wget\s.{0,40}?)/(?:bins?/)?(?:[\w-]+\.)?"
               r"(?:mips|mpsl|mipsel|arm[4-7]?|x86(?:_64)?|i[3-6]86|m68k|sh4|ppc|spc|sparc|arc)\b"]],
      desc="Requests a download named after a CPU architecture (mips, arm7, x86...). IoT botnets such as Mirai fetch the build that "
           "matches the infected device's processor this way."),

    # ---- Windows PE imports
    R(id="pe_injection", title="Code injection into other processes", weight=14, artifacts={"pe"},
      groups=[[r"\bvirtualallocex\b", r"ntallocatevirtualmemory"], [r"writeprocessmemory", r"ntwritevirtualmemory"],
              [r"createremotethread", r"ntcreatethreadex", r"rtlcreateuserthread", r"queueuserapc"]],
      desc="Imports the classic API trio for injecting code into another running process."),
    R(id="pe_hollowing", title="Process hollowing", weight=14, artifacts={"pe"},
      groups=[[r"[nz][tw]unmapviewofsection"], [r"setthreadcontext", r"wow64setthreadcontext"]],
      desc="Imports APIs used to replace a legitimate process's code with malicious code."),
    R(id="pe_screen", title="Screen capture", weight=3, artifacts={"pe"},
      groups=[[r"\bbitblt\b"], [r"\bgetdc\b", r"getwindowdc", r"createcompatibledc"]],
      desc="Imports graphics APIs that can take screenshots."),
    R(id="pe_clipboard", title="Clipboard access", weight=2, artifacts={"pe"},
      groups=[[r"getclipboarddata", r"setclipboarddata"]],
      desc="Reads or replaces clipboard contents (used by crypto-address 'clipper' malware, but also by normal apps)."),
    R(id="pe_download", title="Downloads data from the internet", weight=3, artifacts={"pe"},
      groups=[[r"urldownloadtofile", r"internetopenurl", r"internetreadfile", r"winhttpsendrequest", r"httpsendrequest", r"winhttpopen"]],
      desc="Imports internet download APIs."),
    R(id="pe_service", title="Installs or controls Windows services", weight=4, artifacts={"pe"},
      groups=[[r"createservice", r"changeserviceconfig"]],
      desc="Can create or modify Windows services, which can be used for persistence."),
    R(id="pe_crypto_files", title="Encryption combined with file enumeration", weight=5, artifacts={"pe"},
      groups=[[r"cryptencrypt", r"bcryptencrypt", r"cryptgenkey", r"cryptimportkey"], [r"findfirstfile"], [r"findnextfile"]],
      desc="Imports encryption APIs together with directory walking, a combination seen in ransomware (and in backup tools)."),
    R(id="pe_dynamic_api", title="Resolves APIs at runtime", weight=2, artifacts={"pe"},
      groups=[[r"\bloadlibrary(a|w|exa|exw)?\b"], [r"\bgetprocaddress\b"]],
      desc="Loads functions by name at runtime, which can hide what the program really uses."),

    # ---- ELF
    R(id="elf_shell", title="Runs shell commands", weight=3, artifacts={"elf"},
      groups=[[r"\bexecve\b", r"\bexecl\b", r"\bexecvp?\b", r"\bsystem\b", r"\bpopen\b"], [r"/bin/sh\b", r"/bin/bash\b", r"/bin/busybox", r"\bsh\s+-c\b"]],
      desc="Calls a process-execution function and references a shell."),
    R(id="elf_antidebug", title="Anti-debugging (ptrace)", weight=3, artifacts={"elf"},
      groups=[[r"\bptrace\b"]],
      desc="Uses ptrace, which malware uses to detect or block debuggers (also used by legitimate debuggers/tools)."),
    R(id="elf_daemon", title="Detaches and runs in the background", weight=1, artifacts={"elf"},
      groups=[[r"\bfork\b"], [r"\bsetsid\b", r"\bdaemon\b"]],
      desc="Forks and detaches from the terminal, which is how daemons (and bots) keep running in the background."),
    R(id="elf_masquerade", title="Disguises its process name", weight=5, artifacts={"elf"},
      groups=[[r"\bprctl\b", r"/proc/self/comm"], [r"\[kworker", r"\[ksoftirqd", r"/usr/sbin/sshd", r"\[watchdog", r"dbus-daemon", r"httpd"]],
      desc="Renames its process to look like a system service."),
    R(id="elf_netscan", title="Network scanning / connections", weight=1, artifacts={"elf"},
      groups=[[r"\bsocket\b"], [r"\bconnect\b", r"\bsendto\b"]],
      desc="Opens network sockets (normal for networked software; relevant together with other indicators)."),

    # ---- scripts
    R(id="ps_encoded", title="Encoded / obfuscated PowerShell", weight=6, artifacts={"script", "text", "office", "pe", "binary"},
      groups=[[r"-e(nc(odedcommand)?)?\s+[a-z0-9+/=]{40,}", r"frombase64string", r"\[convert\]::frombase64", r"-join\s*\(\s*\[char"]],
      desc="Runs PowerShell from Base64 or character-code obfuscated text, which hides the real commands."),
    R(id="ps_stealth", title="Hidden PowerShell execution", weight=4, artifacts={"script", "text", "office", "pe", "binary"},
      groups=[[r"-w(indowstyle)?\s+h(idden)?\b", r"-(ep|executionpolicy)\s+bypass", r"-nop\b", r"-noni(nteractive)?\b"]],
      desc="Starts PowerShell hidden or bypasses its execution policy."),
    R(id="amsi_bypass", title="Antimalware (AMSI) bypass", weight=12,
      groups=[[r"amsiinitfailed", r"amsiutils", r"amsiscanbuffer"]],
      desc="Contains a known technique to switch off Windows' Antimalware Scan Interface."),
    R(id="reflective_load", title="Loads code directly into memory", weight=8, artifacts={"script", "text", "office"},
      groups=[[r"\[reflection\.assembly\]::load", r"virtualalloc", r"marshal\]::copy", r"\bexec\s*\(\s*(base64|zlib|marshal)", r"\beval\s*\(\s*(base64|atob|zlib)"]],
      desc="Loads or decodes executable code in memory instead of from a file, a fileless-malware technique."),
    R(id="script_com", title="Uses Windows scripting objects", weight=4, artifacts={"script", "text", "office", "pdf"},
      groups=[[r"activexobject", r"wscript\.shell", r"shell\.application", r"scripting\.filesystemobject", r"createobject\s*\(", r"adodb\.stream"]],
      desc="Creates Windows scripting objects that can run programs and write files."),
    R(id="script_obfuscation", title="Obfuscated script code", weight=3, artifacts={"script", "text", "pdf", "office"}, min_hits=2,
      groups=[[r"\beval\s*\(", r"unescape\s*\(", r"string\.fromcharcode", r"chr\s*\(\s*\d+\s*\)\s*[&+]", r"charcodeat", r"\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x",
               r"replace\s*\(\s*/.{1,8}/g"]],
      desc="Uses several string-obfuscation tricks that hide what the script does."),
    R(id="pipe_to_shell", title="Pipes downloaded content straight into a shell", weight=10, artifacts={"script", "text", "elf", "binary"},
      groups=[[r"(curl|wget)[^\n|;]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b", r"base64\s+(-d|--decode)[^\n]{0,40}\|\s*(ba)?sh"]],
      desc="Downloads or decodes content and executes it immediately without saving it, so nothing can be inspected first."),
]

ANDROID_DEX_TITLE = "Android API reference in DEX: "

# Combinations of behaviours that together form a recognisable malware profile (category "behaviour_combinations", cap 20).
COMBINATIONS = [
    ("combo:downloader_persistence", "Downloader that also installs persistence", 12,
     {"download_exec", "pipe_to_shell", "pe_download"}, {"persist_linux", "persist_windows", "pe_service"},
     "Downloads and runs code and also makes itself start again after reboot: the profile of a malware dropper/loader."),
    ("combo:downloader_evasion", "Downloader that also evades security", 12,
     {"download_exec", "pipe_to_shell", "pe_download"}, {"amsi_bypass", "defense_evasion", "ps_stealth", "self_delete", "anti_analysis"},
     "Downloads and runs code while hiding from or disabling security tools."),
    ("combo:botnet", "Botnet profile", 12,
     {"iot_botnet", "ddos", "arch_payload"}, {"elf_shell", "download_exec", "pipe_to_shell", "kill_competitors", "elf_masquerade", "elf_daemon",
                                              "raw_http_get", "loader_stub"},
     "IoT botnet traits (flood/attack functions, default-password spreading or CPU-specific payload downloads) combined with "
     "command execution, a downloader stub or process tricks: the profile of a botnet client or its loader."),
    ("combo:stealer", "Information-stealer profile", 12,
     {"cred_theft", "keylog_generic"}, {"pe_download", "download_exec", "tor", "net"},
     "Reads saved credentials or keystrokes and has a way to send data out."),
    ("combo:ransomware", "Ransomware profile", 15,
     {"ransom_note", "shadow_delete"}, {"pe_crypto_files", "wallet_address", "tor", "ransom_note", "shadow_delete"},
     "Ransom-note wording or backup deletion together with encryption or payment indicators."),
    ("combo:injection_evasion", "Process injection with evasion", 10,
     {"pe_injection", "pe_hollowing", "reflective_load"}, {"anti_analysis", "packer", "amsi_bypass"},
     "Injects code into other processes or memory while packed or checking for analysis tools."),
]


def _haystack(strings: list[str], extra: list[str]) -> str:
    return "\n".join(extra + strings).lower()


def _match_rules(text: str, artifact: str, strings: list[str]) -> list[tuple[dict, list[str]]]:
    hits = []
    for rule in BEHAVIOUR_RULES:
        if rule.get("artifacts") and artifact not in rule["artifacts"]:
            continue
        evidence: list[str] = []
        ok = True
        for group in rule["groups"]:
            found = []
            for pat in group:
                m = re.search(pat, text)
                if m:
                    found.append(m.group(0).strip()[:80])
            need = rule.get("min_hits", 1) if group is rule["groups"][0] else 1
            if len(set(found)) < need:
                ok = False
                break
            evidence += found[:3]
        if ok:
            hits.append((rule, list(dict.fromkeys(evidence))))
    return hits


def _network(strings: list[str], f: _F, out: StaticAnalysis) -> None:
    urls, ips = set(), set()
    for s in strings:
        if "://" in s:
            for m in re.findall(r"(?:https?|ftp|tftp)://[A-Za-z0-9\-._~%]+(?::\d{1,5})?(?:/[A-Za-z0-9\-._~%!$&'()*+,;=:@/?#\[\]]*)?", s):
                u = _clean_url(m)
                if u.startswith(("ftp", "tftp")) or not _is_noise_url(u):
                    urls.add(u[:300])
        if s.count(".") >= 3:
            for m in IPV4_RE.findall(s):
                if _interesting_ip(m) and not m.endswith(".0"):  # x.y.z.0 is a network address or a version string
                    ips.add(m)
    out.urls = sorted(urls)[:200]
    out.domains = sorted({(urlparse(u).hostname or "").lower() for u in urls if urlparse(u).hostname})[:150]
    out.ip_addresses = sorted(ips)[:50]
    hits: dict[str, list[str]] = {}
    for u in urls:
        for needle in SUSPICIOUS_ENDPOINTS:
            if needle in u.lower():
                hits.setdefault(needle, []).append(u)
    for needle, hit_urls in sorted(hits.items()):
        label, w, desc = SUSPICIOUS_ENDPOINTS[needle]
        f.items.append(Finding(evidence_id="", type="network", severity="high" if w >= 6 else "medium", title=f"Suspicious endpoint: {label}",
                               description=desc, source=f.source, capability=f"net:{label}", technical_evidence=sorted(hit_urls)[:5]))
    if ips:
        f.items.append(Finding(evidence_id="", type="network", severity="medium", title="Hardcoded IP addresses",
                               description="The file contains fixed public IP addresses. Malware often connects to hardcoded IPs (command-and-control, download servers); some are harmless (e.g. DNS).",
                               source=f.source, capability="net:hardcoded_ip", technical_evidence=sorted(ips)[:10]))
    clear = sorted(u for u in urls if u.startswith(("http://", "ftp://", "tftp://")))
    if clear:
        f.items.append(Finding(evidence_id="", type="network", severity="low", title="Unencrypted HTTP/FTP/TFTP URLs",
                               description="The file contains unencrypted download or connection URLs.",
                               source=f.source, capability="net:http_urls", technical_evidence=clear[:8]))


def _interesting_strings(strings: list[str], limit: int = 40) -> list[str]:
    pats = re.compile(r"(https?://|ftp://|\.onion|/bin/|/etc/|/tmp/|/dev/|\\\\|hkey_|software\\|\.exe\b|\.dll\b|\.sh\b|cmd(\.exe)?\b|powershell|"
                      r"wget|curl|chmod|password|passwd|admin|login|token|wallet|bitcoin|http/1\.|user-agent|mozilla/|stratum|socket|connect|exec)", re.I)
    seen, out = set(), []
    for s in strings:
        s2 = s.strip()
        if len(s2) < 6 or s2 in seen:
            continue
        if pats.search(s2):
            seen.add(s2)
            out.append(s2[:160])
            if len(out) >= limit:
                break
    return out


# ----------------------------------------------------------------- format parsers
def _elf(data: bytes, f: _F, details: dict) -> list[str]:
    """Returns imported symbol names (also used for rule matching)."""
    from elftools.elf.elffile import ELFFile
    imports: list[str] = []
    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception as exc:
        details["summary"].append(["Parse error", f"ELF header could not be parsed ({type(exc).__name__}); analysed as raw bytes"])
        f.add("code", "Malformed ELF header", "The ELF structure is broken or deliberately corrupted, which can be used to confuse analysis tools.",
              [str(exc)[:120]], "packer", 4)
        return imports
    rows = details["summary"]
    e_type = elf["e_type"]
    rows += [["Architecture", f"{elf.get_machine_arch()} ({elf.elfclass}-bit, {'little' if elf.little_endian else 'big'}-endian)"],
             ["ELF type", {"ET_EXEC": "Executable", "ET_DYN": "Shared object / PIE executable", "ET_REL": "Relocatable object", "ET_CORE": "Core dump"}.get(e_type, e_type)],
             ["Entry point", hex(elf["e_entry"])], ["OS/ABI", str(elf["e_ident"]["EI_OSABI"])]]
    if elf.get_machine_arch() in ("MIPS", "ARM", "PowerPC", "SuperH", "SPARC", "m68k") and e_type == "ET_EXEC":
        rows.append(["Note", "Built for an embedded CPU (routers, cameras, IoT devices), a common target of botnet malware"])
    interp, rwx, exec_stack, dynamic = None, False, False, False
    seg_rows = []
    try:
        for seg in elf.iter_segments():
            p = seg["p_flags"]
            flags = ("R" if p & 4 else "-") + ("W" if p & 2 else "-") + ("X" if p & 1 else "-")
            seg_rows.append([seg["p_type"], hex(seg["p_vaddr"]), seg["p_filesz"], seg["p_memsz"], flags])
            if seg["p_type"] == "PT_INTERP":
                interp = seg.get_interp_name()
            if seg["p_type"] == "PT_DYNAMIC":
                dynamic = True
            if seg["p_type"] == "PT_LOAD" and p & 3 == 3:
                rwx = True
            if seg["p_type"] == "PT_GNU_STACK" and p & 1:
                exec_stack = True
    except Exception:
        pass
    rows.append(["Linking", f"Dynamic (interpreter {interp})" if interp else ("Dynamic" if dynamic else "Static (no shared libraries)")])
    if seg_rows:
        details["tables"].append({"title": "Program segments", "columns": ["Type", "Address", "File size", "Memory size", "Flags"], "rows": seg_rows[:30]})
    if rwx:
        f.add("configuration", "Writable and executable memory segment", "A loadable segment is both writable and executable. Normal compilers avoid this; packers and shellcode loaders need it.",
              [r for r in seg_rows if r[4] == "RWX"][:3], "elf:rwx", 4)
    if exec_stack:
        f.add("configuration", "Executable stack", "The program asks for an executable stack, which weakens exploit protections.", ["PT_GNU_STACK flags include X"], "elf:exec_stack", 2)

    sec_rows, has_symtab = [], False
    n_sections = elf.num_sections()
    try:
        for sec in elf.iter_sections():
            if not sec.name:
                continue
            if sec.name == ".symtab":
                has_symtab = True
            size = sec["sh_size"]
            ent = entropy(sec.data()) if sec["sh_type"] != "SHT_NOBITS" and 0 < size < 64 * 1024 * 1024 else 0
            sec_rows.append([sec.name, sec["sh_type"].replace("SHT_", ""), size, ent])
            if ent > 7.2 and size > 4096:
                f.add("code", f"High-entropy section {sec.name}", "This section looks compressed or encrypted, which hides the real code (packing).",
                      [f"{sec.name}: entropy {ent}"], "packer", 6)
    except Exception:
        pass
    if sec_rows:
        details["tables"].append({"title": "Sections", "columns": ["Name", "Type", "Size", "Entropy"], "rows": sec_rows[:40]})
    if n_sections == 0:
        f.add("code", "Section headers removed", "The ELF has no section table. Packers and malware strip it to frustrate analysis tools; normal binaries keep it.",
              ["e_shnum = 0"], "packer", 4)
    rows.append(["Symbols", "Stripped (no symbol table)" if not has_symtab else "Symbol table present"])
    if not has_symtab and not interp and not dynamic:
        f.add("configuration", "Statically linked and stripped", "The binary carries all its libraries and has no symbol names. This is typical of IoT malware (and of some embedded tools); it makes analysis harder.",
              ["no PT_INTERP", "no .symtab"], "elf:static_stripped", 2)

    try:
        from elftools.elf.dynamic import DynamicSection
        from elftools.elf.sections import SymbolTableSection
        needed = []
        for sec in elf.iter_sections():
            if isinstance(sec, DynamicSection):
                needed += [t.needed for t in sec.iter_tags() if t.entry.d_tag == "DT_NEEDED"]
            if isinstance(sec, SymbolTableSection) and sec.name == ".dynsym":
                imports += [s.name for s in sec.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"]
        if needed:
            rows.append(["Shared libraries", ", ".join(needed[:15])])
        if imports:
            details["tables"].append({"title": f"Imported functions ({len(imports)})", "columns": ["Function"], "rows": [[i] for i in sorted(set(imports))[:120]]})
    except Exception:
        pass
    return imports


def _pe(data: bytes, f: _F, details: dict) -> list[str]:
    import pefile
    imports: list[str] = []
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        details["summary"].append(["Parse error", f"PE structure could not be parsed ({type(exc).__name__}); analysed as raw bytes"])
        f.add("code", "Malformed PE structure", "The Windows executable structure is broken or deliberately corrupted.", [str(exc)[:120]], "packer", 4)
        return imports
    rows = details["summary"]
    kind = "Driver" if pe.is_driver() else "DLL" if pe.is_dll() else "Executable"
    machine = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)).replace("IMAGE_FILE_MACHINE_", "")
    subsystem = pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)).replace("IMAGE_SUBSYSTEM_", "")
    ts = pe.FILE_HEADER.TimeDateStamp
    try:
        when = datetime.fromtimestamp(ts, tz=timezone.utc)
        ts_text = when.strftime("%Y-%m-%d %H:%M UTC")
    except (OverflowError, OSError, ValueError):
        when, ts_text = None, f"invalid ({ts})"
    dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    signed = dd[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]].Size > 0
    dotnet = dd[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]].VirtualAddress != 0
    rows += [["Kind", f"{kind} ({'64' if pe.OPTIONAL_HEADER.Magic == 0x20b else '32'}-bit, {machine})"], ["Subsystem", subsystem],
             ["Compiled (timestamp)", ts_text], ["Entry point", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)],
             ["Digital signature", "Present (not validated)" if signed else "None"], [".NET assembly", "Yes" if dotnet else "No"]]
    try:
        rows.append(["Import hash (imphash)", pe.get_imphash() or "-"])
    except Exception:
        pass
    try:
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi:
                for st in getattr(entry, "StringTable", []) or []:
                    for k, v in st.entries.items():
                        key = k.decode("utf-8", "ignore")
                        if key in ("CompanyName", "ProductName", "FileDescription", "OriginalFilename", "FileVersion", "LegalCopyright"):
                            rows.append([key, v.decode("utf-8", "ignore")[:120]])
    except Exception:
        pass
    sec_rows = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("latin-1", "ignore")
        c = s.Characteristics
        flags = ("R" if c & 0x40000000 else "-") + ("W" if c & 0x80000000 else "-") + ("X" if c & 0x20000000 else "-")
        ent = round(s.get_entropy(), 3)
        sec_rows.append([name, s.Misc_VirtualSize, s.SizeOfRawData, ent, flags])
        if name.upper().startswith("UPX"):
            f.add("code", "Packed with UPX", "Section names show the UPX packer. Packing hides the real code from static inspection (used by malware and some legitimate tools).",
                  [f"section {name}"], "packer", 8)
        if ent > 7.2 and s.SizeOfRawData > 4096:
            f.add("code", f"High-entropy section {name}", "This section looks compressed or encrypted, which usually means the real code is packed.",
                  [f"{name}: entropy {ent}"], "packer", 6)
        if flags == "RWX":
            f.add("configuration", f"Writable and executable section {name}", "A section is both writable and executable, which self-modifying/packed code needs.",
                  [f"{name}: RWX"], "pe:rwx", 4)
    details["tables"].append({"title": "Sections", "columns": ["Name", "Virtual size", "Raw size", "Entropy", "Flags"], "rows": sec_rows})
    imp_rows = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode("latin-1", "ignore")
        names = [(i.name.decode("latin-1", "ignore") if i.name else f"ordinal {i.ordinal}") for i in entry.imports]
        imports += names
        imp_rows.append([dll, len(names), ", ".join(names[:25]) + (" …" if len(names) > 25 else "")])
    if imp_rows:
        details["tables"].append({"title": f"Imports ({len(imports)} functions from {len(imp_rows)} DLLs)", "columns": ["DLL", "Count", "Functions"], "rows": imp_rows[:60]})
    exports = [e.name.decode("latin-1", "ignore") for e in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or [] if e.name]
    if exports:
        details["tables"].append({"title": f"Exports ({len(exports)})", "columns": ["Function"], "rows": [[e] for e in exports[:80]]})
    if not dotnet and len(imports) <= 8 and kind != "Driver":
        f.add("code", "Very few imports", "A native Windows program normally imports dozens of functions. Very few imports (often only LoadLibrary/GetProcAddress) is typical of packed malware.",
              [f"{len(imports)} imported functions"] + imports[:5], "packer", 5)
    if not signed and kind in ("Executable", "DLL"):
        f.add("configuration", "Not digitally signed", "The file carries no Authenticode signature, so its publisher cannot be identified. Many legitimate small tools are unsigned too.",
              ["security directory empty"], "pe:unsigned", 1)
    if when is not None and (ts == 0 or when > datetime.now(timezone.utc)):
        f.add("configuration", "Invalid or future compile timestamp", "The build timestamp is zero or in the future, which suggests it was tampered with.", [ts_text], "pe:timestamp", 1)
    try:
        ov = pe.get_overlay_data_start_offset()
        if ov and len(data) - ov > max(4096, len(data) * 0.3):
            rows.append(["Overlay (appended data)", f"{len(data) - ov:,} bytes"])
            f.add("configuration", "Large data appended to the executable", "Much of the file sits after the executable image (overlay). Installers do this, but so do droppers hiding payloads.",
                  [f"{len(data) - ov:,} bytes at offset {ov}"], "pe:overlay", 2)
    except Exception:
        pass
    pe.close()
    return imports


def _macho(data: bytes, f: _F, details: dict) -> list[str]:
    cpu = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64", 18: "PowerPC"}
    ftype = {1: "Object", 2: "Executable", 6: "Dynamic library", 8: "Bundle", 11: "Kext"}
    magic = data[:4]
    if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") and len(data) >= 16:
        cputype, _sub, filetype = struct.unpack("<iii", data[4:16])
        details["summary"] += [["CPU", cpu.get(cputype & 0xFFFFFFFF if cputype < 0 else cputype, hex(cputype))], ["Mach-O type", ftype.get(filetype, str(filetype))]]
    libs = sorted({s for s in extract_strings(data[:2_000_000]) if s.startswith(("/usr/lib/", "/System/Library/", "@rpath/"))})[:20]
    if libs:
        details["tables"].append({"title": "Linked libraries", "columns": ["Library"], "rows": [[l] for l in libs]})
    return []


def _dex(strings: list[str], f: _F, details: dict) -> None:
    details["summary"].append(["Note", "Bare DEX bytecode (no manifest), so permissions and components are not available; code references were checked"])
    joined = set(strings)
    for rule in CODE_INDICATORS.values():
        hits = []
        if rule.get("classes") and any(c in joined for c in rule["classes"]):
            if not rule.get("methods") or any(m in joined for m in rule["methods"]):
                hits = [c for c in rule["classes"] if c in joined] + [m for m in rule.get("methods", []) if m in joined]
        if rule.get("strings"):
            hits += [s for s in rule["strings"] if any(s in x for x in strings)]
        if hits:
            f.add("behaviour", rule["title"], rule["description"] + " A code reference shows capability, not proof that it is used.",
                  hits[:6], rule["capability"], float(rule["weight"]), rule["severity"])


def _pdf(data: bytes, f: _F, details: dict) -> None:
    tokens = Counter()
    for m in re.finditer(rb"/([A-Za-z0-9#]{2,40})", data[:MAX_SCAN]):
        name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda x: bytes([int(x.group(1), 16)]), m.group(1))
        tokens[name.decode("latin-1")] += 1
    keys = ["JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "EmbeddedFiles", "RichMedia", "XFA", "AcroForm", "URI", "SubmitForm",
            "ObjStm", "Encrypt", "Page"]
    counts = {k: tokens.get(k, 0) for k in keys}
    hexed = sum(1 for m in re.finditer(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}", data[:MAX_SCAN]))
    details["summary"] += [["PDF version", data[data.find(b"%PDF-") + 5:data.find(b"%PDF-") + 8].decode("latin-1", "ignore")],
                           ["Pages (approx.)", str(counts["Page"])], ["Objects", str(len(re.findall(rb"\d+\s+\d+\s+obj\b", data[:MAX_SCAN])))]]
    details["tables"].append({"title": "Risky PDF keywords (pdfid-style counts)", "columns": ["Keyword", "Count"],
                              "rows": [[f"/{k}", v] for k, v in counts.items() if k != "Page"] + [["hex-obfuscated names", hexed]]})
    js = counts["JavaScript"] + counts["JS"]
    auto = counts["OpenAction"] + counts["AA"]
    if js and auto:
        f.add("behaviour", "JavaScript that runs automatically when opened", "The PDF contains JavaScript and an automatic action (/OpenAction or /AA). This is the main way malicious PDFs exploit readers.",
              [f"/JavaScript+/JS: {js}", f"/OpenAction+/AA: {auto}"], "pdf:auto_js", 10)
    elif js:
        f.add("behaviour", "Contains JavaScript", "The PDF contains JavaScript. Normal documents rarely need it.", [f"/JavaScript+/JS: {js}"], "pdf:js", 6)
    if counts["Launch"]:
        f.add("behaviour", "Can launch external programs", "The PDF has a /Launch action that can start programs or open files on the computer.", [f"/Launch: {counts['Launch']}"], "pdf:launch", 10)
    if counts["EmbeddedFile"] + counts["EmbeddedFiles"]:
        f.add("behaviour", "Contains embedded files", "Files are hidden inside the PDF (attachments). They can carry malware.", [f"/EmbeddedFile: {counts['EmbeddedFile'] + counts['EmbeddedFiles']}"], "pdf:embedded", 5)
    if counts["RichMedia"] or counts["XFA"]:
        f.add("behaviour", "Rich media / XFA forms", "Uses Flash/rich media or XFA forms, features with a history of exploitation.", [f"/RichMedia: {counts['RichMedia']}", f"/XFA: {counts['XFA']}"], "pdf:richmedia", 3)
    if hexed > 3:
        f.add("code", "Obfuscated PDF keywords", "PDF names are written with hex escapes (e.g. /J#61vaScript) to evade simple scanners.", [f"{hexed} hex-escaped names"], "obfuscation", 4)


def _office(data: bytes, name: str, f: _F, details: dict, strings: list[str]) -> None:
    # OOXML relationships: external templates / links
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = zf.namelist()
                details["summary"].append(["Parts", str(len(names))])
                ext_targets = []
                for n in names:
                    if n.endswith(".rels"):
                        xml = zf.read(n)[:200000].decode("utf-8", "ignore")
                        for m in re.finditer(r'<Relationship[^>]+TargetMode="External"[^>]*>', xml):
                            tgt = re.search(r'Target="([^"]+)"', m.group(0))
                            typ = re.search(r'Type="[^"]*/([^"/]+)"', m.group(0))
                            if tgt:
                                ext_targets.append([typ.group(1) if typ else "?", tgt.group(1)[:200]])
                    if n.lower().endswith(("vbaproject.bin",)):
                        details["summary"].append(["VBA project", n])
                    if n.lower().startswith("word/embeddings/") or n.lower().startswith("xl/embeddings/"):
                        details["summary"].append(["Embedded object", n])
                if ext_targets:
                    details["tables"].append({"title": "External relationships", "columns": ["Type", "Target"], "rows": ext_targets[:30]})
                    risky = [t for t in ext_targets if t[0] in ("attachedTemplate", "oleObject", "frame", "subDocument") or t[1].lower().startswith(("http", "\\\\", "file:"))]
                    if any(t[0] in ("attachedTemplate", "oleObject", "frame", "subDocument") for t in risky):
                        f.add("behaviour", "Loads a remote template or object when opened", "The document points to an external template/object that is fetched when opened (template injection), a common way to deliver malicious macros or exploits.",
                              [f"{t[0]}: {t[1]}" for t in risky[:4]], "office:remote_template", 9)
        except Exception:
            pass
    try:
        from oletools.olevba import VBA_Parser
        vp = VBA_Parser(name or "document", data=data)
        try:
            has_vba = vp.detect_vba_macros()
            has_xlm = bool(getattr(vp, "detect_xlm_macros", lambda: False)())
            details["summary"] += [["VBA macros", "Yes" if has_vba else "No"], ["Excel 4 (XLM) macros", "Yes" if has_xlm else "No"]]
            if has_vba or has_xlm:
                results = vp.analyze_macros() or []
                rows = [[t, k, d[:140]] for t, k, d in results]
                if rows:
                    details["tables"].append({"title": "Macro analysis (olevba)", "columns": ["Type", "Keyword", "Description"], "rows": rows[:60]})
                auto = [k for t, k, _ in results if t == "AutoExec"]
                susp = [k for t, k, _ in results if t == "Suspicious"]
                iocs = [k for t, k, _ in results if t == "IOC"]
                f.add("behaviour", "Contains macros" + (" (Excel 4 / XLM)" if has_xlm and not has_vba else ""),
                      "The document contains macro code. Macros can run programs when enabled; most malicious documents rely on them.",
                      ["VBA" if has_vba else "XLM"], "office:macros", 4 if not has_xlm else 8)
                if auto:
                    f.add("behaviour", "Macro runs automatically when the document opens", "Macros are tied to open/close events, so they run as soon as macros are enabled.",
                          auto[:6], "office:autoexec", 6)
                if susp:
                    f.add("behaviour", "Macro uses suspicious functions", "Macro code uses functions to run commands, download files, or hide its code.",
                          susp[:8], "office:suspicious_macro", 9)
                if iocs:
                    strings.extend(iocs)  # feed URLs/IPs into network extraction
                for _fn, _path, vba_name, code in vp.extract_macros():
                    if code:
                        strings.extend(code.splitlines()[:4000])  # macro source joins the rule-matching text
        finally:
            vp.close()
    except Exception as exc:
        details["summary"].append(["Macro scan", f"not available ({type(exc).__name__})"])
    text = "\n".join(strings[:20000]).lower()
    if re.search(r"\bddeauto\b|\bdde\s*\"|\\\\ddeauto", text):
        f.add("behaviour", "DDE auto-execution field", "The document uses a DDE field that can launch commands when opened, without macros.", ["DDEAUTO"], "office:dde", 8)
    if "equation.3" in text or "0002ce02-0000-0000-c000-000000000046" in text:
        f.add("behaviour", "Embedded Equation Editor object", "Contains the legacy Equation Editor object exploited by CVE-2017-11882 and CVE-2018-0802.", ["Equation.3"], "office:equation", 7)


def _java_archive(data: bytes, f: _F, details: dict) -> list[str]:
    extra: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            classes = [i for i in infos if i.filename.endswith(".class")]
            details["summary"] += [["Entries", str(len(infos))], ["Classes", str(len(classes))]]
            try:
                mf = zf.read("META-INF/MANIFEST.MF").decode("utf-8", "ignore")
                main = re.search(r"Main-Class:\s*(\S+)", mf)
                if main:
                    details["summary"].append(["Main-Class", main.group(1)])
            except KeyError:
                pass
            budget = 30 * 1024 * 1024
            for i in classes:
                if budget <= 0:
                    break
                blob = zf.read(i)
                budget -= len(blob)
                extra += extract_strings(blob)
    except Exception as exc:
        details["summary"].append(["Archive", f"could not be read ({type(exc).__name__})"])
    text = "\n".join(extra).lower()
    java_rules = [("java/lang/runtime", "exec", "Runs operating-system commands (Runtime.exec)", 3),
                  ("java/lang/processbuilder", "start", "Starts other processes (ProcessBuilder)", 3),
                  ("java/net/urlclassloader", "", "Loads code from URLs at runtime", 5),
                  ("javax/crypto/cipher", "", "Uses encryption", 1),
                  ("java/awt/robot", "", "Controls the mouse/keyboard or takes screenshots (java.awt.Robot)", 5)]
    for cls, meth, title, w in java_rules:
        if cls in text and (not meth or meth in text):
            f.add("behaviour", title, "Java class references in the archive show this capability.", [cls.replace("/", ".")], f"java:{cls}", w)
    return extra


def _archive(data: bytes, name: str, f: _F, details: dict) -> list[str]:
    extra: list[str] = []
    if data[:4] != b"PK\x03\x04":
        details["summary"].append(["Contents", "This archive format is not unpacked here. Upload a ZIP, or the file inside, for a detailed analysis."])
        return extra
    try:
        import pyzipper
        with pyzipper.AESZipFile(io.BytesIO(data)) as zf:
            rows, risky, encrypted = [], [], 0
            for i in zf.infolist()[:2000]:
                if i.is_dir():
                    continue
                enc = bool(i.flag_bits & 1)
                encrypted += enc
                parts = Path(i.filename).name.lower().split(".")
                double = len(parts) >= 3 and "." + parts[-2] in DOC_EXT and "." + parts[-1] in EXEC_EXT
                kind = ""
                if not enc and i.file_size < 50 * 1024 * 1024:
                    try:
                        with zf.open(i) as fh:
                            kind = detect(fh.read(4096), i.filename)[1]
                    except Exception:
                        kind = ""
                rows.append([i.filename[:120], i.file_size, kind or ("encrypted" if enc else ""), "double extension" if double else ""])
                if double or Path(i.filename).suffix.lower() in EXEC_EXT or kind.startswith(("ELF", "Windows executable")):
                    risky.append(i.filename)
            details["summary"] += [["Files inside", str(len(rows))], ["Encrypted entries", str(encrypted)]]
            details["tables"].append({"title": "Archive contents", "columns": ["Name", "Size", "Detected type", "Flag"], "rows": rows[:80]})
            if risky:
                f.add("behaviour", "Archive contains executables or scripts", "The archive carries programs or scripts. Archives are a common way to slip malware past email filters.",
                      risky[:6], "archive:executables", 4)
            if any(r[3] for r in rows):
                f.add("configuration", "File with a double extension", "A file name like 'invoice.pdf.exe' disguises a program as a document.",
                      [r[0] for r in rows if r[3]][:5], "disguise", 7)
            extra = [r[0] for r in rows]
    except Exception as exc:
        details["summary"].append(["Contents", f"could not be listed ({type(exc).__name__})"])
    return extra


def name_findings(name: str, artifact: str, label: str, source: str) -> list[Finding]:
    """Checks that depend on the uploaded file NAME (re-run on cache hits, because the same bytes can arrive under another name)."""
    g = _F(source)
    ext = Path(name).suffix.lower()
    if artifact in ("elf", "pe", "macho", "script", "java_archive", "dex") and ext in DOC_EXT:
        g.add("configuration", "File type does not match its extension", f"The file is named '{ext}' but is actually {label}. Disguising programs as documents or media is a classic malware trick.",
              [f"name: {name}", f"content: {label}"], "disguise:name", 8)
    parts = Path(name).name.lower().split(".")
    if len(parts) >= 3 and "." + parts[-2] in DOC_EXT and "." + parts[-1] in EXEC_EXT:
        g.add("configuration", "Double file extension", "The name hides a program behind a document extension (e.g. 'invoice.pdf.exe').", [name], "disguise:name", 7)
    return g.items


def refresh_name_findings(app: AppInfo, static: StaticAnalysis, name: str) -> None:
    """On a cache hit: replace name-based findings with ones for the current upload name."""
    kept = [f for f in static.findings if f.capability != "disguise:name"]
    static.findings = assign_ids(kept + name_findings(name, static.artifact, app.file_type, f"file-static:{static.artifact}"))
    app.name = Path(name).name
    app.file_name = name


# ----------------------------------------------------------------- entry point
def analyse(data: bytes, name: str, hashes: dict, note: str = "") -> tuple[AppInfo, StaticAnalysis]:
    """Analyse raw bytes held in memory (the sample is never written to disk or executed)."""
    artifact, label = detect(data, name)
    f = _F(source=f"file-static:{artifact}")
    details: dict = {"format": label, "summary": [], "tables": [], "strings_sample": []}
    ent = entropy(data)
    details["summary"] += [["Detected format", label], ["Size", f"{len(data):,} bytes"], ["Entropy", f"{ent} / 8.0"]]

    strings = extract_strings(data)
    extra: list[str] = []
    engine = {"elf": "ELF parser (pyelftools)", "pe": "PE parser (pefile)", "office": "Office parser (oletools)", "pdf": "PDF keyword scanner",
              "java_archive": "JAR inspector", "dex": "DEX string scanner", "macho": "Mach-O header parser", "archive": "Archive inspector",
              "script": "Script scanner", "text": "Text scanner", "binary": "Generic binary scanner", "java_class": "Java class scanner"}[artifact]
    if artifact == "elf":
        extra = _elf(data, f, details)
    elif artifact == "pe":
        extra = _pe(data, f, details)
    elif artifact == "macho":
        extra = _macho(data, f, details)
    elif artifact == "dex":
        _dex(strings, f, details)
    elif artifact == "pdf":
        _pdf(data, f, details)
    elif artifact == "office":
        _office(data, name, f, details, strings)
    elif artifact == "java_archive":
        extra = _java_archive(data, f, details)
    elif artifact == "archive":
        extra = _archive(data, name, f, details)
    elif artifact in ("script", "text"):
        text = data[:MAX_SCAN].decode("utf-8", "ignore") if not data.startswith((b"\xff\xfe", b"\xfe\xff")) else data[:MAX_SCAN].decode("utf-16", "ignore")
        lines = text.splitlines()
        details["summary"] += [["Lines", f"{len(lines):,}"], ["Longest line", f"{max((len(l) for l in lines), default=0):,} characters"]]
        strings = lines + strings
        b64 = re.findall(r"[A-Za-z0-9+/]{300,}={0,2}", text)
        if b64:
            f.add("code", "Large encoded data blob", "The script contains long Base64-looking blocks, often an embedded payload or obfuscated code.",
                  [f"{len(b64)} block(s), longest {max(len(b) for b in b64):,} chars"], "obfuscation", 4)
        if lines and max(len(l) for l in lines) > 5000 and artifact == "script":
            f.add("code", "Extremely long code line", "Very long single lines are typical of minified or obfuscated scripts.", [f"{max(len(l) for l in lines):,} chars"], "obfuscation", 2)

    # packing by overall entropy for executables
    if artifact in ("elf", "pe", "macho", "binary") and ent > 7.5 and len(data) > 8192:
        f.add("code", "Whole file is highly random", "The file's overall entropy is near the maximum, so most of it is compressed or encrypted (packed payload).",
              [f"entropy {ent}"], "packer", 6)
    if b"UPX!" in data[:4096] or (artifact == "elf" and b"UPX!" in data[-4096:]):
        f.add("code", "Packed with UPX", "The UPX packer signature is present. Packing hides the real code; many Linux/IoT malware samples are UPX-packed.",
              ["UPX! signature"], "packer", 8)

    f.items += name_findings(name, artifact, label, f.source)

    # behaviour rules on strings + imports
    text = _haystack(strings + extra, [f"import:{i}" for i in extra])
    for rule, evidence in _match_rules(text, artifact, strings):
        f.add(rule.get("type", "behaviour"), rule["title"], rule["desc"], evidence, f"rule:{rule['id']}", float(rule["weight"]))

    # a tiny self-contained executable whose only job is an HTTP fetch = downloader stub (e.g. Mirai "dlr")
    caps_now = {x.capability for x in f.items}
    if artifact == "elf" and "rule:raw_http_get" in caps_now and len(data) < 64 * 1024 and not extra:
        f.add("behaviour", "Tiny self-contained downloader stub",
              f"A {len(data):,}-byte static executable with no libraries whose readable content is essentially an HTTP request. "
              "This matches botnet 'downloader' stubs that are pushed to a device just to fetch the real malware.",
              [f"{len(data):,} bytes, statically linked", *[x.technical_evidence[0] for x in f.items if x.capability == "rule:raw_http_get"][:1]],
              "rule:loader_stub", 8)

    out = StaticAnalysis(engine=f"{ENGINE_ID} ({engine})", engines_attempted=["file-static"], artifact=artifact)
    _network(strings + extra, f, out)

    present = {x.capability.split(":", 1)[1] for x in f.items if x.capability and x.capability.startswith("rule:")}
    if any(x.capability == "packer" for x in f.items):
        present.add("packer")
    if any(x.type == "network" and x.capability in ("net:hardcoded_ip",) or (x.capability or "").startswith("net:") and x.severity in ("high", "medium") for x in f.items):
        present.add("net")
    for cap, title, w, need_a, need_b, desc in COMBINATIONS:
        a, b = present & need_a, present & need_b
        if a and (b - a or (b and len(a | b) >= 2)):
            titles = {r["id"]: r["title"] for r in BEHAVIOUR_RULES} | {"packer": "Packed / encrypted code", "net": "Network indicators",
                                                                  "loader_stub": "Tiny self-contained downloader stub"}
            f.add("behaviour", title, desc, [titles.get(x, x) for x in sorted(a | b)], cap, float(w))
    details["strings_total"] = len(strings)
    details["strings_sample"] = _interesting_strings(strings + extra)
    out.engine_notes = [f"Detected format: {label}.", "MobSF only analyses mobile apps; this file was analysed with the built-in file parsers."]
    if note:
        out.engine_notes.append(note)
    out.file_details = details
    out.findings = assign_ids(f.items)

    app = AppInfo(name=Path(name).name, package_name="", sha256=hashes["sha256"], sha1=hashes["sha1"], md5=hashes["md5"],
                  size_bytes=hashes["size"], file_name=name, artifact=artifact, file_type=label)
    return app, out
