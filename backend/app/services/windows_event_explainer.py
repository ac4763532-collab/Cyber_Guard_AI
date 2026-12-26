"""
CyberGuard AI — Windows Event Explanation Engine
============================================================================
Enriches genuine collected Windows security events with knowledge-base
explanations from the 10 Windows event definition catalogs at:
`backend/app/agents/log_analysis/knowledge_base/windows/`.

Provides dual perspectives:
  1. Simple View — for everyday computer users (6 core questions:
     What happened, Who was involved, Where, When, Why it matters,
     What should I do).
  2. Analyst View — for cybersecurity professionals (forensic properties,
     MITRE ATT&CK techniques, raw payload, status codes).

Ensures strict separation between:
  - Severity: informational, low, medium, high, critical
  - Assessment: normal, unusual, suspicious, unknown
  - Threat status: no_threat_established, under_investigation, confirmed_threat
  - Definition verification status: verified, partially_verified, unverified, unknown_definition
"""

from __future__ import annotations

import glob
import json
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.event import SecurityEvent
from app.models.source import SecuritySource
from app.schemas.event_explanation import (
    AnalystViewSchema,
    EventExplanationResponse,
    MitreAttackSchema,
    SimpleViewSchema,
    WhenHappenedSchema,
    WhereHappenedSchema,
    WhoInvolvedSchema,
)

logger = get_logger(__name__)

# ─── Knowledge Base In-Memory Cache ──────────────────────────────────────────
_KB_LOCK = threading.Lock()
_KB_CACHE: Optional[Dict[str, Dict[str, Any]]] = None

# Known MITRE ATT&CK techniques for common Windows events
_MITRE_MAPPINGS: Dict[str, Dict[str, str]] = {
    "4624": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion, Persistence, Initial Access",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "4625": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "4688": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    "7045": {
        "technique_id": "T1543.003",
        "technique_name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence, Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1543/003/",
    },
    "4672": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "4720": {
        "technique_id": "T1136.001",
        "technique_name": "Create Account: Local Account",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1136/001/",
    },
    "4726": {
        "technique_id": "T1531",
        "technique_name": "Account Access Removal",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1531/",
    },
    "4728": {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1098/",
    },
    "4732": {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1098/",
    },
    "1102": {
        "technique_id": "T1070.001",
        "technique_name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1070/001/",
    },
}

# Windows Logon Types
_LOGON_TYPES: Dict[int, str] = {
    2: "Interactive (Console or local keyboard login)",
    3: "Network (Remote share or network connection)",
    4: "Batch (Scheduled task execution)",
    5: "Service (Windows Service background startup)",
    7: "Unlock (Screen lock workstation unlocked)",
    8: "NetworkCleartext (Credentials sent over plaintext network)",
    9: "NewCredentials (RunAs command with cloned credentials)",
    10: "RemoteInteractive (Remote Desktop Protocol / RDP)",
    11: "CachedInteractive (Logon using locally cached credentials)",
    12: "CachedRemoteInteractive (Cached Remote Desktop logon)",
    13: "CachedUnlock (Cached workstation unlock)",
}

# Windows Status & SubStatus NTSTATUS Codes
_STATUS_CODES: Dict[str, str] = {
    "0x0": "Success (Operation completed normally)",
    "0xc000006a": "Bad password entered",
    "0xc0000064": "Username does not exist",
    "0xc000006d": "Invalid logon credentials",
    "0xc0000234": "Account locked out due to failed attempts",
    "0xc0000072": "Account is disabled by administrator",
    "0xc0000193": "Account has expired",
    "0xc0000070": "Workstation or logon time restriction violated",
    "0xc000006e": "Account restriction prevented logon",
}


def _get_kb_dir() -> str:
    """Resolve absolute path to windows knowledge base files."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    # from app/services to app/agents/log_analysis/knowledge_base/windows
    kb_path = os.path.normpath(
        os.path.join(base_dir, "..", "agents", "log_analysis", "knowledge_base", "windows")
    )
    return kb_path


def load_knowledge_base() -> Dict[str, Dict[str, Any]]:
    """
    Thread-safe lazy loader for the 10 Windows knowledge base files.
    Caches definitions in memory once for fast lookup.
    """
    global _KB_CACHE
    if _KB_CACHE is not None:
        return _KB_CACHE

    with _KB_LOCK:
        if _KB_CACHE is not None:
            return _KB_CACHE

        definitions: Dict[str, Dict[str, Any]] = {}
        kb_dir = _get_kb_dir()

        if os.path.isdir(kb_dir):
            json_files = glob.glob(os.path.join(kb_dir, "*.json"))
            for fpath in json_files:
                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        file_data = json.load(f)
                    category_name = file_data.get("category", "General")
                    events_map = file_data.get("events", {})
                    for ev_id, ev_def in events_map.items():
                        ev_copy = dict(ev_def)
                        if "category" not in ev_copy:
                            ev_copy["category"] = category_name
                        # Normalize headline/title and plain_english/description
                        title_val = ev_copy.get("headline") or ev_copy.get("title") or ev_copy.get("name")
                        ev_copy["title"] = title_val
                        ev_copy["name"] = title_val
                        ev_copy["headline"] = title_val
                        desc_val = ev_copy.get("plain_english") or ev_copy.get("description") or ev_copy.get("what_happened")
                        ev_copy["description"] = desc_val
                        ev_copy["what_happened"] = desc_val
                        ev_copy["plain_english"] = desc_val
                        recs_val = ev_copy.get("what_to_do") or ev_copy.get("recommendations") or []
                        ev_copy["recommendations"] = recs_val
                        ev_copy["what_to_do"] = recs_val
                        if "definition_status" not in ev_copy:
                            ev_copy["definition_status"] = "verified" if ev_copy.get("verified", True) else "partially_verified"
                        definitions[str(ev_id)] = ev_copy
                except Exception as exc:
                    logger.error("Failed loading knowledge base file", extra={"file": fpath, "error": str(exc)})

        # Built-in verified system events (7045, 7036) if not already in JSON files
        if "7045" not in definitions:
            definitions["7045"] = {
                "event_id": 7045,
                "name": "Service Installed",
                "category": "System",
                "title": "A new Windows service was installed",
                "description": "Windows registered a new service in the system Service Control Manager.",
                "what_happened": "A new background service was installed on this computer. Windows services run continuously or on-demand in the background to support software and operating system capabilities.",
                "who": {
                    "SubjectUserName": "The user or process account that requested the service installation.",
                    "ServiceAccount": "The account context the service will run under (e.g. LocalSystem or user).",
                },
                "where": {
                    "ServiceName": "The registered name of the newly created service.",
                    "ImagePath": "The binary executable file path executed when the service starts.",
                },
                "when": "When the service registration was committed to the Service Control Manager database.",
                "why_it_matters": "New services are common during legitimate software installations and updates. However, malware and attackers frequently create services to establish permanent persistence and gain administrative privileges.",
                "severity_guidance": {
                    "low": "A recognized service installed by a known application or administrative update.",
                    "medium": "An unfamiliar service installed without recent software activity.",
                    "high": "A service running from temporary directories or executing suspicious commands.",
                },
                "recommendations": [
                    "Verify whether you recently installed or updated software corresponding to this service name.",
                    "Inspect the service file path (ImagePath) to ensure it originates from a verified program folder (like Program Files) and not an unexpected location.",
                ],
                "definition_status": "verified",
            }

        if "7036" not in definitions:
            definitions["7036"] = {
                "event_id": 7036,
                "name": "Service State Changed",
                "category": "System",
                "title": "A service transitioned state",
                "description": "A Windows service entered the running or stopped state.",
                "what_happened": "A background service on this computer changed its operating status (for example, started or stopped).",
                "who": {"SubjectUserName": "System Service Control Manager"},
                "where": {"ServiceName": "The name of the service that changed state."},
                "when": "When the service status update was reported to the operating system.",
                "why_it_matters": "Services start and stop regularly during routine computer usage, software execution, and system maintenance.",
                "severity_guidance": {
                    "low": "Routine service startup or shutdown during regular operation.",
                },
                "recommendations": [
                    "No action is required for routine background service transitions.",
                ],
                "definition_status": "verified",
            }

        _KB_CACHE = definitions
        logger.info("Windows event knowledge base loaded", extra={"total_definitions": len(definitions)})
        return _KB_CACHE


def resolve_event_id(event: SecurityEvent) -> Optional[str]:
    """
    Extracts canonical Windows Event ID from raw payload or event type string.
    Examples:
      - raw_payload["EventID"] = 4624 -> "4624"
      - event_type = "windows.security.4624" -> "4624"
      - event_type = "windows.4624" -> "4624"
    """
    raw_base = event.raw_payload or {}
    raw_ed = raw_base.get("event_data") if isinstance(raw_base.get("event_data"), dict) else {}
    raw = {**raw_ed, **raw_base}
    ev_id = raw.get("EventID") or raw.get("event_id") or raw.get("eventId")
    if ev_id is not None:
        return str(ev_id).strip()

    # Fallback: check event_type string
    ev_type = str(event.event_type or "").lower()
    m = re.search(r"(?:windows(?:\.[a-z]+)?\.)(\d{3,5})", ev_type)
    if m:
        return m.group(1)

    m2 = re.search(r"\b(\d{4,5})\b", ev_type)
    if m2:
        return m2.group(1)

    return None


def format_relative_time(dt: datetime) -> str:
    """Format datetime into friendly relative string (e.g. '5 minutes ago')."""
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    delta = now - dt
    total_seconds = int(delta.total_seconds())

    if total_seconds < 30:
        return "just now"
    if total_seconds < 90:
        return "1 minute ago"
    if total_seconds < 3600:
        minutes = max(1, total_seconds // 60)
        return f"{minutes} minutes ago"
    if total_seconds < 7200:
        return "1 hour ago"
    if total_seconds < 86400:
        hours = total_seconds // 3600
        return f"{hours} hours ago"
    if total_seconds < 172800:
        return "yesterday"
    days = total_seconds // 86400
    return f"{days} days ago"


def determine_account_type(account: Optional[str]) -> str:
    """Classify Windows account type for non-technical users."""
    if not account:
        return "Not available"
    acc_lower = account.lower().strip()
    if acc_lower in ("system", "local system", "localsystem", "local service", "network service"):
        return "Windows System Account (Operating System Internal)"
    if acc_lower.endswith("$"):
        return "Computer / Machine Identity (Internal Device Account)"
    if "admin" in acc_lower:
        return "Administrator Account (High Privilege)"
    return "Standard User Account"


def decode_logon_type(raw_val: Any) -> Optional[str]:
    """Convert numerical Windows LogonType to human description."""
    if raw_val is None:
        return None
    try:
        val_int = int(raw_val)
        return _LOGON_TYPES.get(val_int, f"Type {val_int}")
    except (ValueError, TypeError):
        return str(raw_val)


def decode_status_code(code_val: Any) -> Optional[str]:
    """Convert NTSTATUS hex code into description."""
    if not code_val:
        return None
    code_str = str(code_val).strip().lower()
    return _STATUS_CODES.get(code_str)


# ─── Human-Friendly Application & Folder Name Mapping ─────────────────────────
KNOWN_APPS: Dict[str, Dict[str, str]] = {
    # Desktop User Applications
    "chrome.exe": {"name": "Google Chrome", "type": "desktop_app", "icon": "🌐"},
    "msedge.exe": {"name": "Microsoft Edge", "type": "desktop_app", "icon": "🌐"},
    "firefox.exe": {"name": "Mozilla Firefox", "type": "desktop_app", "icon": "🦊"},
    "brave.exe": {"name": "Brave Browser", "type": "desktop_app", "icon": "🦁"},
    "opera.exe": {"name": "Opera Browser", "type": "desktop_app", "icon": "⭕"},
    "code.exe": {"name": "Visual Studio Code", "type": "desktop_app", "icon": "📝"},
    "notepad.exe": {"name": "Notepad", "type": "desktop_app", "icon": "📝"},
    "notepad++.exe": {"name": "Notepad++", "type": "desktop_app", "icon": "📝"},
    "sublime_text.exe": {"name": "Sublime Text", "type": "desktop_app", "icon": "📝"},
    "explorer.exe": {"name": "File Explorer", "type": "desktop_app", "icon": "📁"},
    "taskmgr.exe": {"name": "Task Manager", "type": "desktop_app", "icon": "📊"},
    "calc.exe": {"name": "Calculator", "type": "desktop_app", "icon": "🔢"},
    "calculatorapp.exe": {"name": "Calculator", "type": "desktop_app", "icon": "🔢"},
    "snippingtool.exe": {"name": "Snipping Tool", "type": "desktop_app", "icon": "✂️"},
    "cmd.exe": {"name": "Command Prompt", "type": "desktop_app", "icon": "⌨️"},
    "powershell.exe": {"name": "Windows PowerShell", "type": "desktop_app", "icon": "⌨️"},
    "wt.exe": {"name": "Windows Terminal", "type": "desktop_app", "icon": "⌨️"},
    "systemsettings.exe": {"name": "Windows Settings", "type": "desktop_app", "icon": "⚙️"},
    "spotify.exe": {"name": "Spotify", "type": "desktop_app", "icon": "🎵"},
    "discord.exe": {"name": "Discord", "type": "desktop_app", "icon": "💬"},
    "slack.exe": {"name": "Slack", "type": "desktop_app", "icon": "💼"},
    "zoom.exe": {"name": "Zoom Meetings", "type": "desktop_app", "icon": "📹"},
    "teams.exe": {"name": "Microsoft Teams", "type": "desktop_app", "icon": "👥"},
    "vlc.exe": {"name": "VLC Media Player", "type": "desktop_app", "icon": "🎬"},
    "steam.exe": {"name": "Steam", "type": "desktop_app", "icon": "🎮"},
    "winword.exe": {"name": "Microsoft Word", "type": "desktop_app", "icon": "📄"},
    "excel.exe": {"name": "Microsoft Excel", "type": "desktop_app", "icon": "📊"},
    "powerpnt.exe": {"name": "Microsoft PowerPoint", "type": "desktop_app", "icon": "📑"},
    "acrobat.exe": {"name": "Adobe Acrobat", "type": "desktop_app", "icon": "📕"},
    "acrord32.exe": {"name": "Adobe Acrobat Reader", "type": "desktop_app", "icon": "📕"},

    # Developer & Service Tools
    "postgres.exe": {"name": "PostgreSQL Database Engine", "type": "database", "icon": "🐘"},
    "node.exe": {"name": "Node.js JavaScript Environment", "type": "dev_tool", "icon": "🟢"},
    "git.exe": {"name": "Git Version Control", "type": "dev_tool", "icon": "🌿"},
    "python.exe": {"name": "Python Environment", "type": "dev_tool", "icon": "🐍"},
    "pythonw.exe": {"name": "Python Background Runner", "type": "dev_tool", "icon": "🐍"},
    "docker.exe": {"name": "Docker Desktop", "type": "dev_tool", "icon": "🐳"},
    "esbuild.exe": {"name": "Build Bundler (esbuild)", "type": "dev_tool", "icon": "⚡"},

    # Background Windows System Daemons
    "audiodg.exe": {"name": "Windows Audio Isolation Service", "type": "background_system", "icon": "🔊"},
    "svchost.exe": {"name": "Windows Service Host", "type": "background_system", "icon": "⚙️"},
    "runtimebroker.exe": {"name": "Windows Runtime Broker", "type": "background_system", "icon": "⚙️"},
    "wmiprvse.exe": {"name": "Windows Management Service (WMI)", "type": "background_system", "icon": "⚙️"},
    "backgroundtaskhost.exe": {"name": "Windows Background Task Host", "type": "background_system", "icon": "⚙️"},
    "microsoftedgeupdate.exe": {"name": "Microsoft Edge Updater", "type": "background_system", "icon": "🔄"},
    "googleupdate.exe": {"name": "Google Software Updater", "type": "background_system", "icon": "🔄"},
    "conhost.exe": {"name": "Console Window Subsystem", "type": "background_system", "icon": "⚙️"},
    "searchhost.exe": {"name": "Windows Search Indexer", "type": "background_system", "icon": "🔍"},
    "startmenuexperiencehost.exe": {"name": "Windows Start Menu Subsystem", "type": "background_system", "icon": "🪟"},
    "shellexperiencehost.exe": {"name": "Windows Shell Subsystem", "type": "background_system", "icon": "🪟"},
    "sihost.exe": {"name": "Windows Shell Infrastructure Host", "type": "background_system", "icon": "🪟"},
    "fontdrvhost.exe": {"name": "Windows Font Driver Host", "type": "background_system", "icon": "⚙️"},
    "dwm.exe": {"name": "Desktop Window Graphics Manager", "type": "background_system", "icon": "🖥️"},
    "csrss.exe": {"name": "Client Server Runtime Subsystem", "type": "background_system", "icon": "⚙️"},
    "services.exe": {"name": "Windows Services Controller", "type": "background_system", "icon": "⚙️"},
    "smss.exe": {"name": "Windows Session Manager Subsystem", "type": "background_system", "icon": "⚙️"},
    "spoolsv.exe": {"name": "Windows Print Spooler", "type": "background_system", "icon": "🖨️"},
    "ctfmon.exe": {"name": "Windows Input Subsystem", "type": "background_system", "icon": "⌨️"},
    "smartscreen.exe": {"name": "Windows Defender SmartScreen", "type": "security_system", "icon": "🛡️"},
    "securityhealthservice.exe": {"name": "Windows Security Health Service", "type": "security_system", "icon": "🛡️"},
    "lsass.exe": {"name": "Local Security Authority", "type": "security_system", "icon": "🛡️"},
    "msmpeng.exe": {"name": "Microsoft Defender Antivirus Engine", "type": "security_system", "icon": "🛡️"},
    "nissrv.exe": {"name": "Microsoft Defender Network Inspection", "type": "security_system", "icon": "🛡️"},
    "winlogon.exe": {"name": "Windows Logon Subsystem", "type": "background_system", "icon": "🔐"},
    "searchfilterhost.exe": {"name": "Windows Search Filter Host", "type": "background_system", "icon": "🔍"},
    "searchindexer.exe": {"name": "Windows Search Indexer", "type": "background_system", "icon": "🔍"},
    "dllhost.exe": {"name": "COM Surrogate Host", "type": "background_system", "icon": "⚙️"},
    "taskhostw.exe": {"name": "Windows Task Host", "type": "background_system", "icon": "⚙️"},
    "applicationframehost.exe": {"name": "Application Frame Host", "type": "background_system", "icon": "🪟"},
    "wlanext.exe": {"name": "Windows Wireless LAN Extension", "type": "background_system", "icon": "📡"},
    "whatsapp.exe": {"name": "WhatsApp", "type": "desktop_app", "icon": "💬"},
}


def explain_folder_path(path_str: str) -> str:
    """Translates raw filesystem directory paths into human-friendly folder names in plain English."""
    if not path_str:
        return ""
    p = path_str.replace("/", "\\")
    p_lower = p.lower()

    if "downloads" in p_lower:
        return "Downloads folder"
    if "desktop" in p_lower:
        return "Desktop"
    if "documents" in p_lower:
        return "Documents folder"
    if "program files" in p_lower:
        return "Program Files (Installed Software)"
    if "temp" in p_lower:
        return "Temporary Files folder"
    if "system32" in p_lower or "windows" in p_lower:
        return "Windows System folder"
    if "appdata" in p_lower:
        return "Application Data folder"
    if re.match(r"^[A-Za-z]:\\", p):
        drive = p[0].upper()
        return f"Local Drive ({drive}:)"
    return "Local Drive"


def resolve_friendly_app_name(raw_name: Optional[str]) -> Tuple[str, str, str]:
    """Returns (friendly_name, app_type, icon) for any executable or process name in plain English."""
    if not raw_name or str(raw_name).strip() in ("", "-", "None", "null"):
        return "System Application", "background_system", "⚙️"

    # Robust cross-platform extraction: handle Windows backslashes even when running on Linux (Render)
    raw_str = str(raw_name).strip()
    clean = raw_str.replace("/", "\\").split("\\")[-1].strip().lower()

    # Normalize to .exe extension for canonical dictionary lookup
    if not clean.endswith(".exe"):
        exe_key = clean + ".exe"
    else:
        exe_key = clean

    if exe_key in KNOWN_APPS:
        entry = KNOWN_APPS[exe_key]
        return entry["name"], entry["type"], entry["icon"]

    # Detect generic background system helpers so they never leak into Desktop Apps
    is_bg = (
        clean.endswith("host.exe")
        or clean.endswith("svc.exe")
        or clean.endswith("service.exe")
        or clean.endswith("daemon.exe")
        or clean.endswith("broker.exe")
        or clean.endswith("agent.exe")
        or clean in (
            "winlogon.exe", "dllhost.exe", "searchfilterhost.exe",
            "searchindexer.exe", "lsass.exe", "csrss.exe", "smss.exe", "services.exe",
        )
    )
    app_type = "background_system" if is_bg else "desktop_app"
    icon = "⚙️" if is_bg else "💻"
    base = exe_key[:-4].replace("-", " ").replace("_", " ").title()
    if not base or base.lower() == "application":
        base = "Background System Process" if is_bg else "Desktop Application"
    return base, app_type, icon


def get_friendly_event_summary(
    event_type: Optional[str] = None,
    raw_payload: Optional[Dict[str, Any]] = None,
    username: Optional[str] = None,
    hostname: Optional[str] = None,
    process_name: Optional[str] = None,
    category: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Produces non-technical, human-friendly presentation fields for any security event
    using plain-English application names, folder names, and lifecycle states.
    """
    kb = load_knowledge_base()
    raw = raw_payload or {}
    ev_type_str = str(event_type or "").lower()

    # Extract event ID
    ev_id = None
    if raw.get("EventID") or raw.get("event_id"):
        ev_id = str(raw.get("EventID") or raw.get("event_id")).strip()
    elif event_type:
        m = re.search(r"(?:windows(?:\.[a-z]+)?\.)(\d{3,5})", ev_type_str)
        if m:
            ev_id = m.group(1)
        else:
            m2 = re.search(r"(\d{4,5})", ev_type_str)
            if m2:
                ev_id = m2.group(1)

    raw_proc = raw.get("NewProcessName") or raw.get("ProcessName") or raw.get("path") or process_name
    friendly_app, app_type, app_icon = resolve_friendly_app_name(raw_proc)
    raw_path_full = raw.get("path") or raw.get("NewProcessName") or raw.get("ProcessName") or raw.get("ImagePath") or str(process_name or "")
    folder_desc = explain_folder_path(str(raw_path_full))
    folder_txt = f" in {folder_desc}" if folder_desc and folder_desc != "Windows System folder" else ""

    host_display = hostname or "Windows PC"
    user_txt = f" by {username}" if username and username.lower() not in ("unknown", "-", "none", "system") else ""
    action_val = str(raw.get("Action") or "").lower()

    # Default category & badge
    cat_name = "Desktop Applications" if app_type == "desktop_app" else "System Activity"
    badge_label = f"Event {ev_id}" if ev_id else "Event"

    # ── 1. Failed Logon (Wrong Password) ───────────────────────────────────
    if ev_id == "4625" or "4625" in ev_type_str or "failed" in ev_type_str:
        title = "Wrong Password Entered on Lock Screen"
        plain_desc = "A login attempt was halted because an incorrect password was entered on this laptop."
        cat_name = "Authentication & Security"
        badge_label = "Wrong Password"
        friendly_details = f"Wrong password entered on {host_display}{user_txt}"

    # ── 2. Successful Sign-In ──────────────────────────────────────────────
    elif ev_id == "4624" or "4624" in ev_type_str:
        title = "Successful User Sign-In"
        plain_desc = f"A user successfully signed into {host_display}."
        cat_name = "Authentication & Security"
        badge_label = "Sign-In Success"
        friendly_details = f"Successful sign-in on {host_display}{user_txt}"

    # ── 3. Workstation Unlocked ────────────────────────────────────────────
    elif ev_id == "4801" or "4801" in ev_type_str or "unlocked" in ev_type_str:
        title = "Laptop Screen Unlocked"
        plain_desc = f"{host_display} was unlocked with correct credentials."
        cat_name = "System & Security"
        badge_label = "Laptop Unlocked"
        friendly_details = f"Laptop was unlocked on {host_display}{user_txt}"

    # ── 4. Workstation Locked ──────────────────────────────────────────────
    elif ev_id == "4800" or "4800" in ev_type_str or ("locked" in ev_type_str and "unlocked" not in ev_type_str):
        title = "Laptop Screen Locked"
        plain_desc = f"{host_display} was locked securely."
        cat_name = "System & Security"
        badge_label = "Laptop Locked"
        friendly_details = f"Laptop was locked on {host_display}{user_txt}"

    # ── 5. App Closed ──────────────────────────────────────────────────────
    elif ev_id == "4689" or "closed" in ev_type_str or "closed" in action_val:
        if app_type == "desktop_app":
            title = f"{friendly_app} Closed"
            plain_desc = f"{friendly_app} was closed and stopped running."
            cat_name = "Desktop Applications"
            badge_label = "App Closed"
            friendly_details = f"{friendly_app} was closed on {host_display}{user_txt}"
        else:
            title = f"{friendly_app} Stopped"
            plain_desc = f"{friendly_app} background service stopped."
            cat_name = "Background Services"
            badge_label = "Background Service"
            friendly_details = f"{friendly_app} stopped on {host_display}"

    # ── 6. App Opened / Process Started ────────────────────────────────────
    elif ev_id == "4688" or "4688" in ev_type_str or "opened" in ev_type_str or "background" in ev_type_str:
        if app_type == "desktop_app":
            title = f"{friendly_app} Opened"
            plain_desc = f"{friendly_app} was opened on this laptop."
            cat_name = "Desktop Applications"
            badge_label = "App Opened"
            friendly_details = f"{friendly_app} was opened on {host_display}{user_txt}{folder_txt}"
        else:
            title = f"{friendly_app} Started"
            plain_desc = f"{friendly_app} started running in the background."
            cat_name = "Background Services"
            badge_label = "Background Service"
            friendly_details = f"{friendly_app} started running in background on {host_display}"

    # ── 7. Software Uninstalled ────────────────────────────────────────────
    elif ev_id == "11724" or "uninstalled" in ev_type_str:
        prod_name = raw.get("ProductName") or friendly_app
        title = f"Software Uninstalled ({prod_name})" if prod_name and prod_name != "Application" else "Software Uninstalled"
        plain_desc = f"Software package was uninstalled and removed from {host_display}."
        cat_name = "Software Management"
        badge_label = "Software Removed"
        friendly_details = f"Software ({prod_name}) was uninstalled from {host_display}"

    # ── 8. Software Installed ──────────────────────────────────────────────
    elif ev_id in ("11707", "7045") or ("installed" in ev_type_str and "uninstalled" not in ev_type_str) or "7045" in ev_type_str:
        svc_name = raw.get("ServiceName") or raw.get("ProductName") or friendly_app
        title = f"New Software Installed ({svc_name})" if svc_name and svc_name != "Application" else "New Software Installed"
        plain_desc = f"A new application or background service ({svc_name}) was installed on {host_display}."
        cat_name = "Software Management"
        badge_label = "Software Installed"
        friendly_details = f"Software ({svc_name}) was installed on {host_display}"

    # ── 9. Microsoft Defender Antivirus ────────────────────────────────────
    elif "defender" in ev_type_str:
        title = "Windows Security Defender"
        plain_desc = "Microsoft Defender Antivirus real-time protection is actively protecting this computer."
        cat_name = "System & Security"
        badge_label = "Antivirus Active"
        friendly_details = f"Microsoft Defender Antivirus protection active on {host_display}"

    # ── 10. Windows Firewall ───────────────────────────────────────────────
    elif "firewall" in ev_type_str:
        title = "Windows Security Firewall"
        plain_desc = "Windows Advanced Firewall is actively filtering inbound and outbound connections."
        cat_name = "System & Security"
        badge_label = "Firewall Active"
        friendly_details = f"Windows Firewall active on {host_display}"

    # ── 11. Fallback via Knowledge Base or Generic ─────────────────────────
    else:
        kb_def = kb.get(ev_id) if ev_id else None
        if kb_def:
            title = kb_def.get("headline") or kb_def.get("title") or f"Event {ev_id}"
            plain_desc = kb_def.get("plain_english") or f"Windows logged event {ev_id}."
            cat_name = kb_def.get("category") or (category or "System").capitalize()
            badge_label = f"Event {ev_id}"
        else:
            title = str(event_type or "System Activity").replace(".", " ").title()
            plain_desc = "Operating system activity logged."
            cat_name = (category or "System").capitalize()
            badge_label = "System Log"
        friendly_details = f"{title} on {host_display}{user_txt}"

    # Path sanitation: Ensure NO directory path or drive letters ever appear in title
    for suffix in (" Opened", " Closed", " Started", " Stopped"):
        if title.endswith(suffix):
            prefix_app = title[:-len(suffix)].replace("/", "\\").split("\\")[-1].strip()
            title = f"{prefix_app}{suffix}"
            break

    friendly_source = f"{host_display} • {cat_name}"

    return {
        "event_id": ev_id,
        "title": title,
        "plain_english": plain_desc,
        "category_label": cat_name,
        "process_display": friendly_app,
        "app_type": app_type,
        "app_icon": app_icon,
        "folder_desc": folder_desc,
        "friendly_source": friendly_source,
        "friendly_details": friendly_details,
        "badge_label": badge_label,
    }


def explain_security_event(
    db: Session,
    event: SecurityEvent,
) -> EventExplanationResponse:
    """
    Main engine entry point: produces a validated, comprehensive EventExplanationResponse
    using knowledge base definitions and real event attributes.
    """
    kb = load_knowledge_base()
    event_id_str = resolve_event_id(event)
    raw_base = event.raw_payload or {}
    raw_ed = raw_base.get("event_data") if isinstance(raw_base.get("event_data"), dict) else {}
    raw = {**raw_ed, **raw_base}
    device = db.get(SecuritySource, event.source_id) if event.source_id else None
    device_name = (
        (device.name if device else None)
        or event.hostname
        or raw.get("Computer")
        or raw.get("Hostname")
        or "Windows Device"
    )

    # ── 1. Resolve Definition ────────────────────────────────────────────────
    kb_def: Optional[Dict[str, Any]] = kb.get(event_id_str) if event_id_str else None

    if kb_def:
        definition_status = kb_def.get("definition_status", "verified")
        title = kb_def.get("headline") or kb_def.get("title") or kb_def.get("name") or f"Windows Event {event_id_str}"
        short_desc = kb_def.get("plain_english") or kb_def.get("description") or f"Windows logged event {event_id_str}."
        what_happened_text = kb_def.get("plain_english") or kb_def.get("what_happened") or short_desc
        why_it_matters_text = kb_def.get("why_it_matters") or "Windows routinely records diagnostic events."
        recommendations = list(kb_def.get("what_to_do") or kb_def.get("recommendations", []))
        normal_when_list = list(kb_def.get("normal_when", []))
        suspicious_when_list = list(kb_def.get("suspicious_when", []))
        category = kb_def.get("category") or (event.category.value if event.category else "Security")
    else:
        definition_status = "unknown_definition"
        title = f"Windows Event {event_id_str}" if event_id_str else "Generic Windows Activity"
        short_desc = (
            f"Windows logged event {event_id_str} on this computer. "
            "A verified explanation definition is not currently cataloged in the offline knowledge base."
            if event_id_str
            else "Windows recorded an activity on this device."
        )
        what_happened_text = (
            f"Windows generated an audit event with ID {event_id_str}. "
            "The system recorded this event as part of its ongoing operational and security telemetry."
            if event_id_str
            else "Windows recorded security telemetry from this computer."
        )
        why_it_matters_text = (
            "Windows regularly logs diagnostic and operational events during normal background activity. "
            "Without an enriched definition, this event is preserved for diagnostic and forensic integrity."
        )
        recommendations = [
            "No immediate action is required unless this coincides with other security alerts.",
            "Consult Windows system documentation if diagnosing a specific operational issue.",
        ]
        normal_when_list = []
        suspicious_when_list = []
        category = event.category.value if event.category else "System"

    # ── 2. Determine Severity, Assessment, Threat Status ────────────────────
    # Severity
    sev = str(event.severity.value if hasattr(event.severity, "value") else event.severity).lower()
    if sev not in ("informational", "info", "low", "medium", "high", "critical"):
        sev = "informational"
    if sev == "info":
        sev = "informational"

    # Behavioral Assessment (normal, unusual, suspicious, unknown)
    if event_id_str == "4624":
        assessment = "normal"
    elif event_id_str == "4625":
        assessment = "unusual" if sev in ("low", "informational") else "suspicious"
    elif event_id_str in ("4688", "7045", "7036"):
        assessment = "normal" if event.findings_count == 0 else "suspicious"
    elif definition_status == "unknown_definition":
        assessment = "unknown"
    else:
        assessment = "normal" if sev in ("informational", "low") else "unusual"

    # Threat Status (no_threat_established, under_investigation, confirmed_threat)
    if event.findings_count > 0:
        threat_status = "confirmed_threat"
    elif assessment == "suspicious":
        threat_status = "under_investigation"
    else:
        threat_status = "no_threat_established"

    # ── 3. Extract Entity Fields ─────────────────────────────────────────────
    # User / Account
    target_user = raw.get("TargetUserName") or raw.get("TargetUser")
    subject_user = raw.get("SubjectUserName") or raw.get("SubjectUser")
    raw_user = raw.get("UserName") or raw.get("Username") or raw.get("username") or raw.get("user") or event.username
    primary_account = target_user or raw_user or subject_user
    domain = raw.get("TargetDomainName") or raw.get("SubjectDomainName") or raw.get("Domain") or raw.get("domain")
    sid = raw.get("TargetUserSid") or raw.get("SubjectUserSid") or raw.get("UserSid") or raw.get("user_sid")

    account_type_desc = determine_account_type(primary_account)

    if subject_user and target_user and subject_user != target_user:
        who_expl = f"Initiated by caller '{subject_user}' acting on target account '{target_user}'."
    elif primary_account:
        acc_lower = primary_account.lower().strip()
        if acc_lower in ("system", "localsystem", "local system"):
            who_expl = "The Windows operating system itself (SYSTEM account) performed this action for routine internal maintenance."
        elif acc_lower in ("local service", "network service"):
            who_expl = f"Windows built-in service identity '{primary_account}' executed this background operation with limited system privileges."
        elif acc_lower.endswith("$"):
            who_expl = f"Computer machine account '{primary_account}' performed this operation automatically as part of domain or network synchronization."
        elif "admin" in acc_lower:
            who_expl = f"Privileged administrative account '{primary_account}' initiated or was targeted by this activity."
        else:
            who_expl = f"User account '{primary_account}' was involved in this event."
    else:
        who_expl = "No specific user account was recorded in this event record. It originated from kernel or hardware-level telemetry."

    # Location / Workstation / Process
    channel = raw.get("Channel") or raw.get("channel") or "Security"
    process_path = (
        raw.get("ProcessName")
        or raw.get("NewProcessName")
        or raw.get("ImagePath")
        or raw.get("Image")
        or raw.get("process_name")
        or event.process_name
    )
    source_workstation = raw.get("WorkstationName") or raw.get("Workstation") or raw.get("hostname")
    source_ip = raw.get("IpAddress") or raw.get("SourceNetworkAddress") or raw.get("source_ip") or event.source_ip
    if source_ip and source_ip not in ("-", "127.0.0.1", "::1", "localhost"):
        ip_display = source_ip
        where_expl = f"Activity targeted monitored computer '{device_name}' from remote source IP {source_ip} over the {channel} log channel."
    elif source_workstation and source_workstation != device_name:
        ip_display = None
        where_expl = f"Recorded on '{device_name}' requested remotely from workstation '{source_workstation}' via {channel} log."
    else:
        ip_display = None
        where_expl = f"Activity occurred locally on monitored computer '{device_name}' recorded in the Windows {channel} log channel."
    if process_path:
        where_expl += f" Executable program: {process_path}."

    # When
    ev_time = event.event_time
    if ev_time.tzinfo is None:
        ev_time = ev_time.replace(tzinfo=timezone.utc)
    ev_time_formatted = ev_time.strftime("%B %d, %Y at %I:%M:%S %p UTC")
    rel_time = format_relative_time(ev_time)

    # Dynamic plain-English synthesis for What Happened
    if event_id_str == "4624":
        l_desc = decode_logon_type(raw.get("LogonType")) or "a valid session"
        acc_txt = f"account '{primary_account}'" if primary_account else "an authorized user"
        what_happened_text = (
            f"A user or process successfully signed in as {acc_txt} via {l_desc}. "
            f"Windows verified the credentials and created an authorized logon session on this computer."
        )
    elif event_id_str == "4625":
        acc_txt = f"account '{primary_account}'" if primary_account else "an unrecorded account"
        st_desc = decode_status_code(raw.get("Status")) or decode_status_code(raw.get("SubStatus")) or "the credentials were invalid"
        what_happened_text = (
            f"Windows rejected an attempted sign-in for {acc_txt}. "
            f"The logon attempt failed because {st_desc}."
        )
    elif event_id_str == "4688":
        proc_txt = process_path or raw.get("NewProcessName") or "an executable process"
        acc_txt = f"account '{primary_account}'" if primary_account else "the operating system"
        what_happened_text = (
            f"A new application process ('{proc_txt}') was launched by {acc_txt}. "
            f"Windows recorded the program start and assigned it an execution ID."
        )
    elif event_id_str == "7045":
        svc_name = raw.get("ServiceName") or "a background service"
        what_happened_text = (
            f"A new Windows background service named '{svc_name}' was registered on this computer. "
            f"The Service Control Manager recorded the service registration."
        )
    elif kb_def and kb_def.get("what_happened"):
        what_happened_text = kb_def["what_happened"]

    # Dynamic contextual synthesis for Why It Matters
    if event.findings_count > 0:
        why_it_matters_text = (
            "This event triggered an active security detection rule. "
            "Investigation is recommended to verify whether the recorded activity was authorized."
        )
    elif event_id_str == "4624":
        why_it_matters_text = (
            "Successful logons happen continuously throughout standard computer usage. "
            "This is normal routine activity unless you do not recognize the user account or the logon occurred at an unexpected time."
        )
    elif event_id_str == "4625":
        why_it_matters_text = (
            "A single logon failure is frequently caused by a mistyped password. "
            "However, multiple failed attempts in close succession can indicate an unauthorized access or brute-force attempt."
        )
    elif event_id_str == "4688":
        why_it_matters_text = (
            "Applications launch continually as you use software on your computer. "
            "This is expected system behavior unless the executable program path is unfamiliar or located in a temporary download folder."
        )
    elif event_id_str == "7045":
        why_it_matters_text = (
            "Legitimate software frequently installs background services for updates and operation. "
            "However, malware tools also install services to establish persistent access. Verify that you recognize the newly added service."
        )
    elif kb_def and kb_def.get("why_it_matters"):
        why_it_matters_text = kb_def["why_it_matters"]
    else:
        why_it_matters_text = (
            "Windows generated this operational telemetry during regular system activity. "
            "There is no evidence of an attack or security threat associated with this record."
        )

    # Dynamic contextual recommendations for What Should I Do
    if event.findings_count > 0:
        recommendations = [
            "Review the associated security finding details and correlated threat indicators.",
            "Verify whether this activity was executed by an authorized administrator.",
        ]
    elif event_id_str == "4625":
        recommendations = [
            "Verify whether you or an authorized user mistyped your password around this time.",
            "If you do not recognize this sign-in attempt, verify that your account password is strong.",
        ]
    elif event_id_str in ("4624", "4688", "7036") or assessment == "normal":
        recommendations = [
            "No action is required if you recognize this activity.",
            "Continue regular monitoring with CyberGuard AI.",
        ]
    elif not recommendations:
        recommendations = [
            "No action is required if you recognize this activity.",
        ]

    # ── 4. Build Simple View ─────────────────────────────────────────────────
    simple_view = SimpleViewSchema(
        what_happened=what_happened_text,
        who=WhoInvolvedSchema(
            account_name=primary_account,
            account_type=account_type_desc,
            initiating_user=subject_user,
            target_user=target_user,
            domain=domain,
            user_sid=sid,
            explanation=who_expl,
        ),
        where=WhereHappenedSchema(
            monitored_device=device_name,
            source_workstation=source_workstation,
            source_ip=ip_display,
            channel=channel,
            process_path=process_path,
            explanation=where_expl,
        ),
        when=WhenHappenedSchema(
            timestamp=ev_time,
            timestamp_formatted=ev_time_formatted,
            relative_time=rel_time,
            timezone="UTC",
        ),
        why_it_matters=why_it_matters_text,
        what_should_i_do=recommendations,
    )

    # ── 5. Build Analyst View ────────────────────────────────────────────────
    # Technical properties (strictly hide missing/null fields)
    tech_props: Dict[str, Any] = {}
    if raw.get("Provider"):
        tech_props["Provider"] = raw.get("Provider")
    elif raw.get("ProviderName"):
        tech_props["Provider"] = raw.get("ProviderName")

    if event_id_str:
        tech_props["Event ID"] = event_id_str
    if raw.get("Version") is not None:
        tech_props["Version"] = raw.get("Version")
    if channel:
        tech_props["Channel"] = channel
    if device_name:
        tech_props["Computer"] = device_name
    if raw.get("RecordNumber") or raw.get("RecordId"):
        tech_props["Record ID"] = raw.get("RecordNumber") or raw.get("RecordId")
    tech_props["Timestamp (UTC)"] = ev_time.isoformat()

    if sid:
        tech_props["Account SID"] = sid
    if primary_account:
        tech_props["Account Name"] = primary_account
    if domain:
        tech_props["Domain Context"] = domain

    # Logon details
    logon_type_raw = raw.get("LogonType")
    if logon_type_raw is not None:
        tech_props["Logon Type"] = decode_logon_type(logon_type_raw)
    if raw.get("LogonProcessName"):
        tech_props["Logon Process"] = raw.get("LogonProcessName")
    if raw.get("AuthenticationPackageName"):
        tech_props["Auth Package"] = raw.get("AuthenticationPackageName")

    # Status / SubStatus
    status_raw = raw.get("Status")
    if status_raw:
        decoded_st = decode_status_code(status_raw)
        tech_props["Status"] = f"{status_raw} ({decoded_st})" if decoded_st else status_raw
    substatus_raw = raw.get("SubStatus")
    if substatus_raw:
        decoded_sub = decode_status_code(substatus_raw)
        tech_props["SubStatus"] = f"{substatus_raw} ({decoded_sub})" if decoded_sub else substatus_raw

    # Process details
    if raw.get("ProcessId") is not None:
        tech_props["Process ID"] = raw.get("ProcessId")
    if process_path:
        tech_props["Process Path"] = process_path
    if raw.get("CommandLine"):
        tech_props["Command Line"] = raw.get("CommandLine")
    if raw.get("ParentProcessName"):
        tech_props["Parent Process"] = raw.get("ParentProcessName")
    if raw.get("ServiceName"):
        tech_props["Service Name"] = raw.get("ServiceName")
    if raw.get("ServiceType"):
        tech_props["Service Type"] = raw.get("ServiceType")
    if raw.get("StartType"):
        tech_props["Start Type"] = raw.get("StartType")

    # Network
    if ip_display:
        tech_props["Source IP"] = ip_display
    if raw.get("IpPort") or raw.get("SourcePort"):
        tech_props["Source Port"] = raw.get("IpPort") or raw.get("SourcePort")

    # MITRE ATT&CK: Strictly do NOT assign based on Event ID alone!
    # Only display if detection engine has supporting evidence (findings > 0 or rule_id).
    mitre_data: Optional[MitreAttackSchema] = None
    has_detection_evidence = (event.findings_count > 0) or bool(raw.get("rule_id")) or bool(raw.get("finding_id"))

    if has_detection_evidence and event_id_str and event_id_str in _MITRE_MAPPINGS:
        m_info = _MITRE_MAPPINGS[event_id_str]
        rule_ref = raw.get("rule_id") or "DEFENSE-ENGINE"
        mitre_data = MitreAttackSchema(
            technique_id=m_info["technique_id"],
            technique_name=m_info["technique_name"],
            tactic=m_info["tactic"],
            url=m_info["url"],
            mapping_reason=f"Detection rule '{rule_ref}' matched anomalous activity for event {event_id_str}.",
            supporting_evidence=f"Correlated with {event.findings_count} active security finding(s) on device '{device_name}'.",
        )

    # Detection rule reference if findings exist
    detection_rule_id = None
    if event.findings_count > 0 and raw.get("rule_id"):
        detection_rule_id = str(raw.get("rule_id"))

    analyst_view = AnalystViewSchema(
        technical_properties=tech_props,
        mitre_attack=mitre_data,
        detection_rule=detection_rule_id,
        raw_payload=raw,
    )

    return EventExplanationResponse(
        event_id=event.id,
        device_id=event.source_id,
        device_name=device_name,
        original_event_id=event_id_str,
        title=title,
        short_description=short_desc,
        severity=sev,
        assessment=assessment,
        threat_status=threat_status,
        definition_status=definition_status,
        category=category,
        event_time=ev_time,
        event_time_formatted=ev_time_formatted,
        relative_time=rel_time,
        simple_view=simple_view,
        analyst_view=analyst_view,
    )
