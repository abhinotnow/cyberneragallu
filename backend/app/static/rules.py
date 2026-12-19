"""Security knowledge used by the static engine (Owner: Developer 1).

Plain data so it can be reviewed by the team and judges. Weights are consumed by
app/risk.py; see docs/RISK_SCORING.md for the rationale.
"""
from __future__ import annotations

# permission -> (capability, severity, weight, plain-language description)
SENSITIVE_PERMISSIONS: dict[str, tuple[str, str, float, str]] = {
    "android.permission.SEND_SMS": ("sms", "high", 10, "Can send SMS messages, which may cost money or be used to spread spam."),
    "android.permission.RECEIVE_SMS": ("sms", "high", 8, "Can read incoming SMS messages, including one-time banking codes."),
    "android.permission.READ_SMS": ("sms", "high", 8, "Can read stored SMS messages, including one-time banking codes."),
    "android.permission.RECEIVE_MMS": ("sms", "medium", 4, "Can receive MMS messages."),
    "android.permission.RECEIVE_WAP_PUSH": ("sms", "medium", 4, "Can receive WAP push messages."),
    "android.permission.WRITE_SMS": ("sms", "medium", 5, "Can modify or delete SMS messages."),
    "android.permission.CALL_PHONE": ("calls", "medium", 6, "Can place phone calls without you dialling."),
    "android.permission.READ_CALL_LOG": ("calls", "high", 7, "Can read your call history."),
    "android.permission.WRITE_CALL_LOG": ("calls", "medium", 5, "Can modify your call history."),
    "android.permission.PROCESS_OUTGOING_CALLS": ("calls", "medium", 6, "Can see and redirect outgoing calls."),
    "android.permission.ANSWER_PHONE_CALLS": ("calls", "medium", 5, "Can answer phone calls."),
    "android.permission.READ_PHONE_STATE": ("device_identity", "low", 3, "Can read phone status and device identifiers."),
    "android.permission.READ_PHONE_NUMBERS": ("device_identity", "low", 3, "Can read the device's phone numbers."),
    "android.permission.READ_CONTACTS": ("contacts", "medium", 5, "Can read your contacts."),
    "android.permission.WRITE_CONTACTS": ("contacts", "medium", 4, "Can modify your contacts."),
    "android.permission.GET_ACCOUNTS": ("contacts", "low", 3, "Can list accounts registered on the device."),
    "android.permission.ACCESS_FINE_LOCATION": ("location", "medium", 5, "Can access your precise location."),
    "android.permission.ACCESS_COARSE_LOCATION": ("location", "low", 3, "Can access your approximate location."),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("location", "medium", 6, "Can access your location while the app is not in use."),
    "android.permission.CAMERA": ("camera_mic", "medium", 4, "Can use the camera."),
    "android.permission.RECORD_AUDIO": ("camera_mic", "medium", 5, "Can record audio with the microphone."),
    "android.permission.READ_EXTERNAL_STORAGE": ("storage", "low", 2, "Can read files in shared storage."),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("storage", "low", 2, "Can modify files in shared storage."),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("storage", "medium", 5, "Can access all files on shared storage."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("accessibility", "high", 12, "Can act as an accessibility service: read the screen and perform taps on your behalf."),
    "android.permission.SYSTEM_ALERT_WINDOW": ("overlay", "high", 8, "Can draw windows over other apps (used by fake login overlays)."),
    "android.permission.BIND_DEVICE_ADMIN": ("device_admin", "high", 10, "Can request device administrator rights (lock or wipe the device, block uninstall)."),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("install_packages", "medium", 6, "Can ask to install other apps."),
    "android.permission.INSTALL_PACKAGES": ("install_packages", "high", 8, "Requests system-level permission to install apps."),
    "android.permission.DELETE_PACKAGES": ("install_packages", "medium", 4, "Requests permission to uninstall apps."),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": ("notifications", "high", 8, "Can read all notifications, including message previews and codes."),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("persistence", "low", 2, "Starts automatically when the phone boots."),
    "android.permission.QUERY_ALL_PACKAGES": ("app_inventory", "low", 3, "Can see every app installed on the device."),
    "android.permission.PACKAGE_USAGE_STATS": ("app_inventory", "medium", 4, "Can see which apps you use and when."),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": ("device_identity", "medium", 4, "Requests privileged phone identifiers."),
    "android.permission.WRITE_SETTINGS": ("system", "low", 3, "Can modify system settings."),
    "android.permission.WRITE_SECURE_SETTINGS": ("system", "high", 8, "Requests permission to modify secure system settings."),
    "android.permission.DISABLE_KEYGUARD": ("system", "medium", 4, "Can disable the lock screen."),
    "android.permission.USE_FULL_SCREEN_INTENT": ("system", "low", 2, "Can show full-screen notifications."),
    "android.permission.FOREGROUND_SERVICE": ("background", "info", 0, "Can run a persistent foreground service."),
    "android.permission.WAKE_LOCK": ("background", "info", 0, "Can keep the device awake."),
    "android.permission.INTERNET": ("network", "info", 0, "Can access the internet."),
    "android.permission.BODY_SENSORS": ("sensors", "medium", 4, "Can read body sensor data."),
    "android.permission.ACTIVITY_RECOGNITION": ("sensors", "low", 2, "Can detect physical activity."),
    "android.permission.READ_CALENDAR": ("calendar", "low", 3, "Can read your calendar."),
    "android.permission.WRITE_CALENDAR": ("calendar", "low", 2, "Can modify your calendar."),
    "android.permission.BLUETOOTH_CONNECT": ("nearby", "low", 1, "Can connect to Bluetooth devices."),
    "android.permission.NEARBY_WIFI_DEVICES": ("nearby", "low", 1, "Can discover nearby Wi-Fi devices."),
}

# Risky permission combinations: (id, required-any groups, severity, weight, title, description)
PERMISSION_COMBINATIONS = [
    (
        "overlay_accessibility",
        [["android.permission.BIND_ACCESSIBILITY_SERVICE"], ["android.permission.SYSTEM_ALERT_WINDOW"]],
        "high", 12,
        "Screen overlay + accessibility control",
        "This combination lets an app draw fake screens over other apps and control the device. It is a pattern frequently seen in Android banking trojans.",
    ),
    (
        "sms_intercept_network",
        [["android.permission.RECEIVE_SMS", "android.permission.READ_SMS"], ["android.permission.INTERNET"]],
        "high", 8,
        "SMS reading + internet access",
        "The app can read SMS messages (including one-time passcodes) and also has internet access. Legitimate messaging apps need this; for other apps it can enable OTP theft.",
    ),
    (
        "notification_network",
        [["android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"], ["android.permission.INTERNET"]],
        "medium", 5,
        "Notification reading + internet access",
        "The app can read notification contents and also has internet access.",
    ),
    (
        "boot_persistence_sensitive",
        [["android.permission.RECEIVE_BOOT_COMPLETED"],
         ["android.permission.RECEIVE_SMS", "android.permission.READ_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE",
          "android.permission.BIND_DEVICE_ADMIN", "android.permission.RECORD_AUDIO"]],
        "medium", 3,
        "Starts at boot + sensitive capability",
        "The app starts automatically after reboot and also requests a sensitive capability.",
    ),
    (
        "dropper",
        [["android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INSTALL_PACKAGES"], ["android.permission.INTERNET"]],
        "medium", 4,
        "Can download and install other apps",
        "The app has internet access and can prompt to install other apps. App stores and updaters need this; other apps may use it to drop additional software.",
    ),
    (
        "spyware_surveillance",
        [["android.permission.RECORD_AUDIO", "android.permission.CAMERA"],
         ["android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION"],
         ["android.permission.READ_CONTACTS", "android.permission.READ_CALL_LOG", "android.permission.READ_SMS"]],
        "medium", 6,
        "Broad surveillance capability set",
        "The app requests microphone/camera, location and personal-data permissions together. Each can be legitimate, but together they allow broad surveillance.",
    ),
]

# Code indicators found in the DEX string table.
# id -> dict(classes=[...], methods=[...], strings=[...], match="all"|"any", capability, severity, weight, title, description)
# A rule matches when: any class present (if classes given) AND any method present (if methods given),
# OR any of `strings` present (substring match on strings).
CODE_INDICATORS: dict[str, dict] = {
    "sms_send_api": dict(
        classes=["Landroid/telephony/SmsManager;", "Landroid/telephony/gsm/SmsManager;"],
        methods=["sendTextMessage", "sendMultipartTextMessage", "sendDataMessage"],
        capability="sms", severity="high", weight=6,
        title="Code references SMS sending API",
        description="The app's code contains calls to Android's SMS sending API.",
    ),
    "sms_content_access": dict(
        strings=["content://sms", "content://mms-sms"],
        capability="sms", severity="medium", weight=5,
        title="Code references the SMS database",
        description="The app's code references the SMS content provider, which stores your text messages.",
    ),
    "call_log_access": dict(
        strings=["content://call_log"],
        capability="calls", severity="medium", weight=4,
        title="Code references the call log",
        description="The app's code references the call log content provider.",
    ),
    "dynamic_code_loading": dict(
        classes=["Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;"],
        capability="dynamic_code", severity="medium", weight=4,
        title="Dynamic code loading",
        description="The app can load additional code at runtime. This is used by plugin systems, but also lets malware hide its real behaviour from static analysis.",
    ),
    "runtime_exec": dict(
        classes=["Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;"],
        methods=["exec", "start"],
        capability="command_exec", severity="low", weight=1,
        title="Executes system commands",
        description="The app's code can execute shell commands.",
    ),
    "root_su": dict(
        strings=["/system/bin/su", "/system/xbin/su", "/sbin/su", "Superuser.apk", "eu.chainfire.supersu"],
        capability="root", severity="medium", weight=5,
        title="References root (su) binaries",
        description="The app references superuser binaries or root-management apps. Banking apps do this to detect rooted phones; malware does it to gain root access.",
    ),
    "accessibility_automation": dict(
        classes=["Landroid/accessibilityservice/AccessibilityService;"],
        methods=["performGlobalAction", "dispatchGesture", "performAction"],
        capability="accessibility", severity="high", weight=6,
        title="Accessibility automation code",
        description="The app's code can perform actions on screen through an accessibility service.",
    ),
    "device_admin_actions": dict(
        classes=["Landroid/app/admin/DevicePolicyManager;"],
        methods=["lockNow", "wipeData", "resetPassword"],
        capability="device_admin", severity="high", weight=6,
        title="Device administrator actions",
        description="The app's code can lock or wipe the device or reset its password via device-admin APIs.",
    ),
    "device_identifiers": dict(
        classes=["Landroid/telephony/TelephonyManager;"],
        methods=["getDeviceId", "getSubscriberId", "getSimSerialNumber", "getLine1Number", "getImei"],
        capability="device_identity", severity="low", weight=2,
        title="Reads device/SIM identifiers",
        description="The app's code reads hardware or SIM identifiers such as IMEI or phone number.",
    ),
    "screen_capture": dict(
        classes=["Landroid/media/projection/MediaProjection;", "Landroid/media/projection/MediaProjectionManager;"],
        capability="screen_capture", severity="medium", weight=4,
        title="Screen capture capability",
        description="The app's code can capture the screen (with user consent).",
    ),
    "audio_recording": dict(
        classes=["Landroid/media/MediaRecorder;", "Landroid/media/AudioRecord;"],
        methods=["setAudioSource", "startRecording"],
        capability="camera_mic", severity="low", weight=2,
        title="Audio recording code",
        description="The app's code can record audio.",
    ),
    "hide_app_icon": dict(
        classes=["Landroid/content/pm/PackageManager;"],
        methods=["setComponentEnabledSetting"],
        capability="stealth", severity="low", weight=1,
        title="Can enable/disable its own components",
        description="The app can enable or disable its own components, which is sometimes used to hide the launcher icon.",
    ),
    "apk_install_intent": dict(
        strings=["application/vnd.android.package-archive"],
        capability="install_packages", severity="low", weight=3,
        title="Can open APK installer",
        description="The app's code references the APK installer content type, so it can hand downloaded apps to the installer.",
    ),
    "clipboard_read": dict(
        classes=["Landroid/content/ClipboardManager;"],
        methods=["getPrimaryClip"],
        capability="clipboard", severity="low", weight=1,
        title="Reads the clipboard",
        description="The app's code can read clipboard contents (sometimes abused to steal copied passwords or crypto addresses).",
    ),
}

# Suspicious network endpoints often used for command-and-control or exfiltration.
SUSPICIOUS_ENDPOINTS = {
    "api.telegram.org": ("Telegram Bot API", 6, "Telegram bot endpoints are frequently used by Android malware to send stolen data."),
    "discord.com/api/webhooks": ("Discord webhook", 6, "Discord webhooks are sometimes used to exfiltrate data."),
    "discordapp.com/api/webhooks": ("Discord webhook", 6, "Discord webhooks are sometimes used to exfiltrate data."),
    "pastebin.com/raw": ("Pastebin raw paste", 4, "Raw pastes are sometimes used to fetch configuration or commands."),
    "ngrok.io": ("ngrok tunnel", 5, "ngrok tunnels expose temporary servers and are seen in malware infrastructure."),
    "ngrok-free.app": ("ngrok tunnel", 5, "ngrok tunnels expose temporary servers and are seen in malware infrastructure."),
    "duckdns.org": ("Dynamic DNS", 4, "Dynamic DNS domains are popular for command-and-control servers."),
    "no-ip.": ("Dynamic DNS", 4, "Dynamic DNS domains are popular for command-and-control servers."),
    "000webhostapp.com": ("Free web hosting", 3, "Free hosting is often used for phishing and malware panels."),
}

# Known commercial packers/protectors (native libraries). Presence = heavy obfuscation.
PACKER_LIBRARIES = {
    "libjiagu": "Qihoo 360 Jiagu",
    "libsecexe": "Bangcle",
    "libsecmain": "Bangcle",
    "libdexhelper": "SecNeo/DexHelper",
    "libprotectclass": "Ijiami",
    "libexec.so": "Ijiami/Bangcle",
    "libshella": "Tencent Legu",
    "libshellx": "Tencent Legu",
    "libtup": "Tencent",
    "libmobisec": "Alibaba",
    "libnqshield": "NQ Shield",
    "libapkprotect": "APKProtect",
    "libbaiduprotect": "Baidu",
}

# URL hosts that are almost always noise (XML schemas, licences, docs).
URL_NOISE_HOSTS = (
    "schemas.android.com", "www.w3.org", "w3.org", "www.apache.org", "apache.org", "xmlpull.org",
    "ns.adobe.com", "purl.org", "xml.org", "www.example.com", "example.com", "json-schema.org",
    "javax.xml", "xml.apache.org", "www.slf4j.org", "github.com/square", "www.gnu.org", "opensource.org",
    "developer.android.com", "schemas.xmlsoap.org", "localhost",
)
