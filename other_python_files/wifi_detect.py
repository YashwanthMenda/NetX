import subprocess
import re
import socket

def get_wifi_status():
    # Check Wi-Fi state first
    try:
        result = subprocess.run(
            ['netsh', 'wlan', 'show', 'interfaces'],
            capture_output=True,
            text=True,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
        )
        pattern = re.compile(r'State\s*:\s*(\S+)', re.IGNORECASE)
        match = pattern.search(result.stdout)
        if match and match.group(1).lower() == 'connected':
            return 'connected'
    except Exception:
        pass

    # Check general interface state (Ethernet / LAN / Wi-Fi)
    try:
        result_if = subprocess.run(
            ['netsh', 'interface', 'show', 'interface'],
            capture_output=True,
            text=True,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
        )
        for line in result_if.stdout.splitlines():
            if "Connected" in line:
                return 'connected'
    except Exception:
        pass

    # Fallback socket check
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.connect(("8.8.8.8", 53))
        s.close()
        return 'connected'
    except Exception:
        pass

    return 'disconnected'

def check_and_print_wifi_status():
    return get_wifi_status()