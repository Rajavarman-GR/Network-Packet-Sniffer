"""Friendly diagnostics for capture startup and worker failures."""


def describe_capture_error(exc, interface=""):
    detail = f"{type(exc).__name__}: {exc}"
    lower = str(exc).lower()
    if isinstance(exc, TimeoutError):
        title = "Capture startup timed out"
        action = "Stop the attempt, check the capture driver and interface, then retry."
    elif isinstance(exc, PermissionError) or "access denied" in lower or "permission denied" in lower:
        title = "Capture permission denied"
        action = "Allow packet capture for this account or run with the required operating-system privileges."
    elif "npcap" in lower or "wpcap" in lower or "libpcap" in lower:
        title = "Capture driver unavailable"
        action = "Install or repair the packet capture driver, then restart the application."
    elif "filter" in lower or "syntax error" in lower:
        title = "Capture filter rejected"
        action = "Choose a supported capture filter and retry."
    elif "interface" in lower or "device" in lower or "adapter" in lower:
        title = "Capture interface unavailable"
        action = "Select a connected interface from the toolbar and retry."
    else:
        title = "Capture worker failed"
        action = "Check the interface and driver, then retry. Technical details are available below."
    return {"title": title, "summary": f"Could not capture on {interface or 'the selected interface'}.",
            "action": action, "detail": detail}
