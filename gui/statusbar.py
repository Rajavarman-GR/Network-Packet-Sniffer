"""StatusbarMixin: owns statusbar behavior.

Methods require the PacketSnifferApp host attributes initialized before callbacks
run. Widgets and polling callbacks belong to the Tk thread; worker entry points
exchange data only through bounded queues. Lifecycle cleanup is owned by the
application controller. Callback names remain compatible with the original UI.
"""

import tkinter as tk
from gui.presentation import EMPTY_STATES, dashboard_model, decoder_view_model, investigation_groups, operation_label
from utils.constants import (
    DARK_BG,
    HEADER_BG,
    PANEL_BG,
    TABLE_BG,
    PRIMARY,
    SUCCESS,
    ERROR,
    WARNING,
    WINDOW_WIDTH,
    WINDOW_HEIGHT,
)
from utils.theme import FONT_FAMILY, SIZES, apply_tk_theme, get_tokens


class StatusbarMixin:

    def create_statusbar(self):
        ai_state = "available" if self.threat_detector.is_available() else "unavailable"
        self.status = tk.Label(self.root, text=f"  Idle | AI: {ai_state}", anchor="w", bg=HEADER_BG, fg="white", font=(FONT_FAMILY, SIZES["font_body"]))
        self.status.pack(fill="x", side="bottom")

    def _set_operation_state(self, state, detail=None):
        text = operation_label(state, detail)
        same_state = getattr(self, "operation_state", None) == state
        self.operation_state = state
        if hasattr(self, "status"):
            self.status.config(text="  {}".format(text))
        if hasattr(self, "overview_state"):
            self.overview_state.config(text=text)
        if same_state:
            return
        if hasattr(self, "capture_state_badge"):
            tokens = get_tokens(self.config.get("theme", "dark"))
            colors = {"idle": tokens["muted"], "starting": tokens["info"], "capturing": tokens["success"], "loading": tokens["info"],
                      "analyzing": tokens["warning"], "completed": tokens["accent"], "error": tokens["danger"]}
            badge_text = tokens["background"] if self.config.get("theme", "dark") == "dark" else "#FFFFFF"
            self.capture_state_badge.config(text=state.upper(), bg=colors.get(state, tokens["muted"]), fg=badge_text)
        self._sync_capture_controls()
