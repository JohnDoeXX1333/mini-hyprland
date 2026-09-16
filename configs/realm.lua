-- Nested compositor config for a Mini Hyprland realm (Hyprland 0.55.2).
--
-- The supervisor copies this file verbatim into the realm's private runtime
-- directory. It must stay declarative: no exec, no event hooks, no binds, no
-- plugins and no Lua standard library access (os, io, require, load...).
-- The supervisor rejects the file if any of those tokens appear.

hl.config({
    xwayland = {
        enabled = false,
    },
    ecosystem = {
        enforce_permissions = true,
        no_update_news = true,
        no_donation_nag = true,
    },
    misc = {
        disable_autoreload = true,
        disable_hyprland_guiutils_check = true,
        disable_hyprland_logo = true,
        disable_splash_rendering = true,
        disable_watchdog_warning = true,
        enable_anr_dialog = false,
    },
})

hl.permission(".*", "plugin", "deny")
hl.permission(".*", "screencopy", "deny")
hl.permission(".*", "cursorpos", "deny")
