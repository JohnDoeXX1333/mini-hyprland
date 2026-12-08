-- Nested compositor config for a Mini Hyprland realm (Hyprland 0.57.2).
--
-- The supervisor copies this file verbatim into the realm's private runtime
-- directory. It must stay declarative: no exec, no event hooks, no binds, no
-- plugins and no Lua standard library access (os, io, require, load...).
-- The supervisor rejects the file if any of those tokens appear.
--
-- Security isolation note:
-- Sandboxed agent applications connect ONLY through the wp_security_context_v1
-- filtered Wayland socket, which completely hides screencopy, virtual input,
-- layer-shell, and security-context globals (verified on every realm start).
-- `ecosystem.enforce_permissions` is kept false because the compositor runs
-- under --unshare-pid, where external supervisor clients appear as PID 0; in
-- Hyprland 0.57.2, `CDynamicPermissionManager::askForPermission` segfaults on
-- PID 0 during trusted supervisor screencopy.

hl.config({
    xwayland = {
        enabled = false,
    },
    general = {
        gaps_in = 0,
        gaps_out = 0,
        border_size = 1,
        layout = "dwindle",
    },
    decoration = {
        rounding = 0,
        blur = {
            enabled = false,
        },
        shadow = {
            enabled = false,
        },
    },
    animations = {
        enabled = false,
    },
    ecosystem = {
        enforce_permissions = false,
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
        force_default_wallpaper = 0,
        background_color = 0x111111,
    },
})

hl.monitor({
    output = "MINI-1",
    mode = "1920x1080@60",
    position = "0x0",
    scale = "1",
})
