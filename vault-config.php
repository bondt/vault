<?php
/*
 * VAULT settings.
 *
 * This file can't be opened from the web: it shows nothing when called directly,
 * and the .htaccess that index.php writes blocks it as well.
 *
 * Every time a limit is hit, a line is written to .ht_vault.log (next to index.php).
 * Set a "_max" value to 0 to switch that limit off. Times are in seconds unless noted.
 */
if (!defined('VAULT')) { http_response_code(404); exit; }

return [
    // --- Guessing keys (brute force) ---
    // Wrong keys on "Open vault", and taken keys on "Set your own key", count as failed attempts.
    'open_fail_max'        => 10,      // failed attempts allowed per IP ...
    'open_fail_window'     => 900,     // ... within 15 minutes
    'open_lockout'         => 900,     // then that IP can't open vaults for 15 minutes
    'global_fail_max'      => 300,     // failed attempts from all IPs together ...
    'global_fail_window'   => 3600,    // ... within 1 hour
    'global_pause'         => 600,     // then opening is paused for everyone for 10 minutes
    'fail_delay_ms'        => 800,     // delay added to every failed attempt (milliseconds)

    // --- Writing ---
    'save_max'             => 60,      // saves and key changes per IP ...
    'save_window'          => 3600,    // ... per hour (blocked for the rest of that hour)
    'create_max'           => 20,      // new vaults per IP ...
    'create_window'        => 86400,   // ... per day

    // --- Sizes (these can't be switched off) ---
    'min_key_length'       => 3,       // characters
    'max_key_length'       => 200,     // characters
    'max_text_bytes'       => 100000,  // ~100 KB per vault

    // --- Storage ---
    'max_vaults'           => 10000,   // total vaults; new ones are refused after that
    'max_db_mb'            => 2000,    // database size in MB (files live in it too); new vaults, bigger saves and uploads are refused after that
    'vault_ttl_days'       => 0,       // delete vaults not opened or saved for this many days (0 = keep forever)

    // --- Files ---
    'max_files'            => 50,      // uploads per vault, counted as they happen: deleting a file doesn't give one back (0 = uploads off)
    'max_files_mb'         => 15,      // total size of all files in one vault (MB)
    'files_refresh_seconds' => 10,     // an open page checks this often for files added or deleted on other devices (0 = off, at least 5)

    // --- Traffic (hosting bandwidth) ---
    // Uploads + downloads are counted per vault and logged. When a vault reaches the limit,
    // its file uploads and downloads are locked; after the lock, counting starts over.
    'traffic_max_mb'       => 250,     // MB per vault (0 = off)
    'traffic_lock_hours'   => 24,

    // --- Session & log ---
    'session_idle_minutes' => 30,      // lock the page after this much inactivity (0 = off)
    'log_max_kb'           => 1024,    // at this size the log moves to .ht_vault.log.1 and starts fresh

    // --- Header image ---
    // Shown at the right of the header, as tall as the title and tagline together.
    // '' = the built-in vault icon, 'none' = no image, or a path to your own image on this site,
    // relative to index.php (e.g. 'logo.svg' or 'img/logo.png'). Images from other sites are blocked.
    'header_image'         => '',
    'header_image_alt'     => '',      // describe your image, e.g. your business name (the built-in icon needs none)

    // --- Footer stats ---
    'stats_vault_offset'   => 0,       // added to the vault count shown in the footer; never shown on its own
];
