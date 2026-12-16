<?php
/* VAULT — single-file secret text drop. PHP 8 + SQLite.
 *
 * Files next to this one (all blocked from the web):
 *   vault-config.php   your limits — edit this one
 *   .ht_vault.sqlite   the encrypted vaults
 *   .ht_vault.secret   server key, created on first run. Back it up together with the database:
 *                      without it, vaults saved by this version can't be decrypted.
 *   .ht_vault.log      one line for every limit that was hit
 *   .ht_vault_sessions/ PHP sessions of this page. Secrets in them are sealed with a key that only
 *                      the visitor's browser holds (cookie vault_k), so these files alone reveal nothing.
 */
declare(strict_types=1);
ini_set('display_errors', '0');
set_exception_handler(function (Throwable $e): void {
    error_log('VAULT: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    if (!headers_sent()) { http_response_code(500); header('Content-Type: text/plain; charset=utf-8'); }
    echo 'Something went wrong. Please try again in a moment.';
});

const DB_FILE     = __DIR__ . '/.ht_vault.sqlite';
const SECRET_FILE = __DIR__ . '/.ht_vault.secret';
const LOG_FILE    = __DIR__ . '/.ht_vault.log';
const CONFIG_FILE = __DIR__ . '/vault-config.php';
const SESS_DIR    = __DIR__ . '/.ht_vault_sessions';
const VAULT       = true;   // tells vault-config.php it is being loaded by this page

// --- Settings: defaults, overridden by vault-config.php ---
$C = [
    'open_fail_max' => 10, 'open_fail_window' => 900, 'open_lockout' => 900,
    'global_fail_max' => 300, 'global_fail_window' => 3600, 'global_pause' => 600,
    'fail_delay_ms' => 800,
    'save_max' => 60, 'save_window' => 3600,
    'create_max' => 20, 'create_window' => 86400,
    'min_key_length' => 3, 'max_key_length' => 200, 'max_text_bytes' => 100000,
    'max_vaults' => 10000, 'max_db_mb' => 2000, 'vault_ttl_days' => 0,
    'max_files' => 50, 'max_files_mb' => 15, 'files_refresh_seconds' => 10, 'traffic_max_mb' => 250, 'traffic_lock_hours' => 24,
    'session_idle_minutes' => 30, 'log_max_kb' => 1024, 'stats_vault_offset' => 0,
];
$T = ['header_image' => '', 'header_image_alt' => ''];   // text settings
$defaults = $C;
if (is_file(CONFIG_FILE)) {
    $user = require CONFIG_FILE;
    if (is_array($user)) {
        foreach (array_intersect_key($user, $C) as $k => $v) $C[$k] = max(0, (int)$v);
        foreach (array_intersect_key($user, $T) as $k => $v) if (is_scalar($v)) $T[$k] = trim((string)$v);
    }
}
foreach (['max_key_length', 'max_text_bytes', 'log_max_kb', 'max_files_mb', 'traffic_lock_hours'] as $k) $C[$k] = $C[$k] ?: $defaults[$k];   // these can't be switched off
$C['min_key_length'] = max(1, min($C['min_key_length'], $C['max_key_length']));
if ($C['files_refresh_seconds']) $C['files_refresh_seconds'] = max(5, $C['files_refresh_seconds']);
function C(string $k): int { return $GLOBALS['C'][$k]; }
function T(string $k): string { return $GLOBALS['T'][$k]; }

// --- Keep database, secret, log and config out of reach of the web (Apache) ---
$ht = __DIR__ . '/.htaccess';
$htCur = is_file($ht) ? (string)file_get_contents($ht) : '';
if (!str_contains($htCur, '# BEGIN vault v3')) {
    $htCur = str_replace("<FilesMatch \"\\.(sqlite|sqlite3|db)$|^\\.ht\">\n  Require all denied\n</FilesMatch>\n", '', $htCur);   // rule written by v1
    $htCur = (string)preg_replace('/# BEGIN vault.*?# END vault\R?/s', '', $htCur);
    $block = "# BEGIN vault v3 (written by index.php)\n<FilesMatch \"^\\.ht|^\\.user\\.ini$|^vault-config\\.php$|\\.(sqlite|sqlite3|db|log|secret|bak)$\">\n  Require all denied\n</FilesMatch>\n# END vault\n";
    @file_put_contents($ht, ltrim(rtrim($htCur) . "\n\n" . $block), LOCK_EX);
}

// --- Request basics & security headers ---
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if (!in_array($method, ['GET', 'HEAD', 'POST'], true)) { http_response_code(405); header('Allow: GET, POST'); exit; }
$https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; script-src 'unsafe-inline'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cross-Origin-Opener-Policy: same-origin');
header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
header('Cache-Control: no-store, max-age=0');   // never cache pages that show secrets
header('Pragma: no-cache');
if ($https) header('Strict-Transport-Security: max-age=31536000');

// --- Database ---
$db = new PDO('sqlite:' . DB_FILE, null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
@chmod(DB_FILE, 0600);
$db->exec('PRAGMA busy_timeout = 5000');
$db->exec('PRAGMA secure_delete = ON');   // burned vaults are overwritten on disk, not just unlinked
$db->exec('CREATE TABLE IF NOT EXISTS vault (id TEXT PRIMARY KEY, iv TEXT, tag TEXT, data TEXT, updated INTEGER)');
$cols = array_column($db->query('PRAGMA table_info(vault)')->fetchAll(PDO::FETCH_ASSOC), 'name');
foreach (['uploads', 'up', 'down', 'up_all', 'down_all', 'bw_until'] as $col) {   // per-vault counters (added in v4)
    if (!in_array($col, $cols, true)) $db->exec("ALTER TABLE vault ADD COLUMN $col INTEGER NOT NULL DEFAULT 0");
}
$db->exec('CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, vault TEXT NOT NULL, name TEXT NOT NULL, size INTEGER NOT NULL, iv TEXT NOT NULL, tag TEXT NOT NULL, data BLOB, created INTEGER NOT NULL)');
$db->exec('CREATE INDEX IF NOT EXISTS files_vault ON files (vault)');
$db->exec('CREATE TABLE IF NOT EXISTS hits (k TEXT NOT NULL, ts INTEGER NOT NULL)');
$db->exec('CREATE INDEX IF NOT EXISTS hits_k ON hits (k, ts)');
$db->exec('CREATE TABLE IF NOT EXISTS locks (k TEXT PRIMARY KEY, until INTEGER NOT NULL)');

// --- Server secret: mixed into every vault id and key, so a leaked database alone is useless ---
function load_secret(): string {
    if (!is_file(SECRET_FILE)) {
        $h = @fopen(SECRET_FILE, 'x');
        if ($h !== false) {
            flock($h, LOCK_EX); fwrite($h, bin2hex(random_bytes(32))); fflush($h); flock($h, LOCK_UN); fclose($h);
            @chmod(SECRET_FILE, 0600);
        } elseif (!is_file(SECRET_FILE)) {
            throw new RuntimeException('Cannot create ' . SECRET_FILE);
        }
    }
    $h = fopen(SECRET_FILE, 'r'); flock($h, LOCK_SH); $s = trim((string)stream_get_contents($h)); flock($h, LOCK_UN); fclose($h);
    if (!preg_match('/^[a-f0-9]{64}$/', $s)) throw new RuntimeException('Secret file is damaged: ' . SECRET_FILE);
    return hex2bin($s);
}
define('PEPPER', load_secret());

// --- Vault crypto. Vaults from v1 (no server secret) are upgraded the first time they're opened. ---
function row_id(string $k): string  { return hash_hmac('sha256', 'id|' . $k, PEPPER); }
function enc_key(string $k): string { return hash_pbkdf2('sha256', $k, PEPPER . '|enc', 100000, 32, true); }
function old_id(string $k): string  { return hash('sha256', 'id|' . $k); }
function old_key(string $k): string { return hash_pbkdf2('sha256', $k, 'vault-key', 50000, 32, true); }
function seal(string $key, string $txt): array {
    $iv = random_bytes(12);
    $data = openssl_encrypt($txt, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return [base64_encode($iv), base64_encode($tag), base64_encode($data)];
}
function unseal(string $key, array $r): ?string {
    $t = openssl_decrypt(base64_decode($r['data']), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, base64_decode($r['iv']), base64_decode($r['tag']));
    return $t === false ? null : $t;
}
function row(PDO $db, string $id): ?array {
    $s = $db->prepare('SELECT * FROM vault WHERE id = ?'); $s->execute([$id]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
}
function exists(PDO $db, string $k): bool { return row($db, row_id($k)) !== null || row($db, old_id($k)) !== null; }
function load(PDO $db, string $k): ?string {
    if ($r = row($db, row_id($k))) {
        $t = unseal(key_for($k), $r);
        if ($t !== null) $db->prepare('UPDATE vault SET updated = ? WHERE id = ?')->execute([time(), row_id($k)]);
        return $t;
    }
    if ($r = row($db, old_id($k))) {
        $t = unseal(old_key($k), $r);
        if ($t !== null) store($db, $k, $t);   // re-encrypt with the server secret
        return $t;
    }
    return null;
}
/** Derived key for a vault key; cached for the session's own vault so pages don't pay for PBKDF2 each time. */
function key_for(string $k): string {
    static $memo = [];
    $rid = row_id($k);
    if (isset($memo[$rid])) return $memo[$rid];
    global $V;
    if (($V['ek'][0] ?? '') === $rid) return $memo[$rid] = $V['ek'][1];
    $key = enc_key($k);
    if ($k === ($V['pw'] ?? null)) $V['ek'] = [$rid, $key];
    return $memo[$rid] = $key;
}
function store(PDO $db, string $k, string $txt): void {
    [$iv, $tag, $data] = seal(key_for($k), $txt);
    $u = $db->prepare('UPDATE vault SET iv = ?, tag = ?, data = ?, updated = ? WHERE id = ?');   // keeps the counters
    $u->execute([$iv, $tag, $data, time(), row_id($k)]);
    if (!$u->rowCount()) $db->prepare('INSERT INTO vault (id, iv, tag, data, updated) VALUES (?,?,?,?,?)')->execute([row_id($k), $iv, $tag, $data, time()]);
    $db->prepare('DELETE FROM vault WHERE id = ?')->execute([old_id($k)]);
}
function destroy(PDO $db, string $k): void {
    $db->prepare('DELETE FROM files WHERE vault = ?')->execute([row_id($k)]);
    $db->prepare('DELETE FROM vault WHERE id IN (?, ?)')->execute([row_id($k), old_id($k)]);
}
/** Moves text, files and counters from one key to another; the old key stops working. */
function move_vault(PDO $db, string $from, string $to, string $txt): void {
    $db->beginTransaction();
    store($db, $to, $txt);
    if ($old = row($db, row_id($from))) {
        $db->prepare('UPDATE vault SET uploads = ?, up = ?, down = ?, up_all = ?, down_all = ?, bw_until = ? WHERE id = ?')
           ->execute([$old['uploads'], $old['up'], $old['down'], $old['up_all'], $old['down_all'], $old['bw_until'], row_id($to)]);
        $ids = $db->prepare('SELECT id FROM files WHERE vault = ? ORDER BY created, rowid'); $ids->execute([row_id($from)]);
        foreach ($ids->fetchAll(PDO::FETCH_COLUMN) as $fid) {   // one file at a time keeps memory low
            $file = file_row($db, $fid);
            $name = unseal_str(key_for($from), $file['name']);
            $body = file_body(key_for($from), $file);
            if ($name === null || $body === null) continue;
            put_file($db, $fid, row_id($to), key_for($to), $name, $body, (int)$file['created']);
        }
    }
    destroy($db, $from);
    $db->commit();
}

// --- Files: encrypted with the vault's key, names too ---
function seal_str(string $key, string $s): string { return implode('.', seal($key, $s)); }
function unseal_str(string $key, string $packed): ?string {
    $p = explode('.', $packed);
    return count($p) === 3 ? unseal($key, ['iv' => $p[0], 'tag' => $p[1], 'data' => $p[2]]) : null;
}
function file_row(PDO $db, string $id): ?array {
    $s = $db->prepare('SELECT * FROM files WHERE id = ?'); $s->execute([$id]);
    $r = $s->fetch(PDO::FETCH_ASSOC) ?: null;
    if ($r && is_resource($r['data'])) $r['data'] = stream_get_contents($r['data']);
    return $r;
}
function file_body(string $key, array $r): ?string {
    $t = openssl_decrypt((string)$r['data'], 'aes-256-gcm', $key, OPENSSL_RAW_DATA, base64_decode($r['iv']), base64_decode($r['tag']));
    return $t === false ? null : $t;
}
function put_file(PDO $db, string $id, string $vault, string $key, string $name, string $body, int $created): void {
    $iv = random_bytes(12);
    $data = openssl_encrypt($body, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    $s = $db->prepare('INSERT OR REPLACE INTO files (id, vault, name, size, iv, tag, data, created) VALUES (?,?,?,?,?,?,?,?)');
    $s->bindValue(1, $id); $s->bindValue(2, $vault); $s->bindValue(3, seal_str($key, $name)); $s->bindValue(4, strlen($body), PDO::PARAM_INT);
    $s->bindValue(5, base64_encode($iv)); $s->bindValue(6, base64_encode($tag)); $s->bindValue(7, $data, PDO::PARAM_LOB); $s->bindValue(8, $created, PDO::PARAM_INT);
    $s->execute();
}
function list_files(PDO $db, string $k): array {
    $s = $db->prepare('SELECT id, name, size, created FROM files WHERE vault = ? ORDER BY created, rowid'); $s->execute([row_id($k)]);
    $out = [];
    foreach ($s->fetchAll(PDO::FETCH_ASSOC) as $r) $out[] = ['id' => $r['id'], 'name' => unseal_str(key_for($k), $r['name']) ?? '(unreadable)', 'size' => (int)$r['size']];
    return $out;
}
function files_bytes(PDO $db, string $k): int {
    $s = $db->prepare('SELECT COALESCE(SUM(size), 0) FROM files WHERE vault = ?'); $s->execute([row_id($k)]);
    return (int)$s->fetchColumn();
}
function clean_name(string $n): string {
    $n = str_replace('\\', '/', $n);
    $n = substr($n, (int)strrpos('/' . $n, '/'));                       // no paths, ever
    if (!mb_check_encoding($n, 'UTF-8')) $n = mb_convert_encoding($n, 'UTF-8', 'ISO-8859-1');
    $n = trim((string)preg_replace('/[\x00-\x1F\x7F]/u', '_', $n));
    $n = mb_substr($n, 0, 180);
    return $n === '' || $n === '.' || $n === '..' ? 'file' : $n;
}

// --- Traffic per vault: uploads + downloads; files lock for a while when the limit is reached ---
function traffic_block(?array $v): string {
    if ($v && (int)$v['bw_until'] > time()) {
        return 'This vault has used its ' . C('traffic_max_mb') . ' MB of file traffic. Uploads and downloads are paused for ' . human((int)$v['bw_until'] - time()) . '.';
    }
    return '';
}
function traffic(PDO $db, string $vid, string $dir, int $bytes, string $what): void {
    $col = $dir === 'up' ? 'up' : 'down';
    // A lock that has run out starts a fresh period
    $db->prepare('UPDATE vault SET up = 0, down = 0, bw_until = 0 WHERE id = ? AND bw_until > 0 AND bw_until <= ?')->execute([$vid, time()]);
    $db->prepare("UPDATE vault SET $col = $col + ?, {$col}_all = {$col}_all + ? WHERE id = ?")->execute([$bytes, $bytes, $vid]);
    $r = row($db, $vid);
    $short = substr($vid, 0, 8);
    vlog('INFO', sprintf('traffic: vault %s %s %s (%s) - this period up %s, down %s; all time up %s, down %s',
        $short, $dir === 'up' ? 'uploaded' : 'downloaded', size_h($bytes), $what, size_h((int)$r['up']), size_h((int)$r['down']), size_h((int)$r['up_all']), size_h((int)$r['down_all'])));
    if (C('traffic_max_mb') && (int)$r['up'] + (int)$r['down'] >= C('traffic_max_mb') * 1048576) {
        $db->prepare('UPDATE vault SET bw_until = ? WHERE id = ?')->execute([time() + C('traffic_lock_hours') * 3600, $vid]);
        vlog('LIMIT', sprintf('traffic_max_mb: vault %s reached %s of file traffic (limit %d MB), uploads and downloads locked for %d hours',
            $short, size_h((int)$r['up'] + (int)$r['down']), C('traffic_max_mb'), C('traffic_lock_hours')));
    }
}
function size_h(int $b): string {
    foreach (['bytes', 'KB', 'MB', 'GB'] as $i => $u) { if ($b < 1024 ** ($i + 1) || $u === 'GB') return $i ? number_format($b / 1024 ** $i, 1) . " $u" : number_format($b) . ($b === 1 ? ' byte' : ' bytes'); }
    return '';
}

// --- Limits & log ---
function client_ip(): string {
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $bin = @inet_pton($ip);
    if ($bin === false) return $ip;
    if (strlen($bin) === 16) {
        if (str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) return inet_ntop(substr($bin, 12));   // IPv4-mapped
        return inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';   // one IPv6 user usually owns a whole /64
    }
    return $ip;
}
function blocked(PDO $db, string $k): int {
    $s = $db->prepare('SELECT until FROM locks WHERE k = ?'); $s->execute([$k]);
    return max(0, (int)$s->fetchColumn() - time());
}
function lock(PDO $db, string $k, int $secs): void {
    $db->prepare('INSERT OR REPLACE INTO locks (k, until) VALUES (?, ?)')->execute([$k, time() + $secs]);
}
/** Counts one event. When $max is reached within $window: block $k for $block seconds and log it. */
function count_hit(PDO $db, string $k, int $max, int $window, int $block, string $why): void {
    if ($max <= 0) return;   // 0 = limit off
    $db->prepare('INSERT INTO hits (k, ts) VALUES (?, ?)')->execute([$k, time()]);
    $s = $db->prepare('SELECT COUNT(*) FROM hits WHERE k = ? AND ts > ?'); $s->execute([$k, time() - $window]);
    if ((int)$s->fetchColumn() < $max) return;
    $db->prepare('DELETE FROM hits WHERE k = ?')->execute([$k]);
    if ($block > 0) lock($db, $k, $block);
    vlog('LIMIT', $why);
}
/** Appends a line to .ht_vault.log. With $throttle, the same line is written at most once per $every seconds. */
function vlog(string $type, string $msg, string $throttle = '', int $every = 60): void {
    global $db, $IP;
    if ($throttle !== '') {
        if (blocked($db, "log:$throttle")) return;
        lock($db, "log:$throttle", $every);
    }
    clearstatcache(true, LOG_FILE);
    if (is_file(LOG_FILE) && filesize(LOG_FILE) > C('log_max_kb') * 1024) @rename(LOG_FILE, LOG_FILE . '.1');
    $line = date('c') . " $type " . preg_replace('/[^\x20-\x7E]/', '?', $msg) . " ip=$IP\n";
    @file_put_contents(LOG_FILE, $line, FILE_APPEND | LOCK_EX);
    @chmod(LOG_FILE, 0600);
}
function human(int $s): string {
    $m = max(1, (int)ceil($s / 60));
    if ($m < 90) return $m . ' minute' . ($m === 1 ? '' : 's');
    $h = (int)ceil($s / 3600);
    return $h . ' hour' . ($h === 1 ? '' : 's');
}
function open_block(PDO $db): string {
    global $IPK;
    if ($s = blocked($db, "ofail:$IPK")) return 'Too many failed key attempts. Try again in ' . human($s) . '.';
    if ($s = blocked($db, 'ofail:*'))   return 'Opening vaults is paused for ' . human($s) . ' because of unusual activity.';
    return '';
}
function failed_attempt(PDO $db): void {
    global $IPK;
    count_hit($db, "ofail:$IPK", C('open_fail_max'), C('open_fail_window'), C('open_lockout'),
        sprintf('open_fail_max: %d failed key attempts within %s, IP blocked for %s', C('open_fail_max'), human(C('open_fail_window')), human(C('open_lockout'))));
    count_hit($db, 'ofail:*', C('global_fail_max'), C('global_fail_window'), C('global_pause'),
        sprintf('global_fail_max: %d failed key attempts from all IPs within %s, opening paused for everyone for %s', C('global_fail_max'), human(C('global_fail_window')), human(C('global_pause'))));
    usleep(C('fail_delay_ms') * 1000);
}
function text_limit(string $txt): string {
    global $IPK;
    if (strlen($txt) <= C('max_text_bytes')) return '';
    vlog('LIMIT', sprintf('max_text_bytes: %d-byte text refused (limit %d)', strlen($txt), C('max_text_bytes')), "text:$IPK");
    return 'That text is too long (limit ' . number_format(C('max_text_bytes')) . ' bytes). Shorten it and save again.';
}
function write_block(PDO $db, bool $isNew, int $newLen): string {
    global $IPK;
    if ($s = blocked($db, "write:$IPK")) return 'You are saving too often. Try again in ' . human($s) . '.';
    clearstatcache(true, DB_FILE);
    if (C('max_db_mb') && (int)@filesize(DB_FILE) >= C('max_db_mb') * 1048576 && ($isNew || $newLen > strlen(load($db, $GLOBALS['V']['pw']) ?? ''))) {
        vlog('LIMIT', 'max_db_mb: database reached ' . C('max_db_mb') . ' MB, write refused', 'max_db_mb', 600);
        return "Storage is full right now, so this can't be saved.";
    }
    if ($isNew) {
        if ($s = blocked($db, "create:$IPK")) return 'You have created too many vaults. Try again in ' . human($s) . '.';
        if (C('max_vaults') && (int)$db->query('SELECT COUNT(*) FROM vault')->fetchColumn() >= C('max_vaults')) {
            vlog('LIMIT', 'max_vaults: ' . C('max_vaults') . ' vaults stored, new vault refused', 'max_vaults', 600);
            return "Storage is full right now, so new vaults can't be saved.";
        }
    }
    return '';
}
function wrote(PDO $db, bool $isNew): void {
    global $IPK;
    count_hit($db, "write:$IPK", C('save_max'), C('save_window'), C('save_window'),
        sprintf('save_max: %d saves within %s, IP blocked from saving for %s', C('save_max'), human(C('save_window')), human(C('save_window'))));
    if ($isNew) count_hit($db, "create:$IPK", C('create_max'), C('create_window'), C('create_window'),
        sprintf('create_max: %d new vaults within %s, IP blocked from creating vaults for %s', C('create_max'), human(C('create_window')), human(C('create_window'))));
}
function same_origin(): bool {
    $site = $_SERVER['HTTP_SEC_FETCH_SITE'] ?? null;   // sent by all current browsers
    if ($site !== null) return in_array($site, ['same-origin', 'none'], true);
    $o = $_SERVER['HTTP_ORIGIN'] ?? 'null';            // older browsers: compare Origin when there is one
    if ($o === 'null') return true;                    // nothing to compare; the CSRF token still has to match
    return strtolower((string)preg_replace('#^https?://#i', '', $o)) === strtolower((string)($_SERVER['HTTP_HOST'] ?? ''));
}
function housekeeping(PDO $db): void {
    $now = time();
    $longest = max(C('open_fail_window'), C('global_fail_window'), C('save_window'), C('create_window'), 3600);
    $db->prepare('DELETE FROM hits WHERE ts < ?')->execute([$now - $longest]);
    $db->prepare('DELETE FROM locks WHERE until < ?')->execute([$now]);
    if (C('vault_ttl_days')) {
        $s = $db->prepare('DELETE FROM vault WHERE updated < ?'); $s->execute([$now - C('vault_ttl_days') * 86400]);
        $db->exec('DELETE FROM files WHERE vault NOT IN (SELECT id FROM vault)');
        if ($n = $s->rowCount()) vlog('INFO', sprintf('vault_ttl_days: deleted %d vault(s) unused for %d day(s)', $n, C('vault_ttl_days')));
    }
}

// --- Other helpers ---
function gen_pw(): string {
    $c = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    $o = '';
    for ($g = 0; $g < 4; $g++) { for ($i = 0; $i < 5; $i++) $o .= $c[random_int(0, 31)]; if ($g < 3) $o .= '-'; }
    return $o;
}
function fresh_pw(PDO $db): string { do { $p = gen_pw(); } while (exists($db, $p)); return $p; }
function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
/** Exact key first, then a forgiving form of generated keys (lowercase, missing dashes, spaces). */
function key_variants(string $k): array {
    $v = [$k];
    $n = strtoupper((string)preg_replace('/[\s-]+/', '', $k));
    if (preg_match('/^[A-HJ-NP-Z2-9]{20}$/', $n)) $v[] = implode('-', str_split($n, 5));
    return array_values(array_unique($v));
}
function flash(string $msg = '', string $err = '', string $panel = '', string $pulse = ''): void {
    $_SESSION['flash'] = compact('msg', 'err', 'panel', 'pulse');
}
function icon(string $n): string {
    $p = match ($n) {
        'lock'  => '<g class="idle"><path class="shackle" d="M10.5 15v-4.5a5.5 5.5 0 0 1 11 0V15"/></g><rect class="body" x="6" y="15" width="20" height="13" rx="3.5"/><path class="hole" d="M16 20.5v2.5"/>',
        'key'   => '<g class="idle"><g class="k"><circle cx="10" cy="16" r="5.5"/><path d="M15.5 16H28M24 16v4.5M19.5 16v3"/></g></g>',
        'eye'   => '<g class="lid"><path d="M3 16s4.8-8.5 13-8.5S29 16 29 16s-4.8 8.5-13 8.5S3 16 3 16z"/><circle cx="16" cy="16" r="3.6"/></g><path class="slash" d="M6 26L26 6"/>',
        'copy'  => '<g class="pages"><rect x="12" y="11" width="15" height="17" rx="3"/><path d="M20 7.5V7a3 3 0 0 0-3-3H8a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3h.5"/></g><path class="check" d="M7 17l6 6L25.5 9.5"/>',
        'save'  => '<g class="arrow"><path d="M16 4v15M10 13l6 6 6-6"/></g><path d="M5 20v5a2.5 2.5 0 0 0 2.5 2.5h17A2.5 2.5 0 0 0 27 25v-5"/>',
        'clip'  => '<rect x="7" y="6" width="18" height="22" rx="3"/><path d="M12 6V5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v1"/><path class="line" d="M12 15h8"/><path class="line" d="M12 20h5"/>',
        'regen' => '<path d="M26 16a10 10 0 1 1-2.9-7.1"/><path d="M25.5 4.5V10h-5.5"/>',
        'upload'=> '<g class="arrow"><path d="M16 21V5M10 11l6-6 6 6"/></g><path d="M5 20v5a2.5 2.5 0 0 0 2.5 2.5h17A2.5 2.5 0 0 0 27 25v-5"/>',
        'down'  => '<g class="arrow"><path d="M16 4v15M10 13l6 6 6-6"/></g><path d="M6 27h20"/>',
        'trash' => '<path d="M6 9h20M13 9V6h6v3M9 9l1.2 17a2 2 0 0 0 2 1.9h7.6a2 2 0 0 0 2-1.9L23 9"/>',
        'doc'   => '<path d="M9 4h9l6 6v16a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"/><path d="M18 4v6h6"/>',
        'plus'  => '<path d="M16 6v20M6 16h20"/>',
        'flame' => '<path d="M16 29c-5.2 0-9-3.6-9-8.5 0-3.4 1.8-5.6 3.6-7.6.4 2 1.5 3.2 2.9 3.6C13 12 14.8 7.6 19 4.5c-.3 4 1.6 6.4 3.6 8.8 1.5 1.9 2.4 3.9 2.4 6.6C25 25.2 21.3 29 16 29z"/>',
        'chev'  => '<path d="M9 13l7 7 7-7"/>',
        'tick'  => '<path class="draw" d="M7 17l6 6L25.5 9.5"/>',
        'cross' => '<path class="draw" d="M9 9l14 14"/><path class="draw" d="M23 9L9 23"/>',
    };
    return '<svg class="ico ' . $n . '" viewBox="0 0 32 32" aria-hidden="true">' . $p . '</svg>';
}

/** Header image from vault-config.php: '' = built-in vault icon, 'none' = no image, otherwise an image on this site. */
function header_logo(): string {
    $src = T('header_image');
    if ($src === 'none') return '';
    if ($src !== '') {
        // Only images from this site: the Content Security Policy blocks other sites anyway
        $local = !preg_match('#^([a-z][a-z0-9+.-]*:|//)#i', $src) && !str_contains($src, '..');
        $path = __DIR__ . '/' . ltrim((string)strtok($src, '?#'), '/');
        if ($local && (str_starts_with($src, '/') || is_file($path))) {
            return '<img class="logo" src="' . h($src) . '" alt="' . h(T('header_image_alt')) . '">';
        }
        vlog('INFO', 'header_image: "' . substr($src, 0, 100) . '" is not an image file on this site, showing the built-in icon', 'logo', 3600);
    }
    return '<svg class="logo vaultmark" viewBox="0 0 64 64" aria-hidden="true">'
        . '<path class="vm-line" d="M7 18H4M7 42H4M16 53v5M48 53v5"/>'
        . '<rect class="vm-body" x="7" y="6" width="50" height="47" rx="9"/>'
        . '<g class="vm-wheel"><circle cx="32" cy="29.5" r="13"/><path d="M32 16.5v5M32 37.5v5M19 29.5h5M40 29.5h5"/></g></svg>';
}

$IP  = client_ip();
$IPK = substr(hash_hmac('sha256', $IP, PEPPER), 0, 20);   // IPs are stored hashed in the database

// --- Session (cookie only, strict, locks itself after inactivity) ---
// Sessions live in their own folder next to this page, not in the server's shared temp folder.
if (!is_dir(SESS_DIR)) @mkdir(SESS_DIR, 0700);
if (is_dir(SESS_DIR) && is_writable(SESS_DIR)) {
    @chmod(SESS_DIR, 0700);
    if (!is_file(SESS_DIR . '/.htaccess')) @file_put_contents(SESS_DIR . '/.htaccess', "Require all denied\n");
    session_save_path(SESS_DIR);
    ini_set('session.gc_probability', '1');   // some systems clean only their own session folder by cron
    ini_set('session.gc_divisor', '100');
}
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
ini_set('session.gc_maxlifetime', (string)max(1440, C('session_idle_minutes') * 60 + 300));
session_name('vault');
session_set_cookie_params(['httponly' => true, 'secure' => $https, 'samesite' => 'Strict']);
session_start();
$fresh = !isset($_SESSION['csrf']);
$timedOut = false;
if (!$fresh && C('session_idle_minutes') && time() - (int)($_SESSION['seen'] ?? time()) > C('session_idle_minutes') * 60) {
    $_SESSION = [];
    session_regenerate_id(true);
    $fresh = $timedOut = true;
}
// An open page checks for files added or deleted elsewhere. That check isn't activity, so the idle lock still works.
$poll = $method === 'GET' && isset($_GET['poll']) && ($_SERVER['HTTP_X_VAULT'] ?? '') === 'fetch';
if (!$poll || !isset($_SESSION['seen'])) $_SESSION['seen'] = time();
$_SESSION['csrf'] ??= bin2hex(random_bytes(16));

// The vault key, its derived key and an unsaved draft ($V) are sealed in the session with a key kept only in a cookie.
// The vault text itself is never kept in the session: it is read from the database when needed.
$ck = (string)($_COOKIE['vault_k'] ?? '');
if (!preg_match('/^[a-f0-9]{64}$/', $ck)) {
    $ck = bin2hex(random_bytes(32));
    setcookie('vault_k', $ck, ['path' => '/', 'httponly' => true, 'secure' => $https, 'samesite' => 'Strict']);
}
define('SESSION_KEY', hex2bin($ck));
$box = isset($_SESSION['box']) ? unseal_str(SESSION_KEY, (string)$_SESSION['box']) : null;
$V = $box !== null ? unserialize($box, ['allowed_classes' => false]) : [];
if (!is_array($V) || !is_string($V['pw'] ?? null)) $V = [];
$V['pw'] ??= fresh_pw($db);
unset($box);
register_shutdown_function(function (): void {   // runs before PHP writes the session
    if (session_status() === PHP_SESSION_ACTIVE) $_SESSION['box'] = seal_str(SESSION_KEY, serialize($GLOBALS['V']));
});
if ($timedOut && $method !== 'POST') flash('You were away for a while, so the vault was locked. Open it again with your key.');

function back(): void {
    global $db, $V, $fresh;
    if (($_SERVER['HTTP_X_VAULT'] ?? '') === 'fetch') {   // sent by the page's script: answer with the new state, no page load
        $f = ($_SESSION['flash'] ?? []) + ['msg' => '', 'err' => '', 'panel' => '', 'pulse' => ''];
        unset($_SESSION['flash'], $V['draft']);   // the text is still in the editor, no draft needed
        $act = (string)($_POST['action'] ?? '');
        [$filesHtml, $filesLeft, $bytesLeft] = files_card($db, $V['pw']);
        $out = [
            'msg' => $f['msg'], 'err' => $f['err'], 'panel' => $f['panel'], 'pulse' => $f['pulse'],
            'pw' => $V['pw'], 'saved' => exists($db, $V['pw']), 'csrf' => $_SESSION['csrf'],
            'expired' => $fresh,   // the session ran out: this is a new, empty vault and the editor text isn't saved
            'files' => $filesHtml, 'filesLeft' => $filesLeft, 'bytesLeft' => $bytesLeft,
        ];
        if (!$fresh && $f['err'] === '' && in_array($act, ['open', 'new', 'burn'], true)) $out['text'] = load($db, $V['pw']) ?? '';
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($out, JSON_INVALID_UTF8_SUBSTITUTE);
        exit;
    }
    $self = (string)strtok((string)($_SERVER['REQUEST_URI'] ?? '/'), '?');
    header('Location: ' . (str_starts_with($self, '/') && !str_starts_with($self, '//') ? $self : '/'), true, 303);
    exit;
}

// --- Background check from an open page: answers with the current files (and locks the page once it has been idle too long) ---
if ($poll) back();

// --- Download a file: only from the vault this session has open ---
if ($method === 'GET' && isset($_GET['dl'])) {
    $pw = $V['pw'];
    $file = preg_match('/^[a-f0-9]{32}$/', (string)$_GET['dl']) ? file_row($db, (string)$_GET['dl']) : null;
    $v = row($db, row_id($pw));
    if (!$file || !$v || !hash_equals(row_id($pw), $file['vault'])) { flash('', 'That file is not in this vault.'); back(); }
    if ($m = traffic_block($v)) { flash('', $m); back(); }
    $name = unseal_str(key_for($pw), $file['name']) ?? 'file';
    $body = file_body(key_for($pw), $file);
    if ($body === null) { flash('', "That file couldn't be decrypted."); back(); }
    traffic($db, $v['id'], 'down', strlen($body), '1 file');
    header('Content-Type: application/octet-stream');
    header("Content-Disposition: attachment; filename=\"" . preg_replace('/[^\x20-\x7E]|["\\\\]/', '_', $name) . "\"; filename*=UTF-8''" . rawurlencode($name));
    header('Content-Length: ' . strlen($body));
    echo $body;
    exit;
}

if ($method === 'POST') {
    if (random_int(1, 20) === 1) housekeeping($db);
    $act = (string)($_POST['action'] ?? '');
    $pw  = $V['pw'];
    $len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    if (!same_origin()) {
        vlog('ALERT', "origin: cross-site request refused (action=$act, origin=" . substr((string)($_SERVER['HTTP_ORIGIN'] ?? '-'), 0, 100) . ', fetch-site=' . substr((string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '-'), 0, 20) . ')', "origin:$IPK");
        flash('', 'This request was blocked. Reload the page and try again.');
    } elseif ($len > ($act === 'upload' ? C('max_files_mb') * 1048576 + 2097152 : C('max_text_bytes') * 3 + 65536)) {
        vlog('LIMIT', "request_size: $len-byte request refused", "req:$IPK");
        flash('', 'That request was too large.');
    } elseif (!$_POST && $len > 0) {
        // PHP dropped the whole request because it was bigger than post_max_size
        vlog('LIMIT', "post_max_size: $len-byte request dropped by PHP (post_max_size=" . ini_get('post_max_size') . ')', "pms:$IPK");
        flash('', 'That upload is bigger than the server accepts (' . ini_get('post_max_size') . '). Try fewer or smaller files.');
    } elseif (!hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        if ($fresh) {
            // The session ran out while the page was open. Keep typed text in the editor so nothing is lost.
            $draft = (string)($_POST['text'] ?? '');
            if ($act === 'save' && $draft !== '' && strlen($draft) <= C('max_text_bytes')) $V['draft'] = $draft;
            flash('', isset($V['draft'])
                ? 'Your session timed out. Your text is still in the editor but not saved: saving now creates a new vault with a new key.'
                : 'Your session timed out. Please try again.');
        } else {
            vlog('ALERT', "csrf: request with a wrong token refused (action=$act)", "csrf:$IPK");
            flash('', 'This request was blocked. Reload the page and try again.');
        }
    } else {
        switch ($act) {
            case 'save':
                $txt = (string)($_POST['text'] ?? '');
                if ($m = text_limit($txt)) { flash('', $m); break; }
                $isNew = !exists($db, $pw);
                if ($m = write_block($db, $isNew, strlen($txt))) { flash('', $m); break; }
                store($db, $pw, $txt);
                wrote($db, $isNew);
                flash('Saved and encrypted. Copy your key to get back in.', pulse: 'key');
                break;
            case 'open':
                if ($m = open_block($db)) { flash('', $m, 'open'); break; }
                $try = trim((string)($_POST['openpw'] ?? ''));
                if (strlen($try) > C('max_key_length')) {
                    vlog('LIMIT', sprintf('max_key_length: %d-character key refused on open', strlen($try)), "maxkey:$IPK");
                    flash('', 'No vault matches that key. Check it and try again.', 'open'); break;
                }
                $hit = null;
                if ($try !== '') {
                    foreach (key_variants($try) as $k) {
                        $t = load($db, $k);
                        if ($t !== null) { $hit = [$k, $t]; break; }
                    }
                }
                if (!$hit) {
                    failed_attempt($db);
                    flash('', open_block($db) ?: 'No vault matches that key. Check it and try again.', 'open'); break;
                }
                session_regenerate_id(true);
                $V['pw'] = $hit[0];
                flash('Vault opened.', pulse: 'text');
                break;
            case 'repw':
                $new = trim((string)($_POST['newpw'] ?? ''));
                $txt = isset($_POST['text']) ? (string)$_POST['text'] : (load($db, $pw) ?? '');   // unsaved editor text comes along
                $n = strlen($new);
                if ($n < C('min_key_length') || $n > C('max_key_length')) {
                    $short = $n < C('min_key_length');
                    vlog('LIMIT', sprintf('%s: %d-character key refused', $short ? 'min_key_length' : 'max_key_length', $n), ($short ? 'minkey' : 'maxkey') . ":$IPK");
                    flash('', $short ? 'Use at least ' . C('min_key_length') . ' characters.' : 'Keep it under ' . C('max_key_length') . ' characters.', 'own'); break;
                }
                if ($m = text_limit($txt)) { flash('', $m, 'own'); break; }
                if ($new === $pw) { flash('', 'That is already your key.', 'own'); break; }
                // "Is this key taken?" reveals whether a vault exists, so it shares the brute-force limit
                if ($m = open_block($db)) { flash('', $m, 'own'); break; }
                if (exists($db, $new)) {
                    failed_attempt($db);
                    flash('', open_block($db) ?: "That key isn't available. Pick a different one.", 'own'); break;
                }
                $isNew = !exists($db, $pw);
                if ($m = write_block($db, $isNew, strlen($txt))) { flash('', $m, 'own'); break; }
                move_vault($db, $pw, $new, $txt);
                $V['pw'] = $new;
                wrote($db, $isNew);
                flash('Key set. Your text and files moved over, and the old key no longer works.', pulse: 'key');
                break;
            case 'regen':   // fresh random key for the same text; the old key stops working
                $txt = isset($_POST['text']) ? (string)$_POST['text'] : (load($db, $pw) ?? '');   // unsaved editor text comes along
                if ($m = text_limit($txt)) { flash('', $m); break; }
                $new = fresh_pw($db);
                $isNew = !exists($db, $pw);
                if (!$isNew || $txt !== '') {
                    if ($m = write_block($db, $isNew, strlen($txt))) { flash('', $m); break; }
                    move_vault($db, $pw, $new, $txt);
                    wrote($db, $isNew);
                }
                session_regenerate_id(true);
                $V['pw'] = $new;
                flash($isNew && $txt === '' ? 'New key ready.' : 'New key made. Your text and files moved over, and the old key no longer works.', pulse: 'key');
                break;
            case 'upload':
                if (!C('max_files')) { flash('', 'File uploads are switched off.'); break; }
                $up = $_FILES['files'] ?? null;
                $batch = [];
                if (is_array($up) && is_array($up['name'] ?? null)) {
                    foreach ($up['name'] as $i => $n) {
                        $e = (int)$up['error'][$i];
                        if ($e === UPLOAD_ERR_NO_FILE) continue;
                        if ($e === UPLOAD_ERR_INI_SIZE || $e === UPLOAD_ERR_FORM_SIZE) {
                            vlog('LIMIT', 'upload_max_filesize: a file was bigger than PHP allows (' . ini_get('upload_max_filesize') . ')', "umf:$IPK");
                            flash('', '"' . clean_name((string)$n) . '" is bigger than the server accepts (' . ini_get('upload_max_filesize') . ').'); break 2;
                        }
                        if ($e !== UPLOAD_ERR_OK || !is_uploaded_file($up['tmp_name'][$i])) { flash('', 'An upload failed. Please try again.'); break 2; }
                        $batch[] = [clean_name((string)$n), $up['tmp_name'][$i], (int)filesize($up['tmp_name'][$i])];
                    }
                }
                if (!$batch) { flash('', 'Pick at least one file.'); break; }
                $txt = isset($_POST['text']) ? (string)$_POST['text'] : (load($db, $pw) ?? '');   // unsaved editor text is saved along
                if ($m = text_limit($txt)) { flash('', $m); break; }
                $isNew = !exists($db, $pw);
                if ($m = write_block($db, $isNew, strlen($txt))) { flash('', $m); break; }
                $vid = row_id($pw);
                if (!$isNew && !row($db, $vid)) load($db, $pw);   // upgrade a v1 vault first
                $v = row($db, $vid);
                if ($m = traffic_block($v)) { flash('', $m); break; }
                $total = array_sum(array_column($batch, 2));
                $used = (int)($v['uploads'] ?? 0);
                if ($used + count($batch) > C('max_files')) {
                    vlog('LIMIT', sprintf('max_files: vault %s tried %d more upload(s) with %d of %d used', substr($vid, 0, 8), count($batch), $used, C('max_files')), "mf:$vid");
                    flash('', $used >= C('max_files') ? 'This vault has used all ' . C('max_files') . ' uploads.' : 'Only ' . (C('max_files') - $used) . ' more upload(s) allowed in this vault.'); break;
                }
                if (files_bytes($db, $pw) + $total > C('max_files_mb') * 1048576) {
                    vlog('LIMIT', sprintf('max_files_mb: vault %s upload of %s refused (%s of %d MB in use)', substr($vid, 0, 8), size_h($total), size_h(files_bytes($db, $pw)), C('max_files_mb')), "mfm:$vid");
                    flash('', 'Files in a vault can take up to ' . C('max_files_mb') . ' MB. This upload would go over that.'); break;
                }
                clearstatcache(true, DB_FILE);
                if (C('max_db_mb') && (int)@filesize(DB_FILE) + $total >= C('max_db_mb') * 1048576) {
                    vlog('LIMIT', 'max_db_mb: database would pass ' . C('max_db_mb') . ' MB, upload refused', 'max_db_mb', 600);
                    flash('', "Storage is full right now, so files can't be uploaded."); break;
                }
                $db->beginTransaction();
                if ($isNew || $txt !== (load($db, $pw) ?? '')) store($db, $pw, $txt);
                foreach ($batch as [$name, $tmp]) put_file($db, bin2hex(random_bytes(16)), $vid, key_for($pw), $name, (string)file_get_contents($tmp), time());
                $db->prepare('UPDATE vault SET uploads = uploads + ?, updated = ? WHERE id = ?')->execute([count($batch), time(), $vid]);
                $db->commit();
                traffic($db, $vid, 'up', $total, count($batch) . ' file(s)');
                wrote($db, $isNew);
                flash(count($batch) === 1 ? 'File uploaded and encrypted.' : count($batch) . ' files uploaded and encrypted.', pulse: 'files');
                break;
            case 'delfile':
                $fid = (string)($_POST['file'] ?? '');
                $file = preg_match('/^[a-f0-9]{32}$/', $fid) ? file_row($db, $fid) : null;
                if (!$file || !hash_equals(row_id($pw), $file['vault'])) { flash('', 'That file is not in this vault.'); break; }
                $db->prepare('DELETE FROM files WHERE id = ?')->execute([$fid]);
                flash('File deleted.');
                break;
            case 'new':
                session_regenerate_id(true);
                $V['pw'] = fresh_pw($db);
                flash('New vault ready. Start typing.', pulse: 'text');
                break;
            case 'burn':
                destroy($db, $pw);
                $V['pw'] = fresh_pw($db);
                flash('Vault burned. The text and files are gone for good.');
                break;
        }
    }
    back();
}

/** The files card's content, with what is left of the vault's file allowance. Also sent after background actions. */
function files_card(PDO $db, string $pw): array {
    $vrow     = row($db, row_id($pw));
    $files    = $vrow ? list_files($db, $pw) : [];
    $fBytes   = array_sum(array_column($files, 'size'));
    $fUsed    = (int)($vrow['uploads'] ?? 0);
    $bwLock   = traffic_block($vrow);
    $bwPeriod = $vrow && (int)$vrow['bw_until'] <= time() && (int)$vrow['bw_until'] > 0 ? 0 : (int)($vrow['up'] ?? 0) + (int)($vrow['down'] ?? 0);
    $csrf     = '<input type="hidden" name="csrf" value="' . h($_SESSION['csrf']) . '">';
    ob_start();
?>
    <div class="lbl">Files <span class="fmeta"><?= $fUsed ?> of <?= C('max_files') ?> uploads used · <?= size_h($fBytes) ?> of <?= C('max_files_mb') ?> MB</span></div>
    <?php if ($files): ?>
    <ul class="flist">
      <?php foreach ($files as $fl): ?>
      <li>
        <?= icon('doc') ?>
        <span class="fname" title="<?= h($fl['name']) ?>"><?= h($fl['name']) ?></span>
        <span class="fsize"><?= size_h($fl['size']) ?></span>
        <a class="btn mini dl" href="?dl=<?= h($fl['id']) ?>"<?= $bwLock ? ' aria-disabled="true"' : '' ?>><?= icon('down') ?><span>Download</span></a>
        <form method="post" class="fdel"><?= $csrf ?><input type="hidden" name="action" value="delfile"><input type="hidden" name="file" value="<?= h($fl['id']) ?>"><button class="btn mini" aria-label="Delete <?= h($fl['name']) ?>" title="Delete"><?= icon('trash') ?></button></form>
      </li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
    <?php if ($bwLock): ?>
    <p class="note warn"><?= h($bwLock) ?></p>
    <?php elseif (C('max_files') && $fUsed < C('max_files')): ?>
    <form method="post" enctype="multipart/form-data" id="f-up">
      <?= $csrf ?><input type="hidden" name="action" value="upload"><input type="hidden" name="text" id="carry3" disabled>
      <input type="file" name="files[]" id="fileinput" multiple hidden>
      <label for="fileinput" class="drop" id="drop" tabindex="0">
        <?= icon('upload') ?>
        <span class="drop-t"><b>Drop files here</b> or click to pick. They're encrypted with this vault's key.</span>
      </label>
      <p class="perr" id="uperr" role="alert"></p>
    </form>
    <?php else: ?>
    <p class="note">This vault has used all <?= C('max_files') ?> uploads. Deleting files doesn't give uploads back.</p>
    <?php endif; ?>
    <?php if (C('traffic_max_mb') && $vrow): ?>
    <p class="traffic">File traffic: ↑ <?= size_h((int)$vrow['up_all']) ?> · ↓ <?= size_h((int)$vrow['down_all']) ?> in total. <?= size_h($bwPeriod) ?> of <?= C('traffic_max_mb') ?> MB used before a <?= C('traffic_lock_hours') ?>-hour pause.</p>
    <?php endif; ?>
<?php
    return [ob_get_clean(), max(0, C('max_files') - $fUsed), max(0, C('max_files_mb') * 1048576 - $fBytes)];
}

$f = ($_SESSION['flash'] ?? []) + ['msg' => '', 'err' => '', 'panel' => '', 'pulse' => ''];
unset($_SESSION['flash']);
$unsaved  = isset($V['draft']);
$text     = $V['draft'] ?? (load($db, $V['pw']) ?? '');
unset($V['draft']);
$saved    = exists($db, $V['pw']);
[$filesHtml, $filesLeft, $bytesLeft] = files_card($db, $V['pw']);
// Stats: vaults stored and their text size (AES-GCM keeps the length, so decoded ciphertext = text bytes)
[$statVaults, $statBytes] = array_map('intval', $db->query("SELECT COUNT(*), COALESCE(SUM(LENGTH(data) / 4 * 3 - CASE WHEN data LIKE '%==' THEN 2 WHEN data LIKE '%=' THEN 1 ELSE 0 END), 0) FROM vault")->fetch(PDO::FETCH_NUM));
$statVaults += C('stats_vault_offset');
$statBytes  += (int)$db->query('SELECT COALESCE(SUM(size), 0) FROM files')->fetchColumn();
$csrf     = '<input type="hidden" name="csrf" value="' . h($_SESSION['csrf']) . '">';
$toastErr = $f['msg'] === '' && $f['err'] !== '' && $f['panel'] === '';
$toast    = $f['msg'] !== '' ? $f['msg'] : ($toastErr ? $f['err'] : '');
$perr     = fn(string $p): string => $f['panel'] === $p ? h($f['err']) : '';
$logo     = header_logo();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0a0a0f">
<meta name="color-scheme" content="dark">
<meta name="description" content="Drop text. Get a key. Nobody else gets in.">
<meta name="apple-mobile-web-app-title" content="VAULT">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="mobile-web-app-capable" content="yes">
<link rel="manifest" href="manifest.webmanifest">
<link rel="apple-touch-icon" href="icons/apple-touch-icon.png">
<meta name="robots" content="noindex, nofollow">
<title>VAULT</title>
<link rel="icon" href="icons/icon.svg" type="image/svg+xml">
<link rel="icon" href="icons/icon-192.png" type="image/png" sizes="192x192">
<style>
/* Self-hosted fonts (SIL Open Font License) — no third-party requests */
@font-face{font-family:'Space Grotesk';font-weight:400;font-display:swap;src:url(fonts/SpaceGrotesk-Regular.woff) format('woff')}
@font-face{font-family:'Space Grotesk';font-weight:700;font-display:swap;src:url(fonts/SpaceGrotesk-Bold.woff) format('woff')}
@font-face{font-family:'JetBrains Mono';font-weight:400 500;font-display:swap;src:url(fonts/JetBrainsMono-Regular.woff) format('woff')}
@font-face{font-family:'JetBrains Mono';font-weight:700;font-display:swap;src:url(fonts/JetBrainsMono-Bold.woff) format('woff')}
:root{--bg:#0a0a0f;--card:#13131c;--line:#26263a;--txt:#f2f2f7;--mut:#8a8aa3;--acc:#c6ff3d;--acc2:#ff3df2;--bad:#ff4d6d;--amber:#ffb23d;
 --ease:cubic-bezier(.2,.9,.25,1);--spring:cubic-bezier(.34,1.56,.64,1)}
*{box-sizing:border-box;margin:0}
html{-webkit-text-size-adjust:100%;text-size-adjust:100%;-webkit-tap-highlight-color:transparent;overflow-x:clip}
[hidden]{display:none!important}
body{min-height:100vh;background:var(--bg);color:var(--txt);font-family:'Space Grotesk',system-ui,sans-serif;padding:clamp(16px,4vw,48px);
 padding:max(clamp(16px,4vw,48px),env(safe-area-inset-top)) max(clamp(16px,4vw,48px),env(safe-area-inset-right)) max(clamp(16px,4vw,48px),env(safe-area-inset-bottom)) max(clamp(16px,4vw,48px),env(safe-area-inset-left));
 overflow-wrap:anywhere;
 background-image:radial-gradient(circle at 10% 0%,#c6ff3d18,transparent 40%),radial-gradient(circle at 100% 100%,#ff3df218,transparent 45%)}
.wrap{max-width:860px;margin:0 auto;display:grid;grid-template-columns:minmax(0,1fr);gap:20px}
h1{font-size:clamp(56px,12vw,120px);line-height:.85;letter-spacing:-.05em;font-weight:700}
h1 span{-webkit-text-stroke:2px var(--acc);color:transparent}
.sub{color:var(--mut);font-size:18px;margin-top:8px}
/* header image: as tall as the title and tagline together (JS keeps --hh in step; the calc is the fallback) */
.brand{display:flex;align-items:center;justify-content:space-between;gap:clamp(14px,3vw,28px)}
.brand-txt{min-width:0}
.logo{flex:none;display:block;height:var(--hh,calc(clamp(56px,12vw,120px) * .85 + 31px));width:auto;max-width:40%;object-fit:contain}
.vaultmark{aspect-ratio:1;fill:none;stroke-width:3.2;stroke-linecap:round;stroke-linejoin:round}
.vm-line{stroke:var(--acc)}
.vm-body{stroke:var(--acc);fill:var(--card)}
.vm-wheel{stroke:var(--acc2);transform-origin:32px 29.5px;animation:spin 8s var(--ease) 3s infinite}   /* turns a quarter now and then */
@keyframes spin{0%,85%{transform:none}95%,100%{transform:rotate(90deg)}}
:focus-visible{outline:3px solid var(--acc2);outline-offset:3px}
input:focus-visible,textarea:focus-visible{outline:none}

/* cards */
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:24px}
.lbl{font-size:12px;font-weight:700;letter-spacing:.2em;text-transform:uppercase;color:var(--mut);margin-bottom:12px;display:flex;flex-wrap:wrap;gap:8px 12px;justify-content:space-between;align-items:center}
.badge{color:var(--bg);background:var(--acc);padding:2px 8px;border-radius:99px;letter-spacing:.1em}
.badge.off{background:var(--line);color:var(--mut)}
.dirty{display:inline-flex;align-items:center;gap:7px;color:var(--amber);letter-spacing:.1em}
.dirty::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor;animation:dot 1.4s ease-in-out infinite}
@keyframes dot{50%{opacity:.2}}
.pulse{animation:pulse 1.3s var(--ease)}
@keyframes pulse{from{box-shadow:0 0 0 0 #c6ff3d99}to{box-shadow:0 0 0 22px #c6ff3d00}}

/* your key */
.pwrow{display:flex;gap:10px;align-items:stretch;flex-wrap:wrap}
.pw{scrollbar-width:none;font-variant-ligatures:none;flex:1 1 220px;min-width:0;font:700 clamp(20px,4vw,30px) 'JetBrains Mono',monospace;background:#000;border:2px solid var(--acc);border-radius:14px;padding:16px 20px;letter-spacing:.08em;line-height:1.3;overflow-wrap:anywhere;user-select:none;cursor:copy;transition:box-shadow .25s}
.pw::-webkit-scrollbar{display:none}
.pw:hover{box-shadow:0 0 0 4px #c6ff3d26}
.pw.hid{color:var(--acc);letter-spacing:.3em;white-space:nowrap;overflow:hidden;word-break:normal}   /* dots stay on one line; a shown key wraps */

/* key card folds away while a key panel is open */
.keywrap{display:grid;grid-template-columns:minmax(0,1fr);grid-template-rows:1fr;transition:grid-template-rows .45s var(--ease),opacity .3s}
.keywrap.gone{grid-template-rows:0fr;opacity:0}
.keywrap .card{margin-top:20px}
.kclip{min-height:0;min-width:0}
.keywrap.gone .kclip,.keywrap.anim .kclip{overflow:hidden}

/* buttons */
.btn{--paper:var(--line);display:inline-flex;align-items:center;justify-content:center;gap:9px;font:700 15px 'Space Grotesk',sans-serif;border:0;border-radius:14px;padding:14px 20px;cursor:pointer;background:var(--line);color:var(--txt);white-space:nowrap;transition:transform .2s var(--spring),opacity .2s}
.btn:hover{transform:translateY(-2px)}
.btn:active{transform:scale(.97)}
.btn:disabled{opacity:.35;cursor:not-allowed;transform:none}
.btn.busy{opacity:1;cursor:progress}
.pri{--paper:var(--acc);background:var(--acc);color:#000}
.hot{--paper:var(--acc2);background:var(--acc2);color:#000}
.bad{background:transparent;color:var(--bad);border:2px solid var(--bad);padding:12px 18px}
.go.ready{animation:pop .5s var(--spring)}
@keyframes pop{40%{transform:scale(1.08)}}

/* fields */
textarea,input{font-variant-ligatures:none;width:100%;background:#000;color:var(--txt);border:2px solid var(--line);border-radius:14px;padding:16px;font:500 16px 'JetBrains Mono',monospace;outline:none;transition:border-color .2s}
::placeholder{color:#5a5a73}
textarea{min-height:220px;resize:vertical}
textarea:focus,input:focus{border-color:var(--acc)}
.row{display:flex;gap:14px;margin-top:12px;align-items:center;flex-wrap:wrap}
.hint{color:var(--mut);font-size:13px}
kbd{font:700 12px 'JetBrains Mono',monospace;border:1px solid var(--line);border-bottom-width:3px;border-radius:7px;padding:3px 7px}
.fmeta{letter-spacing:.06em;text-transform:none;font-weight:500}
.flist{list-style:none;padding:0;margin:0 0 14px;display:grid;grid-template-columns:minmax(0,1fr);gap:8px}
.flist li{display:flex;align-items:center;gap:12px;background:#000;border:1px solid var(--line);border-radius:14px;padding:10px 10px 10px 14px}
.flist li>.ico{color:var(--acc);width:20px;height:20px}
.fname{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;overflow-wrap:normal;font-weight:700}
.fsize{color:var(--mut);font:500 13px 'JetBrains Mono',monospace;white-space:nowrap}
.fdel{display:contents}
.fdel .btn.mini{padding:5px 8px}
.fdel .btn.mini:hover{color:var(--bad)}
.btn.mini.dl{text-decoration:none}
.btn.mini.dl[aria-disabled=true]{opacity:.35;pointer-events:none}
.btn.mini:hover .down .arrow{animation:drop .7s var(--ease)}
.drop{display:flex;align-items:center;gap:14px;padding:22px;border:2px dashed var(--line);border-radius:16px;color:var(--mut);cursor:pointer;transition:border-color .2s,background-color .2s,color .2s}
.drop .ico{width:28px;height:28px;color:var(--acc)}
.drop b{color:var(--txt)}
.drop:hover,.drop.over{border-color:var(--acc);background:#c6ff3d0d;color:var(--txt)}
.drop:hover .upload .arrow,.drop.over .upload .arrow{animation:lift .7s var(--ease) infinite}
.drop.busy{cursor:progress;border-style:solid;border-color:var(--acc)}
.drop.busy .upload .arrow{animation:lift .7s var(--ease) infinite}
@keyframes lift{40%{transform:translateY(-4px)}}
.traffic{margin-top:14px;color:var(--mut);font-size:13px}
@media (max-width:560px){.btn.mini.dl span{display:none}.fmeta{font-size:10px}}
.stats{text-align:center;color:var(--mut);font-size:13px;letter-spacing:.02em;margin-top:4px}
.stats b{color:var(--txt);font-family:'JetBrains Mono',monospace;font-weight:700}
.credit{text-align:center;color:var(--mut);font-size:12px;margin-top:-12px}
.credit a{color:inherit;text-decoration:underline;text-decoration-color:var(--line);text-underline-offset:3px;transition:color .2s,text-decoration-color .2s}
.credit a:hover{color:var(--acc);text-decoration-color:currentColor}
.foot{display:flex;gap:10px;justify-content:space-between;flex-wrap:wrap}

/* action tiles */
.tiles{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:14px}
.tile{--paper:#000;position:relative;display:flex;align-items:center;gap:16px;width:100%;padding:16px 18px;text-align:left;font:inherit;color:var(--txt);background:var(--card);border:2px solid var(--line);border-radius:20px;cursor:pointer;transition:border-color .25s,background-color .25s,transform .25s var(--spring)}
.tile:hover{border-color:var(--c);transform:translateY(-2px)}
.tile.on{border-color:var(--c);background-color:color-mix(in srgb,var(--c) 8%,var(--card))}
.ico-wrap{display:grid;place-items:center;flex:none;width:56px;height:56px;border-radius:16px;background:var(--paper);color:var(--c);transition:background-color .3s,color .3s}
.tile.on .ico-wrap{--paper:var(--c);color:#000}
.tile .ico-wrap .ico{width:30px;height:30px}
.t-txt{display:grid;gap:4px;min-width:0}
.t-txt b{font-size:19px;line-height:1.15}
.t-txt small{font-size:14px;color:var(--mut);line-height:1.35}

/* drawer under the tiles */
.drawer{display:grid;grid-template-rows:0fr;transition:grid-template-rows .45s var(--ease)}
.drawer.open{grid-template-rows:1fr}
.drawer[data-side=open]{--c:var(--acc2)}
.drawer[data-side=own]{--c:var(--acc)}
.drawer-clip{min-height:0;overflow:hidden}
.drawer-card{position:relative;margin-top:16px;padding:24px;background:var(--card);border:2px solid var(--c);border-radius:20px;opacity:0;transform:translateY(-10px);transition:opacity .3s,transform .45s var(--ease),border-color .3s}
.drawer.open .drawer-card{opacity:1;transform:none}
.caret{position:absolute;top:-10px;left:38px;width:16px;height:16px;background:var(--card);border:2px solid var(--c);border-right:0;border-bottom:0;border-radius:4px 0 0 0;transform:rotate(45deg);transition:left .45s var(--ease),border-color .3s}
.drawer[data-side=own] .caret{left:calc(50% + 46px)}
.drawer input:focus{border-color:var(--c)}
.panel{animation:panelIn .4s var(--ease)}
@keyframes panelIn{from{opacity:0;transform:translateY(6px)}}
.ptitle{display:block;font-size:18px;font-weight:700;margin-bottom:14px}
.prow{display:flex;gap:10px;flex-wrap:wrap}
.field{position:relative;flex:1 1 280px}
.field input{padding-right:58px}
.panel:has(.perr:not(:empty)) .field input{border-color:var(--bad)}
.peek{--paper:transparent;position:absolute;top:50%;right:8px;transform:translateY(-50%);display:grid;place-items:center;padding:9px;border:0;border-radius:10px;background:none;color:var(--mut);cursor:pointer}
.peek:hover{color:var(--txt);background:#ffffff12}
.peek .ico{width:22px;height:22px}
.perr{margin-top:12px;color:var(--bad);font-weight:700;font-size:14px}
.perr:empty{display:none}
.note{margin-top:12px;color:var(--mut);font-size:13.5px;line-height:1.5}
.note.warn{color:#ff8fa3}
.meter{height:8px;margin-top:16px;border-radius:99px;background:#000;border:1px solid var(--line);overflow:hidden}
.meter i{display:block;height:100%;width:0;border-radius:inherit;background:var(--bad);transition:width .45s var(--spring),background-color .3s}
.mlabel{display:block;margin-top:8px;font-size:13px;font-weight:700;color:var(--mut)}
.shake{animation:shake .45s}
@keyframes shake{20%,60%{transform:translateX(-7px)}40%,80%{transform:translateX(7px)}}

/* toast */
.toast{position:fixed;top:calc(18px + env(safe-area-inset-top));left:50%;z-index:10;display:flex;align-items:center;gap:10px;max-width:min(92vw,560px);padding:14px 20px;border-radius:16px;font-weight:700;color:#000;box-shadow:0 20px 60px #000c;transform:translate(-50%,-180%);transition:transform .6s var(--spring);cursor:pointer}
.toast.show{transform:translate(-50%,0)}
.toast.ok{background:var(--acc)}
.toast.er{background:var(--bad)}
.toast.ok .cross,.toast.er .tick{display:none}
.toast .ico{width:22px;height:22px;stroke-width:3.2}
.toast .draw{stroke-dasharray:28;stroke-dashoffset:28;transition:stroke-dashoffset .5s .4s var(--ease)}
.toast.show .draw{stroke-dashoffset:0}

/* icons */
.ico{width:20px;height:20px;flex:none;fill:none;stroke:currentColor;stroke-width:2.6;stroke-linecap:round;stroke-linejoin:round;overflow:visible}
.ico.chev{width:22px;height:22px;margin-left:auto;color:var(--mut);transition:transform .45s var(--spring),color .25s}
.tile.on .chev{transform:rotate(180deg);color:var(--c)}
/* lock: shackle jiggles now and then, pops open when the tile opens or while opening */
.lock .body{fill:currentColor}
.lock .hole{stroke:var(--paper)}
.lock .shackle{transform-box:fill-box;transform-origin:100% 100%;transition:transform .5s var(--spring)}
.tile .lock .idle{animation:jiggle 7s ease-in-out 1.5s infinite}
.tile:hover .lock .shackle,.go:hover .lock .shackle{transform:translateY(-2px)}
.tile.on .lock .shackle,.go.busy .lock .shackle{transform:translateY(-3.5px) rotate(24deg)}
@keyframes jiggle{0%,86%,100%{transform:none}89%{transform:translateY(-3px)}92.5%{transform:none}95.5%{transform:translateY(-1.5px)}98%{transform:none}}
/* key: swings now and then, slides in and turns when the tile opens or while setting */
.key .idle{transform-origin:10px 16px}
.key .k{transform-box:fill-box;transform-origin:50% 50%;transition:transform .35s var(--spring)}
.tile .key .idle{animation:swing 7s ease-in-out 5s infinite}
.tile:hover .key .k,.go:hover .key .k{transform:translateX(2px)}
.tile.on .key .k{animation:turn 1s var(--ease)}
.go.busy .key .k{animation:turn 1s var(--ease) infinite}
@keyframes swing{0%,85%,100%{transform:none}88%{transform:rotate(-18deg)}92%{transform:rotate(11deg)}95.5%{transform:rotate(-5deg)}98%{transform:none}}
@keyframes turn{0%{transform:none}22%{transform:translateX(3px)}48%{transform:translateX(3px) scaleY(-1)}74%{transform:translateX(3px) scaleY(1)}100%{transform:none}}
.tile.on .idle{animation:none}
/* eye: blinks on hover, slash draws in when the key is visible */
.eye .lid{transform-box:fill-box;transform-origin:50% 50%}
.btn:hover .eye .lid,.peek:hover .eye .lid{animation:blink .45s ease}
.eye .slash{stroke-dasharray:30;stroke-dashoffset:30;transition:stroke-dashoffset .35s var(--ease)}
.shown .eye .slash{stroke-dashoffset:0}
@keyframes blink{0%,100%{transform:none}40%{transform:scaleY(.12)}}
/* copy: pages shrink away, check draws in */
.copy .pages{transform-box:fill-box;transform-origin:50% 50%;transition:transform .35s var(--spring),opacity .2s}
.copy .check{stroke-dasharray:28;stroke-dashoffset:28;transition:stroke-dashoffset .4s var(--ease)}
.btn:hover .copy .pages{transform:translate(1px,-1px)}
.done .copy .pages{transform:scale(.3);opacity:0}
.done .copy .check{stroke-dashoffset:0;transition-delay:.12s}
/* save, paste, new, burn */
.btn:hover .save .arrow{animation:drop .7s var(--ease)}
.go.busy .save .arrow{animation:drop .7s var(--ease) infinite}
@keyframes drop{40%{transform:translateY(4px)}}
.clip .line{stroke-dasharray:8}
.btn:hover .clip .line{animation:write .6s var(--ease)}
@keyframes write{from{stroke-dashoffset:8}}
.lbl-l{display:inline-flex;align-items:center;gap:12px}
.btn.mini{padding:5px 11px 5px 9px;gap:6px;border-radius:99px;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--mut)}
.btn.mini:hover{color:var(--txt);transform:none}
.btn.mini .ico{width:14px;height:14px;stroke-width:3}
.ico.regen{transition:transform .5s var(--spring)}
.btn:hover .ico.regen{transform:rotate(200deg)}
.busy .ico.regen{animation:spin .8s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.ico.plus{transition:transform .45s var(--spring)}
.btn:hover .ico.plus{transform:rotate(90deg)}
.flame path{transform-box:fill-box;transform-origin:50% 100%}
.btn:hover .flame path{animation:flicker .5s ease-in-out infinite alternate}
@keyframes flicker{0%{transform:none}50%{transform:scale(.92,1.08) skewX(-4deg)}100%{transform:scale(1.05,.95) skewX(3deg)}}

@media (max-width:560px){
 .tile{flex-direction:column;align-items:flex-start;gap:12px;padding:14px}
 .t-txt small{display:none}
 .tile .chev{position:absolute;top:14px;right:12px}
 .ico-wrap{width:48px;height:48px}
 .caret{left:30px}
 .drawer[data-side=own] .caret{left:calc(50% + 39px)}
 .drawer-card{padding:18px}
 .prow .btn,.pwrow .btn{flex:1}
 .pw{flex-basis:100%;font-size:18px;padding:14px 16px}
 .pw.hid{letter-spacing:.1em}
}
@media (hover:none){.hint{display:none}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition-duration:.01ms!important}}
</style>
</head>
<body>
<div class="wrap">
  <header class="brand"><div class="brand-txt"><h1>VAU<span>LT</span></h1><p class="sub">Drop text. Get a key. Nobody else gets in.</p></div><?= $logo ?></header>

  <section class="actions">
    <div class="tiles">
      <button type="button" class="tile" data-panel="open" aria-expanded="false" aria-controls="drawer" style="--c:var(--acc2)">
        <span class="ico-wrap"><?= icon('lock') ?></span>
        <span class="t-txt"><b>Open a vault</b><small>Have a key? Get your text back.</small></span>
        <?= icon('chev') ?>
      </button>
      <button type="button" class="tile" data-panel="own" aria-expanded="false" aria-controls="drawer" style="--c:var(--acc)">
        <span class="ico-wrap"><?= icon('key') ?></span>
        <span class="t-txt"><b>Set your own key</b><small>Swap the random key for yours.</small></span>
        <?= icon('chev') ?>
      </button>
    </div>

    <div class="drawer" id="drawer" data-side="open" role="region" aria-label="Vault actions" inert>
      <div class="drawer-clip">
        <div class="drawer-card">
          <i class="caret" aria-hidden="true"></i>

          <form method="post" class="panel" id="p-open">
            <?= $csrf ?><input type="hidden" name="action" value="open">
            <label class="ptitle" for="openpw">Enter or paste your key.</label>
            <div class="prow">
              <div class="field">
                <input id="openpw" type="password" name="openpw" placeholder="Your key" maxlength="<?= C('max_key_length') ?>" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" required>
                <button type="button" class="peek" aria-label="Show key"><?= icon('eye') ?></button>
              </div>
              <button type="button" class="btn" id="paste" hidden><?= icon('clip') ?><span>Paste</span></button>
              <button class="btn hot go" data-busy="Opening…"><?= icon('lock') ?><span>Open vault</span></button>
            </div>
            <p class="perr" role="alert"><?= $perr('open') ?></p>
            <p class="note" id="dirty-note" hidden>Unsaved text in the editor will be replaced.</p>
          </form>

          <form method="post" class="panel" id="p-own" hidden>
            <?= $csrf ?><input type="hidden" name="action" value="repw"><input type="hidden" name="text" id="carry" disabled>
            <label class="ptitle" for="newpw">Pick a key you'll remember.</label>
            <div class="prow">
              <div class="field">
                <input id="newpw" type="password" name="newpw" placeholder="At least <?= C('min_key_length') ?> characters" minlength="<?= C('min_key_length') ?>" maxlength="<?= C('max_key_length') ?>" autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck="false" required>
                <button type="button" class="peek" aria-label="Show key"><?= icon('eye') ?></button>
              </div>
              <button class="btn pri go" data-busy="Setting…" disabled><?= icon('key') ?><span>Set key</span></button>
            </div>
            <div class="meter" aria-hidden="true"><i id="bar"></i></div>
            <span class="mlabel" id="mlabel" aria-live="polite"></span>
            <p class="perr" role="alert"><?= $perr('own') ?></p>
            <p class="note warn">Your current text moves to the new key and the old key stops working. Weak keys can be guessed, so this is at your own risk.</p>
          </form>
        </div>
      </div>
    </div>
  <div class="keywrap" id="keywrap"><div class="kclip">
  <section class="card" id="keycard">
    <div class="lbl"><span class="lbl-l">Your key <button class="btn mini" id="regen" form="f-regen" title="Swap in a new random key. The current key stops working."><?= icon('regen') ?><span>New key</span></button></span> <span class="badge<?= $saved ? '' : ' off' ?>" id="badge"><?= $saved ? 'ACTIVE' : 'NOT SAVED YET' ?></span></div>
    <div class="pwrow">
      <div id="pw" class="pw hid" data-pw="<?= h($V['pw']) ?>" role="button" tabindex="0" title="Click to copy" aria-label="Your key. Click to copy."></div>
      <button type="button" class="btn" id="eye" aria-pressed="false"><?= icon('eye') ?><span>Show</span></button>
      <button type="button" class="btn pri" id="copy"><?= icon('copy') ?><span>Copy</span></button>
    </div>
  </section>
  </div></div>
  </section>

  <form method="post" class="card" id="textcard">
    <?= $csrf ?><input type="hidden" name="action" value="save">
    <label class="lbl" for="text">Your text <span class="dirty" id="dirty" hidden>Unsaved</span></label>
    <textarea id="text" name="text" placeholder="Type anything…" maxlength="<?= C('max_text_bytes') ?>"><?= h($text) ?></textarea>
    <div class="row">
      <button class="btn pri go" data-busy="Saving…"><?= icon('save') ?><span>Save to vault</span></button>
      <span class="hint">or press <kbd id="kbd">Ctrl S</kbd></span>
    </div>
  </form>

  <section class="card" id="filescard">
<?= $filesHtml ?>
  </section>

  <div class="foot">
    <form method="post" id="f-regen" hidden><?= $csrf ?><input type="hidden" name="action" value="regen"><input type="hidden" name="text" id="carry2" disabled></form>
    <form method="post" id="f-new"><?= $csrf ?><input type="hidden" name="action" value="new"><button class="btn"><?= icon('plus') ?><span>New vault</span></button></form>
    <form method="post" id="f-burn"><?= $csrf ?><input type="hidden" name="action" value="burn"><button class="btn bad"><?= icon('flame') ?><span>Burn this vault</span></button></form>
  </div>
  <p class="stats"><b><?= number_format($statVaults) ?></b> <?= $statVaults === 1 ? 'vault' : 'vaults' ?> hosted · <b><?= size_h($statBytes) ?></b> stored, encrypted</p>
  <p class="credit">Open source under the <a href="https://github.com/bondt/vault/blob/main/LICENSE" rel="noopener">MIT License</a> · <a href="https://github.com/bondt/vault" rel="noopener">github.com/bondt/vault</a></p>
</div>

<div id="toast" class="toast <?= $toastErr ? 'er' : 'ok' ?>" role="status" aria-live="polite" aria-atomic="true"><?= icon('tick') ?><?= icon('cross') ?><span><?= h($toast) ?></span></div>

<script>
(() => {
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const F = <?= json_encode(['saved' => $saved, 'panel' => $f['panel'], 'pulse' => $f['pulse'], 'min' => C('min_key_length'), 'unsaved' => $unsaved, 'filesLeft' => $filesLeft, 'bytesLeft' => $bytesLeft, 'poll' => C('files_refresh_seconds')]) ?>;
  /* Installable app: the service worker caches only fonts and icons, never the page or vault data */
  if ('serviceWorker' in navigator && window.isSecureContext) {
    addEventListener('load', () => navigator.serviceWorker.register('sw.js').catch(() => {}));
  }

  /* Header image follows the height of the title and tagline */
  const brand = $('.brand-txt');
  if (brand && $('.logo') && 'ResizeObserver' in window) {
    new ResizeObserver(() => brand.parentNode.style.setProperty('--hh', brand.offsetHeight + 'px')).observe(brand);
  }
  /* Toast messages */
  const toast = $('#toast'), toastText = $('span', toast);
  let tt;
  const say = (msg, bad = false) => {
    toast.classList.remove('show'); toast.classList.toggle('er', bad); toast.classList.toggle('ok', !bad);
    toastText.textContent = msg;
    requestAnimationFrame(() => requestAnimationFrame(() => toast.classList.add('show')));
    clearTimeout(tt); tt = setTimeout(() => toast.classList.remove('show'), bad ? 7000 : 4500);
  };
  toast.addEventListener('click', () => toast.classList.remove('show'));
  const once = (el, cls) => { el.classList.remove(cls); void el.offsetWidth; el.classList.add(cls); el.addEventListener('animationend', () => el.classList.remove(cls), { once: true }); };

  /* Your key: hidden by default, one click to copy */
  const pw = $('#pw'), eye = $('#eye'), cp = $('#copy');
  let real = pw.dataset.pw;
  let shown = false, ct;
  const render = () => {
    pw.textContent = shown ? real : '•'.repeat(Math.min(real.length, 20));
    pw.classList.toggle('hid', !shown);
    eye.classList.toggle('shown', shown);
    eye.setAttribute('aria-pressed', String(shown));
    $('span', eye).textContent = shown ? 'Hide' : 'Show';
  };
  const copyKey = async () => {
    try { await navigator.clipboard.writeText(real); }
    catch { const t = document.createElement('textarea'); t.value = real; t.style.cssText = 'position:fixed;opacity:0'; document.body.append(t); t.select(); document.execCommand('copy'); t.remove(); }
    cp.classList.add('done'); $('span', cp).textContent = 'Copied';
    clearTimeout(ct); ct = setTimeout(() => { cp.classList.remove('done'); $('span', cp).textContent = 'Copy'; }, 1600);
  };
  eye.onclick = () => { shown = !shown; render(); };
  cp.onclick = copyKey; pw.onclick = copyKey;
  pw.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); copyKey(); } };
  render();

  /* Tiles open one shared drawer */
  const drawer = $('#drawer'), card = $('.drawer-card'), tiles = $$('.tile'), keywrap = $('#keywrap');
  keywrap.addEventListener('transitionend', e => { if (e.target === keywrap && e.propertyName === 'grid-template-rows') keywrap.classList.remove('anim'); });
  const panels = { open: $('#p-open'), own: $('#p-own') };
  let cur = null;
  const show = name => {
    if (!name || name === cur) { cur = null; drawer.classList.remove('open'); drawer.inert = true; }
    else {
      cur = name; drawer.dataset.side = name; drawer.inert = false;
      for (const k in panels) panels[k].hidden = k !== name;
      drawer.classList.add('open');
      setTimeout(() => $('.field input', panels[name]).focus({ preventScroll: true }), 60);
    }
    if (keywrap.classList.contains('gone') !== !!cur) {
      keywrap.classList.add('anim'); keywrap.classList.toggle('gone', !!cur); keywrap.inert = !!cur;
      if (cur) { shown = false; render(); }
    }
    tiles.forEach(t => { const on = t.dataset.panel === cur; t.classList.toggle('on', on); t.setAttribute('aria-expanded', String(on)); });
  };
  tiles.forEach(t => t.addEventListener('click', () => show(t.dataset.panel)));
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && cur) { const t = $(`.tile[data-panel="${cur}"]`); show(null); t.focus(); }
  });

  /* Show/hide inside the key inputs */
  const peekReset = () => $$('.peek').forEach(b => { b.classList.remove('shown'); b.previousElementSibling.type = 'password'; b.setAttribute('aria-label', 'Show key'); });
  $$('.peek').forEach(b => b.addEventListener('click', () => {
    const i = b.previousElementSibling, on = i.type === 'password';
    i.type = on ? 'text' : 'password'; b.classList.toggle('shown', on); b.setAttribute('aria-label', on ? 'Hide key' : 'Show key'); i.focus();
  }));
  $$('.field input').forEach(i => i.addEventListener('input', () => { $('.perr', i.closest('.panel')).textContent = ''; }));

  /* Open: one-click paste */
  const paste = $('#paste'), openIn = $('#openpw'), openGo = $('#p-open .go');
  if (navigator.clipboard && navigator.clipboard.readText) {
    paste.hidden = false;
    paste.addEventListener('click', async () => {
      try {
        const t = (await navigator.clipboard.readText()).trim();
        if (t) { openIn.value = t; openIn.dispatchEvent(new Event('input')); openGo.focus(); once(openGo, 'ready'); } else openIn.focus();
      } catch { openIn.focus(); }
    });
  }

  /* Own key: live strength meter */
  const newIn = $('#newpw'), bar = $('#bar'), mlabel = $('#mlabel'), ownGo = $('#p-own .go');
  const LV = [['', 'var(--bad)'], ['Weak', 'var(--bad)'], ['Okay', 'var(--amber)'], ['Strong', 'var(--acc)'], ['Very strong', 'var(--acc)']];
  const rate = s => {
    if (s.length < F.min) return 0;
    const pool = (/[a-z]/.test(s) ? 26 : 0) + (/[A-Z]/.test(s) ? 26 : 0) + (/\d/.test(s) ? 10 : 0) + (/[^A-Za-z\d]/.test(s) ? 33 : 0);
    let bits = Math.log2(pool) * Math.min(s.length, new Set(s).size * 2);
    if (/pass|word|1234|qwer|asdf|abc|admin|letmein|secret|vault|love/i.test(s)) bits -= 20;
    return bits < 45 ? 1 : bits < 65 ? 2 : bits < 90 ? 3 : 4;
  };
  const meter = () => {
    const s = newIn.value.trim(), l = rate(s), left = F.min - s.length;
    bar.style.width = (l ? l * 25 : Math.min(s.length / F.min, 1) * 20) + '%';
    bar.style.backgroundColor = LV[l][1];
    mlabel.textContent = !s ? `At least ${F.min} characters` : l ? LV[l][0] : `${left} more character${left === 1 ? '' : 's'}`;
    mlabel.style.color = s ? LV[l][1] : '';
    ownGo.disabled = l === 0;
  };
  newIn.addEventListener('input', meter); meter();

  /* Unsaved-text tracking */
  const ta = $('#text'), dirtyTag = $('#dirty'), dirtyNote = $('#dirty-note');
  let dirty = false, leaving = false;
  const markDirty = () => { dirty = F.unsaved || ta.value !== ta.defaultValue; dirtyTag.hidden = dirtyNote.hidden = !dirty; };
  ta.addEventListener('input', markDirty); markDirty();

  /* Every form is sent in the background: the page never reloads */
  const badge = $('#badge'), filesCard = $('#filescard');
  const canFetch = !!(window.FormData && window.XMLHttpRequest);
  let busy = false, gen = 0, lastFiles = null;
  const working = (btn, on, text) => {
    if (!btn) return;
    const s = $('span', btn);
    if (s && on) { btn.dataset.label = s.textContent; s.textContent = text || btn.dataset.busy || s.textContent; }
    else if (s && btn.dataset.label) s.textContent = btn.dataset.label;
    btn.classList.toggle('busy', on); btn.disabled = on;
  };
  // Sends a form (XHR, so uploads can report progress). Resolves with the server's answer, or null if it couldn't be reached.
  // Without a form it asks for the current state instead (the background files check).
  const send = (form, progress) => new Promise(done => {
    const x = new XMLHttpRequest();
    x.open(form ? 'POST' : 'GET', location.pathname + (form ? '' : '?poll'));
    x.setRequestHeader('X-Vault', 'fetch');
    x.responseType = 'json';
    if (progress) x.upload.onprogress = e => { if (e.lengthComputable) progress(e.loaded / e.total); };
    x.onload = () => done(x.status === 200 && x.response && typeof x.response === 'object' ? x.response : null);
    x.onerror = x.onabort = x.ontimeout = () => done(null);
    x.send(form ? new FormData(form) : null);
  });
  // Shows the state the server answered with. `sent` is the editor text that went along, if any.
  const apply = (r, sent) => {
    if (r.pw !== real) { real = pw.dataset.pw = r.pw; shown = false; render(); }   // a new key starts hidden
    F.saved = r.saved; badge.classList.toggle('off', !r.saved); badge.textContent = r.saved ? 'ACTIVE' : 'NOT SAVED YET';
    filesCard.innerHTML = lastFiles = r.files; F.filesLeft = r.filesLeft; F.bytesLeft = r.bytesLeft;
    $$('input[name=csrf]').forEach(i => { i.value = r.csrf; });   // after the files card, so its forms get it too
    if ('text' in r) { ta.value = ta.defaultValue = r.text; F.unsaved = false; }   // opened, new or burned vault
    else if (r.expired) F.unsaved = ta.value !== '';                               // session ran out: the text isn't in any vault
    else if (!r.err && sent !== undefined) { ta.defaultValue = sent; F.unsaved = false; }   // text typed meanwhile stays unsaved
    markDirty();
    if (r.err && panels[r.panel]) { $('.perr', panels[r.panel]).textContent = r.err; once(card, 'shake'); }
    else if (r.err) say(r.err, true);
    else if (r.msg) say(r.msg);
    const el = !r.err && { key: '#keycard', text: '#textcard', files: '#filescard' }[r.pulse];
    if (el) once($(el), 'pulse');
  };
  const run = async (form, { btn, busyText, sent, progress } = {}) => {
    if (busy) return null;
    busy = true; gen++; working(btn, true, busyText);
    const r = await send(form, progress);
    working(btn, false);
    busy = false;
    if (!r) { say("Couldn't reach the server. Please try again.", true); return null; }
    apply(r, sent);
    return r;
  };
  const act = async f => {
    const sent = ta.value;
    if (f.id === 'textcard') return run(f, { btn: $('.go', f), sent });
    if (f.id === 'f-regen') { await run(f, { btn: $('#regen'), busyText: 'Making…', sent }); $('#carry2').disabled = true; return; }
    if (f.id === 'p-own') {
      const r = await run(f, { btn: ownGo, sent });
      $('#carry').disabled = true;
      if (r && !r.err) { newIn.value = ''; peekReset(); show(null); }   // close the panel: the key card comes back
      return meter();
    }
    if (f.id === 'p-open') {
      const r = await run(f, { btn: openGo });
      if (r && !r.err) { openIn.value = ''; peekReset(); show(null); }
      return;
    }
    if (f.id === 'f-new') return run(f, { btn: $('button', f), busyText: 'Starting…' });
    if (f.id === 'f-burn') return run(f, { btn: $('button', f), busyText: 'Burning…' });
    if (f.classList.contains('fdel')) return run(f, { btn: $('button', f) });
  };

  document.addEventListener('submit', e => {
    const f = e.target;
    if (f.id === 'f-burn' && !confirm('Burn this vault? The text will be deleted for good.')) return e.preventDefault();
    if (f.id === 'f-new' && dirty && !confirm('You have unsaved text. Start a new vault anyway?')) return e.preventDefault();
    if (f.id === 'f-regen' && F.saved && !confirm('Make a new key? The current key will stop working.')) return e.preventDefault();
    if (f.classList.contains('fdel') && !confirm('Delete this file for good?')) return e.preventDefault();
    const carry = { 'p-own': '#carry', 'f-regen': '#carry2' }[f.id];
    if (carry) { const c = $(carry); c.disabled = false; c.value = ta.value; }   // unsaved editor text comes along
    if (!canFetch) { leaving = true; working($('.go', f), true); return; }       // very old browsers: a normal form post
    e.preventDefault();
    act(f);
  });
  addEventListener('beforeunload', e => { if (dirty && !leaving) { e.preventDefault(); e.returnValue = ''; } });
  addEventListener('pageshow', e => {
    if (!e.persisted) return;
    leaving = false;
    $$('.go.busy').forEach(b => { b.classList.remove('busy'); b.disabled = false; $('span', b).textContent = b.dataset.label; });
    meter(); markDirty();
  });

  /* Ctrl/Cmd + S saves */
  $('#kbd').textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ S' : 'Ctrl S';
  document.addEventListener('keydown', e => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') { e.preventDefault(); $('#textcard').requestSubmit(); }
  });

  /* File uploads: pick or drop, check limits in the browser, then send with progress.
     The files card is replaced after every action, so its events are handled here at the document. */
  const upload = async list => {
    const files = [...list], drop = $('#drop'), upErr = $('#uperr'), fin = $('#fileinput');
    if (!files.length || !drop || busy) return;
    const size = files.reduce((a, f) => a + f.size, 0), mb = b => (b / 1048576).toFixed(1);
    if (files.length > F.filesLeft) { upErr.textContent = `Only ${F.filesLeft} more upload${F.filesLeft === 1 ? '' : 's'} allowed in this vault.`; return; }
    if (size > F.bytesLeft) { upErr.textContent = `That's ${mb(size)} MB, but only ${mb(F.bytesLeft)} MB is left in this vault.`; return; }
    if (fin.files !== list) { const dt = new DataTransfer(); files.forEach(f => dt.items.add(f)); fin.files = dt.files; }
    const label = $('.drop-t', drop), before = label.innerHTML, n = `${files.length} file${files.length === 1 ? '' : 's'}`;
    upErr.textContent = '';
    drop.classList.add('busy');
    label.innerHTML = `<b>Uploading ${n}…</b> (${mb(size)} MB)`;
    const c = $('#carry3'); c.disabled = false; c.value = ta.value;   // unsaved editor text is saved along
    if (!canFetch) { leaving = true; return $('#f-up').submit(); }
    const r = await run($('#f-up'), { sent: ta.value, progress: p => { $('b', label).textContent = p < 1 ? `Uploading ${n}… ${Math.round(p * 100)}%` : 'Encrypting…'; } });
    if (!r) { drop.classList.remove('busy'); label.innerHTML = before; c.disabled = true; fin.value = ''; }   // card wasn't replaced: put it back
  };
  const dropOf = e => e.target.closest && e.target.closest('#drop');
  document.addEventListener('change', e => { if (e.target.id === 'fileinput') upload(e.target.files); });
  document.addEventListener('keydown', e => { if (e.target.id === 'drop' && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); $('#fileinput').click(); } });
  ['dragenter', 'dragover'].forEach(t => document.addEventListener(t, e => { const d = dropOf(e); if (d) { e.preventDefault(); d.classList.add('over'); } }));
  document.addEventListener('dragleave', e => { const d = dropOf(e); if (d && !d.contains(e.relatedTarget)) d.classList.remove('over'); });
  document.addEventListener('drop', e => { const d = dropOf(e); if (d) { e.preventDefault(); d.classList.remove('over'); upload(e.dataTransfer.files); } });
  document.addEventListener('click', e => { if (e.target.closest && e.target.closest('.dl')) { leaving = true; setTimeout(() => { leaving = false; }, 1500); } });

  /* Files added or deleted on another device show up by themselves: the page asks every few seconds while it's in view */
  let polling = false;
  const poll = async () => {
    if (!F.poll || !canFetch || busy || polling || document.hidden || $('#drop.over, #drop.busy')) return;
    polling = true;
    const at = gen, r = await send(null);
    polling = false;
    if (!r || busy || gen !== at) return;   // an action ran meanwhile: its own answer is newer
    if (r.expired) {   // idle too long: the server locked the vault, so the page shows that now instead of on the next click
      if (!dirty) ta.value = ta.defaultValue = '';
      r.msg = dirty ? 'You were away for a while, so the vault was locked. Your unsaved text is still in the editor: saving it now creates a new vault with a new key.'
                    : r.msg || 'You were away for a while, so the vault was locked. Open it again with your key.';
    } else if (r.files === lastFiles && r.saved === F.saved && r.pw === real && !r.msg && !r.err) return;
    const changed = lastFiles !== null && (r.filesLeft !== F.filesLeft || r.bytesLeft !== F.bytesLeft);   // files came or went, not just a countdown
    apply(r);
    if (changed && !r.expired) once(filesCard, 'pulse');
  };
  if (F.poll) setInterval(poll, F.poll * 1000);
  addEventListener('online', poll);
  addEventListener('pageshow', e => { if (e.persisted) poll(); });

  /* Hide everything again when the tab goes to the background, check for new files when it comes back */
  document.addEventListener('visibilitychange', () => { if (document.hidden) { shown = false; render(); peekReset(); } else poll(); });

  /* Feedback from the last action */
  if (toastText.textContent) say(toastText.textContent, toast.classList.contains('er'));
  if (F.panel) { show(F.panel); setTimeout(() => once(card, 'shake'), 350); }
  if (F.pulse) { const el = $({ key: '#keycard', text: '#textcard', files: '#filescard' }[F.pulse] || '#textcard'); el.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); once(el, 'pulse'); }
})();
</script>
</body>
</html>
