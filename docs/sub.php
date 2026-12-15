<?php
// sub.php - your own subscription script for AJK VPN (no panel needed).
// Put it on any PHP host. In the app:  https://yourdomain.com/sub.php?token=USER1&hwid={hwid}
declare(strict_types=1);
header('Content-Type: text/plain; charset=utf-8');

$TITLE = 'My Provider';                      // folder name in the app (Profile-Title)
$DATA  = __DIR__ . '/sub_data';              // writable folder for device lists (block it from the web)

// token => expiry (unix seconds, 0 = none), max devices, lock (true = encrypt links to the device, ajk://L2.…), links (plain ajk://)
$USERS = [
    'USER1' => [
        'exp'         => 1798761600,
        'max_devices' => 2,
        'lock'        => true,
        'links'       => [
            'ajk://SECRET@host1.example.com:443?type=ws&security=tls&path=%2Fajk#Server%201',
            'ajk://SECRET@host2.example.com:443?type=ws&security=tls&path=%2Fajk#Server%202',
        ],
    ],
];

function out(int $code, string $msg): void { http_response_code($code); echo $msg; exit; }
function b64u(string $b): string { return rtrim(strtr(base64_encode($b), '+/', '-_'), '='); }
function b64u_d(string $s): string { return (string)base64_decode(strtr($s, '-_', '+/')); }

// Lock one link to a device: ajk://L2.<b64url( ephemeral pubkey DER[91] | nonce[12] | AES-256-GCM ciphertext+tag )>
// ECDH(P-256) with the device public key from the app (x-pubkey) -> HKDF-SHA256(info "AJK-L2") -> AES-256-GCM (AAD "AJK-L2").
// Only that install can read it. No key from the app and no app rebuild needed.
function ajk_lock(string $link, string $pubB64u): ?string {
    $der = b64u_d($pubB64u);
    if (strlen($der) !== 91) return null;
    $dev = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n");
    $eph = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
    if (!$dev || !$eph) return null;
    $shared = openssl_pkey_derive($dev, $eph, 32);
    if ($shared === false) return null;
    $key    = hash_hkdf('sha256', $shared, 32, 'AJK-L2', '');
    $d      = openssl_pkey_get_details($eph);
    $ephDer = base64_decode(preg_replace('/-----[A-Z ]+-----|\s/', '', $d['key']));
    $nonce  = random_bytes(12);
    $tag    = '';
    $ct     = openssl_encrypt($link, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, 'AJK-L2', 16);
    if ($ct === false) return null;
    return 'ajk://L2.' . b64u($ephDer . $nonce . $ct . $tag);
}

$token = preg_replace('/[^A-Za-z0-9_-]/', '', (string)($_GET['token'] ?? ''));
$user  = $USERS[$token] ?? null;
if ($user === null) out(404, 'Invalid subscription');

// the app sends its device ID in the x-hwid header (and in {hwid} of the URL)
$hwid = (string)($_SERVER['HTTP_X_HWID'] ?? ($_GET['hwid'] ?? ''));
if (!preg_match('/^AJK-[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/', $hwid)) out(403, 'Device not allowed');

// device limit: remember every hwid per token, refuse a new one over the limit
if (!is_dir($DATA)) @mkdir($DATA, 0750, true);
$fh = fopen("$DATA/$token.json", 'c+');
if (!$fh) out(500, 'Server error');
flock($fh, LOCK_EX);
$devices = json_decode((string)stream_get_contents($fh), true);
if (!is_array($devices)) $devices = [];
if (!in_array($hwid, $devices, true)) {
    if (count($devices) >= (int)$user['max_devices']) {
        flock($fh, LOCK_UN); fclose($fh);
        out(403, 'Device limit reached');       // the app shows this text
    }
    $devices[] = $hwid;
    ftruncate($fh, 0); rewind($fh); fwrite($fh, json_encode($devices));
}
flock($fh, LOCK_UN); fclose($fh);

$exp = (int)$user['exp'];
header('Profile-Title: base64:' . base64_encode($TITLE));
if ($exp > 0) header("Subscription-Userinfo: expire=$exp");

if ($exp > 0 && time() >= $exp) {
    // expired: ONE text-only link (notice=1); the app shows it in red and updates again later
    $name = rawurlencode('Subscription expired · ' . date('j M Y', $exp));
    echo "ajk://expired@expired.invalid:80?type=ws&security=none&path=%2Fajk&lock=1&notice=1&exp=$exp#$name";
    exit;
}

$links = $user['links'];
if (!empty($user['lock'])) {
    // the app sends its device public key in the x-pubkey header (and in {pubkey} of the URL)
    $pub = (string)($_SERVER['HTTP_X_PUBKEY'] ?? ($_GET['pubkey'] ?? ''));
    if ($pub === '') out(403, 'Update the app');
    $locked = [];
    foreach ($links as $l) {
        $x = ajk_lock($l, $pub);
        if ($x === null) out(500, 'Cannot lock links');
        $locked[] = $x;
    }
    $links = $locked;
}
echo implode("\n", $links);
