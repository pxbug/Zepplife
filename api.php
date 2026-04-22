<?php
session_start();
header('Content-Type: application/json; charset=utf-8');

$REMOTE_API = 'https://steps.api.030101.xyz/api';
$RATE_LIMIT_SECONDS = 3;
$TOKEN_TTL = 300;
$KEY_DIR = __DIR__ . '/keys';
$PRIVATE_KEY_FILE = $KEY_DIR . '/private.pem';
$PUBLIC_KEY_FILE = $KEY_DIR . '/public.pem';

if (!is_dir($KEY_DIR)) {
    @mkdir($KEY_DIR, 0700, true);
}
if (!file_exists($PRIVATE_KEY_FILE) || !file_exists($PUBLIC_KEY_FILE)) {
    $res = openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    if ($res === false) {
        json_out(['ok' => false, 'error' => 'Failed to generate keys'], 500);
    }
    openssl_pkey_export($res, $privPem);
    $pubKeyDetails = openssl_pkey_get_details($res);
    $pubPem = $pubKeyDetails['key'] ?? null;
    if ($privPem && $pubPem) {
        file_put_contents($PRIVATE_KEY_FILE, $privPem);
        file_put_contents($PUBLIC_KEY_FILE, $pubPem);
        @chmod($PRIVATE_KEY_FILE, 0600);
    } else {
        json_out(['ok' => false, 'error' => 'Key generation error'], 500);
    }
}

function json_out($data, $code = 200) {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}
function text_out($text, $code = 200) {
    http_response_code($code);
    header('Content-Type: text/plain; charset=utf-8');
    echo $text;
    exit;
}

$ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
if (!isset($_SESSION['rate_last'])) $_SESSION['rate_last'] = [];
$last = $_SESSION['rate_last'][$ip] ?? 0;
if (time() - $last < $RATE_LIMIT_SECONDS) {
    json_out(['ok' => false, 'error' => 'Too many requests'], 429);
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['action']) && $_GET['action'] === 'token') {
    $token = bin2hex(random_bytes(24));
    $_SESSION['csrf_token'] = $token;
    $_SESSION['csrf_token_time'] = time();
    json_out(['ok' => true, 'token' => $token]);
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && isset($_GET['action']) && $_GET['action'] === 'pubkey') {
    if (file_exists($PUBLIC_KEY_FILE)) {
        $pub = file_get_contents($PUBLIC_KEY_FILE);
        json_out(['ok' => true, 'pubkey' => $pub]);
    } else {
        json_out(['ok' => false, 'error' => 'Public key missing'], 500);
    }
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_out(['ok' => false, 'error' => 'Method not allowed. Use POST or GET?action=token'], 405);
}

if (isset($_SERVER['HTTP_ORIGIN'])) {
    $origin = $_SERVER['HTTP_ORIGIN'];
    $host = (isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on' ? 'https' : 'http') . '://' . $_SERVER['HTTP_HOST'];
    if (strpos($origin, $host) !== 0) {
        json_out(['ok' => false, 'error' => 'Invalid origin'], 403);
    }
}

$postedToken = $_POST['csrf_token'] ?? '';
if (empty($_SESSION['csrf_token']) || empty($postedToken) || !hash_equals($_SESSION['csrf_token'], $postedToken)) {
    json_out(['ok' => false, 'error' => 'Invalid or missing CSRF token'], 403);
}
if (isset($_SESSION['csrf_token_time']) && time() - $_SESSION['csrf_token_time'] > $TOKEN_TTL) {
    json_out(['ok' => false, 'error' => 'CSRF token expired'], 403);
}

$wrappedKey_b64 = $_POST['wrappedKey'] ?? '';
if ($wrappedKey_b64) {
    $iv_b64 = $_POST['iv'] ?? '';
    $ct_b64 = $_POST['ciphertext'] ?? '';
    $tag_b64 = $_POST['tag'] ?? '';
    if (!$iv_b64 || !$ct_b64 || !$tag_b64) {
        json_out(['ok' => false, 'error' => 'Missing encrypted fields'], 400);
    }
    $wrapped = base64_decode($wrappedKey_b64);
    $iv = base64_decode($iv_b64);
    $ciphertext = base64_decode($ct_b64);
    $tag = base64_decode($tag_b64);
    $privPem = file_get_contents($PRIVATE_KEY_FILE);
    $priv = openssl_pkey_get_private($privPem);
    if (!$priv) json_out(['ok'=>false,'error'=>'Server private key load failed'],500);
    $ok = openssl_private_decrypt($wrapped, $aesKey, $priv, OPENSSL_PKCS1_OAEP_PADDING);
    if (!$ok || empty($aesKey)) {
        json_out(['ok'=>false,'error'=>'Failed to unwrap key'], 400);
    }
    $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $aesKey, OPENSSL_RAW_DATA, $iv, $tag);
    if ($plain === false) {
        json_out(['ok'=>false,'error'=>'Failed to decrypt payload'], 400);
    }
    $data = json_decode($plain, true);
    if (!is_array($data)) json_out(['ok'=>false,'error'=>'Invalid payload JSON'],400);
    $account = isset($data['account']) ? trim($data['account']) : '';
    $password = isset($data['password']) ? $data['password'] : '';
    $steps = isset($data['steps']) ? $data['steps'] : '';
} else {
    $account = isset($_POST['account']) ? trim($_POST['account']) : '';
    $password = isset($_POST['password']) ? $_POST['password'] : '';
    $steps = isset($_POST['steps']) ? $_POST['steps'] : '';
}
if ($account === '' || $password === '' || $steps === '') {
    json_out(['ok' => false, 'error' => 'Missing required parameters (account/password/steps).'], 400);
}
if (!is_numeric($steps) || intval($steps) < 0) {
    json_out(['ok' => false, 'error' => 'Invalid steps. Must be a non-negative integer.'], 400);
}
$steps = (int)$steps;

$_SESSION['rate_last'][$ip] = time();
$query = http_build_query([
    'account' => $account,
    'password' => $password,
    'steps' => $steps,
]);
$url = $REMOTE_API . '?' . $query;
$ch = curl_init($url);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_TIMEOUT, 15);
curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);

$resp = curl_exec($ch);
$err = curl_error($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

if ($resp === false) {
    json_out(['ok' => false, 'error' => 'Upstream request failed', 'detail' => $err], 502);
}

$decoded = json_decode($resp, true);
$responsePayload = $decoded !== null ? $decoded : ['raw' => $resp];

unset($_SESSION['csrf_token'], $_SESSION['csrf_token_time']);
// If upstream returned structured error, extract plain message
$isErrorPayload = false;
$plainMessage = '';
if (is_array($responsePayload)) {
    if ((isset($responsePayload['status']) && $responsePayload['status'] === 'error') || isset($responsePayload['error'])) {
        $isErrorPayload = true;
        if (isset($responsePayload['message'])) $plainMessage = $responsePayload['message'];
        elseif (isset($responsePayload['error'])) $plainMessage = is_string($responsePayload['error']) ? $responsePayload['error'] : json_encode($responsePayload['error'], JSON_UNESCAPED_UNICODE);
        else $plainMessage = json_encode($responsePayload, JSON_UNESCAPED_UNICODE);
    } elseif (isset($responsePayload['message']) && !isset($responsePayload['status'])) {
        $isErrorPayload = true;
        $plainMessage = $responsePayload['message'];
    }
}

if (!empty($wrappedKey_b64) && !empty($aesKey)) {
    // encrypted client: encrypt plain message if error, else encrypt full JSON response
    $toEncrypt = $isErrorPayload ? $plainMessage : json_encode($responsePayload, JSON_UNESCAPED_UNICODE);
    $iv2 = random_bytes(12);
    $tag2 = '';
    $cipher2 = openssl_encrypt($toEncrypt, 'aes-256-gcm', $aesKey, OPENSSL_RAW_DATA, $iv2, $tag2);
    if ($cipher2 === false) {
        text_out('Failed to encrypt response', 500);
    }
    json_out([
        'ok' => ($httpCode >= 200 && $httpCode < 300),
        'status' => $httpCode,
        'encrypted' => true,
        'ciphertext' => base64_encode($cipher2),
        'iv' => base64_encode($iv2),
        'tag' => base64_encode($tag2),
    ]);
} else {
    // non-encrypted client: if upstream returned error payload, return plain text message
    if ($isErrorPayload) {
        text_out($plainMessage, $httpCode);
    }
    json_out([
        'ok' => ($httpCode >= 200 && $httpCode < 300),
        'status' => $httpCode,
        'response' => $responsePayload,
    ]);
}

?>

