<?php
require 'bootstrap.php';
require_once __DIR__ . '/dns-types.php';
header('Content-Type: application/json');
$h = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
$u = preg_match('/^Bearer ([a-f0-9]{64})$/i', $h, $m) ? q('SELECT * FROM DNS_users WHERE api_hash=? AND verified=1', [hash('sha256', $m[1])])->fetch():false;
if (!$u) {
    http_response_code(401);
    exit(j(['error' => 'Bearer token required']));
}
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    exit(j(['error' => 'Read only']));
}
if (isset($_GET['id'])) {
    $d = q('SELECT * FROM DNS_domains WHERE id=?', [(int)$_GET['id']])->fetch();
    if (!$d || !allowed($u, $d['tenant_id'])) {
        http_response_code(404);
        exit(j(['error' => 'Not found']));
    }
    echo j(['domain' => $d, 'records' => array_map(function ($r) {
        $r['type_name'] = dns_type_name($r['type']); return $r;
    }, q('SELECT * FROM DNS_records WHERE domain_id=? AND JSON_LENGTH(records)>0', [$d['id']])->fetchAll())]);
} else echo j(['domains' => array_values(array_filter(q('SELECT id,tenant_id,name,registrar,expires,dns_at FROM DNS_domains')->fetchAll(), fn($d) => allowed($u, $d['tenant_id'])))]);
