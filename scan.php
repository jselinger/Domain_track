<?php
require __DIR__ . '/bootstrap.php';
require __DIR__ . '/collector.php';
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function reply($status, $data)
{
    http_response_code($status);
    echo j($data);
    exit;
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    reply(405, ['message' => 'POST required']);
}
$u = user();
if (!$u) {
    reply(401, ['message' => 'Login required']);
}
if (!is_string($_POST['csrf'] ?? null) || !hash_equals(csrf(), $_POST['csrf'])) {
    reply(403, ['message' => 'Invalid request token']);
}
$id = filter_var($_POST['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
if (!$id) {
    reply(400, ['message' => 'Invalid domain']);
}
$d = q('SELECT * FROM DNS_domains WHERE id=?', [$id])->fetch();
if (!$d || !allowed($u, $d['tenant_id'])) {
    reply(404, ['message' => 'Domain not found']);
}
if (!$d['active']) {
    reply(409, ['message' => 'Enable this domain before scanning']);
}
session_write_close();
if (!q("SELECT GET_LOCK('DNS_tracker_cron',0)")->fetchColumn()) {
    reply(409, ['message' => 'Another scan is running. Try again shortly.']);
}
$status = 200;
$result = [];
try {
    $d = q('SELECT * FROM DNS_domains WHERE id=?', [$id])->fetch();
    if (!$d || !allowed($u, $d['tenant_id']) || !$d['active']) {
        $status = 409;
        $result = ['message' => 'Domain is no longer available for scanning'];
    } else {
        $dns = scanDNS($d);
        $rdap = true;
        try {
            scanRDAP($d);
        } catch (Throwable $ex) {
            $rdap = false;
            q('INSERT INTO DNS_logs(domain_id,message) VALUES(?,?)', [$id, 'Manual RDAP: ' . $ex->getMessage()]);
        }
        $result = ['success' => $dns['failed'] === 0 && $rdap, 'dns' => $dns, 'rdap' => $rdap, 'message' => 'DNS: ' . ($dns['checked'] - $dns['failed']) . '/' . $dns['checked'] . ' queries successful; ' . $dns['pending'] . ' awaiting change confirmation. RDAP: ' . ($rdap ? 'successful':'failed; see logs') . '.'];
    }
} catch (Throwable $ex) {
    error_log('Domain Tracker manual scan: ' . $ex->getMessage());
    $status = 500;
    $result = ['message' => 'Scan failed. Check PHP error log. Some results may have been saved.'];
} finally {
    q("SELECT RELEASE_LOCK('DNS_tracker_cron')");
}
reply($status, $result);
