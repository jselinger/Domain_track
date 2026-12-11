<?php
require 'bootstrap.php';
require_once __DIR__ . '/dns-types.php';
$u = user();
if (!$u) {
    http_response_code(403);
    exit;
}
if (($_GET['format'] ?? '') === 'records') {
    header('Content-Type: text/csv');
    header('Content-Disposition: attachment; filename="dns-records.csv"');
    $f = fopen('php://output', 'w');
    fputcsv($f, ['Domain', 'Host', 'Type', 'Records', 'Checked UTC'], ',', '"', '');
    foreach (q('SELECT d.name,d.tenant_id,r.host,r.type,r.records,r.checked FROM DNS_records r JOIN DNS_domains d ON d.id=r.domain_id WHERE JSON_LENGTH(r.records)>0') as $r) {
        if (allowed($u, $r['tenant_id'])) {
            fputcsv($f, array_map(fn($v) => preg_match('/^[=+@\-\t\r]/', (string)$v) ? "'" . $v:$v, [$r['name'], $r['host'], dns_type_name($r['type']), dns_record_text($r['records']), $r['checked']]), ',', '"', '');
        }
    }
    exit;
}
header('Content-Type: text/csv');
header('Content-Disposition: attachment; filename="domains.csv"');
$f = fopen('php://output', 'w');
fputcsv($f, ['Domain', 'Tenant ID', 'Registrar', 'Expiration'], ',', '"', '');
foreach (q('SELECT * FROM DNS_domains') as $d) {
    if (allowed($u, $d['tenant_id'])) {
        fputcsv($f, array_map(fn($v) => preg_match('/^[=+@\-\t\r]/', (string)$v) ? "'" . $v:$v, [$d['name'], $d['tenant_id'], $d['registrar'], $d['expires']]), ',', '"', '');
    }
}
