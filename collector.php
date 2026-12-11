<?php
require_once __DIR__ . '/dns-types.php';

function fetchjson($url, $accept = 'application/json')
{
    global $c;
    $h = curl_init($url);
    curl_setopt_array($h, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $c['timeout'], CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_HTTPHEADER => ['Accept: ' . $accept], CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_FOLLOWLOCATION => false]);
    $raw = curl_exec($h);
    $status = curl_getinfo($h, CURLINFO_RESPONSE_CODE);
    curl_close($h);
    if ($status !== 200 || $raw === false) {
        throw new RuntimeException('HTTP lookup failed: ' . $status);
    }
    return json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
}

function cached($key, $url)
{
    $r = q('SELECT * FROM DNS_cache WHERE cache_key=?', [$key])->fetch();
    if ($r && strtotime($r['updated'] . ' UTC') > time() - 86400) {
        return json_decode($r['value'], true);
    }
    try {
        $v = fetchjson($url);
        q('REPLACE INTO DNS_cache VALUES(?,?,UTC_TIMESTAMP())', [$key, j($v)]);
        return $v;
    } catch (Throwable $ex) {
        if ($r) {
            return json_decode($r['value'], true);
        }
        throw $ex;
    }
}

function inrange($ip, $cidr)
{
    [$net, $n] = explode('/', $cidr);
    $a = inet_pton($ip);
    $b = inet_pton($net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false;
    }
    for ($i = 0; $i < (int)$n; $i++) {
        if ((ord($a[intdiv($i, 8)])&(128>>($i % 8))) !== (ord($b[intdiv($i, 8)])&(128>>($i % 8)))) {
            return false;
        }
    }
    return true;
}

function cloudflare($records)
{
    if (!$records) {
        return false;
    }
    try {
        $r = cached('cloudflare', 'https://api.cloudflare.com/client/v4/ips')['result'];
        $ranges = array_merge($r['ipv4_cidrs'], $r['ipv6_cidrs']);
        foreach ($records as $ip) {
            $ok = false;
            foreach ($ranges as $range)if (inrange($ip, $range)) {
                $ok = true;
                break;
            }
            if (!$ok) {
                return false;
            }
        }
        return true;
    } catch (Throwable $e) {
        return false;
    }
}

// Use the configured DNS-over-HTTPS resolver for bounded PTR lookups.
function aws_accelerator_ip(string $ip): bool
{
    global $c;
    static $cache = [];

    if (array_key_exists($ip, $cache)) {
        return $cache[$ip];
    }

    $packed = inet_pton($ip);
    if ($packed === false) {
        return false;
    }

    if (strlen($packed) === 4) {
        $name = implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa';
    } else {
        $name = implode('.', array_reverse(str_split(bin2hex($packed)))) . '.ip6.arpa';
    }

    try {
        $response = fetchjson(
            $c['doh'] . '?' . http_build_query(['name' => $name, 'type' => 12]),
            'application/dns-json'
        );

        if (($response['Status'] ?? -1) !== 0 || !empty($response['TC'])) {
            return $cache[$ip] = false;
        }

        $found = false;
        foreach ($response['Answer'] ?? [] as $answer) {
            if (($answer['type'] ?? null) !== 12 ||
                strtolower(rtrim($answer['name'] ?? '', '.')) !== $name) {
                continue;
            }

            $target = strtolower(rtrim($answer['data'] ?? '', '.'));
            if ($target !== 'awsglobalaccelerator.com' &&
                !str_ends_with($target, '.awsglobalaccelerator.com')) {
                return $cache[$ip] = false;
            }
            $found = true;
        }

        return $cache[$ip] = $found;
    } catch (Throwable $e) {
        // Failed PTR lookups must never suppress a change.
        return $cache[$ip] = false;
    }
}

function aws_accelerator_rotation(int $type, array $old, array $new): bool
{
    if (!in_array($type, [1, 28], true) || !$old || !$new) {
        return false;
    }

    foreach (array_unique(array_merge($old, $new)) as $ip) {
        if (!aws_accelerator_ip($ip)) {
            return false;
        }
    }

    return true;
}

function classify($type, $old, $new, $policy)
{
    if ($policy === 'disabled') {
        return ['ignored', 'Monitoring disabled'];
    }
    if ($type === 6) {
        return ['informational', 'SOA changed'];
    }
    if ($policy === 'availability' && $new) {
        return ['informational', 'Availability only'];
    }
    if (in_array($type, [1, 28]) && $old && $new) {
        if ($policy === 'dynamic') {
            return ['expected', 'Dynamic IP policy'];
        }
        if ($policy === 'auto' && cloudflare($old) && cloudflare($new)) {
            return ['expected', 'Cloudflare IP rotation'];
        }
    }
    return ['warning', 'Confirmed DNS change'];
}

function alert($id, $key, $message)
{
    q('INSERT IGNORE INTO DNS_alerts(domain_id,event_key,message) VALUES(?,?,?)', [$id, hash('sha256', $id . ':' . $key), $message]);
}

function scanDNS($d)
{
    global $c;
    $failed = 0;
    $checked = 0;
    $pendingCount = 0;
    $hosts = [$d['name'] => ['1,28,2,15,16,6,257,43,48,65,64,5,35', $d['policy']]];
    foreach (['www', 'mail', 'smtp', 'autodiscover', 'autoconfig', 'webmail', 'vpn', 'remote', 'mta-sts'] as $h) {
        $hosts[$h . '.' . $d['name']] = ['1,28,5', $d['policy']];
    }
    foreach (['_dmarc', '_mta-sts', '_smtp._tls', '_acme-challenge'] as $h) {
        $hosts[$h . '.' . $d['name']] = ['16,5', $d['policy']];
    }
    foreach (q('SELECT * FROM DNS_hostnames WHERE domain_id=?', [$d['id']]) as $h) {
        $hosts[$h['host']] = [$h['types'], $h['policy'] ? :$d['policy']];
    }
    foreach ($hosts as $host => [$types, $policy])foreach (explode(',', $types) as $type) {
        $type = (int)$type;
        $checked++;
        try {
            $r = fetchjson($c['doh'] . '?' . http_build_query(['name' => $host, 'type' => $type]), 'application/dns-json');
            if (!in_array($r['Status'] ?? - 1, [0, 3], true) || !empty($r['TC'])) {
                throw new RuntimeException('DNS response failure');
            }
            $new = [];
            foreach ($r['Answer'] ?? [] as $a) {
                if ($a['type'] === $type && strtolower(rtrim($a['name'], '.')) === $host) {
                    $new[] = $a['data'];
                }
            }
            $new = array_values(array_unique($new));
            sort($new, SORT_STRING);
            $key = [$d['id'], $host, $type];
            $old = q('SELECT records FROM DNS_records WHERE domain_id=? AND host=? AND type=?', $key)->fetchColumn();
            if ($old !== false && json_decode($old, true) !== [] && json_decode($old, true) !== $new) {
                // AWS-to-AWS rotations update the current records silently.
                if (!aws_accelerator_rotation($type, json_decode($old, true), $new)) {
                    $hash = hash('sha256', j($new));
                    $pending = q('SELECT hash FROM DNS_pending WHERE domain_id=? AND host=? AND type=?', $key)->fetchColumn();
                    [$class, $reason] = classify($type, json_decode($old, true), $new, $policy);
                    if ($class === 'warning' && $pending !== $hash) {
                        q('REPLACE INTO DNS_pending VALUES(?,?,?,?)', [...$key, $hash]);
                        $pendingCount++;
                        continue;
                    }
                    q('INSERT INTO DNS_history(domain_id,host,type,old_value,new_value,classification,reason) VALUES(?,?,?,?,?,?,?)', [...$key, $old, j($new), $class, $reason]);
                    global $db;
                    if ($class === 'warning') {
                        alert($d['id'], 'history-' . $db->lastInsertId(), $host . ' type ' . dns_type_name($type) . ' changed: ' . dns_record_text($old) . ' → ' . dns_record_text(j($new)));
                    }
                }
            }
            q('DELETE FROM DNS_pending WHERE domain_id=? AND host=? AND type=?', $key);
            if ($new === []) {
                q('DELETE FROM DNS_records WHERE domain_id=? AND host=? AND type=?', $key);
            } else {
                q('REPLACE INTO DNS_records VALUES(?,?,?,?,UTC_TIMESTAMP())', [...$key, j($new)]);
            }
        } catch (Throwable $e) {
            $failed++;
            q('INSERT INTO DNS_logs(domain_id,message) VALUES(?,?)', [$d['id'], $host . ' ' . dns_type_name($type) . ': ' . $e->getMessage()]);
        }
    }
    q('UPDATE DNS_domains SET dns_at=UTC_TIMESTAMP() WHERE id=?', [$d['id']]);
    return ['checked' => $checked, 'failed' => $failed, 'pending' => $pendingCount];
}

function scanRDAP($d)
{
    $bootstrap = cached('rdap', 'https://data.iana.org/rdap/dns.json');
    $tld = substr(strrchr($d['name'], '.'), 1);
    $url = null;
    foreach ($bootstrap['services'] as [$tlds, $urls])if (in_array($tld, $tlds, true)) {
        foreach ($urls as $u)if (str_starts_with($u, 'https://')) {
            $url = $u;
            break;
        }
        break;
    }
    if (!$url) {
        throw new RuntimeException('No RDAP service');
    }
    $r = fetchjson(rtrim($url, '/') . '/domain/' . rawurlencode($d['name']), 'application/rdap+json');
    $expires = null;
    $registrar = null;
    foreach ($r['events'] ?? [] as $event) {
        if ($event['eventAction'] === 'expiration') {
            $expires = gmdate('Y-m-d H:i:s', strtotime($event['eventDate']));
        }
    }
    foreach ($r['entities'] ?? [] as $entity) {
        if (in_array('registrar', $entity['roles'] ?? [])) {
            foreach ($entity['vcardArray'][1] ?? [] as $v) {
                if ($v[0] === 'fn') {
                    $registrar = $v[3];
                }
            }
        }
    }
    if ($d['rdap_at'] && ($d['expires'] !== $expires || $d['registrar'] !== $registrar)) {
        q('INSERT INTO DNS_history(domain_id,host,type,old_value,new_value,classification,reason) VALUES(?,?,0,?,?,?,?)', [$d['id'], $d['name'], j([$d['expires'], $d['registrar']]), j([$expires, $registrar]), 'informational', 'Registration changed']);
    }
    q('UPDATE DNS_domains SET expires=?,registrar=?,rdap=?,rdap_at=UTC_TIMESTAMP() WHERE id=?', [$expires, $registrar, j($r), $d['id']]);
}
