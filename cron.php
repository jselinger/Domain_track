<?php
require 'bootstrap.php';require 'collector.php';
// CLI requires no token; HTTP accepts a header or query parameter.
if (PHP_SAPI !== 'cli') {
    $configured = $c['cron_token'] ?? '';
    $token = $_SERVER['HTTP_X_CRON_TOKEN'] ?? $_GET['cron_token'] ?? '';
    if (!is_string($configured) || strlen($configured) < 32 ||
        !is_string($token) || !hash_equals($configured, $token)) {
        http_response_code(403);
        exit('Forbidden');
    }
}
if(!q("SELECT GET_LOCK('DNS_tracker_cron',0)")->fetchColumn())exit('Busy');try{foreach(q('SELECT * FROM DNS_domains WHERE active=1 AND (dns_at IS NULL OR dns_at<TIMESTAMPADD(MINUTE,-?,UTC_TIMESTAMP())) ORDER BY dns_at LIMIT '.max(1,(int)$c['batch']),[(int)$c['dns_minutes']]) as $d)scanDNS($d);foreach(q('SELECT * FROM DNS_domains WHERE active=1 AND (rdap_at IS NULL OR rdap_at<TIMESTAMPADD(HOUR,-?,UTC_TIMESTAMP())) ORDER BY rdap_at LIMIT '.max(1,(int)$c['batch']),[(int)$c['rdap_hours']]) as $d){try{scanRDAP($d);}catch(Throwable $e){q('INSERT INTO DNS_logs(domain_id,message) VALUES(?,?)',[$d['id'],$e->getMessage()]);q('UPDATE DNS_domains SET rdap_at=UTC_TIMESTAMP() WHERE id=?',[$d['id']]);}}foreach(q('SELECT * FROM DNS_domains WHERE active=1 AND expires IS NOT NULL') as $d){$days=(int)floor((strtotime($d['expires'].' UTC')-time())/86400);foreach([90,60,30,14,7,1,0] as $n)if($days===$n||($n===0&&$days<0))alert($d['id'],'expiry-'.$d['expires'].'-'.$n,$d['name'].' expiration: '.$d['expires'].' UTC');}foreach(q('SELECT a.*,t.email FROM DNS_alerts a JOIN DNS_domains d ON d.id=a.domain_id JOIN DNS_tenants t ON t.id=d.tenant_id WHERE a.sent IS NULL ORDER BY a.id LIMIT 20') as $a){try{mailout($a['email']?:$c['alert_email'],'Domain Tracker alert',$a['message']);q('UPDATE DNS_alerts SET sent=UTC_TIMESTAMP() WHERE id=?',[$a['id']]);}catch(Throwable $e){q('INSERT INTO DNS_logs(domain_id,message) VALUES(?,?)',[$a['domain_id'],'SMTP delivery failed']);}}foreach(['DNS_history','DNS_logs'] as $t)if($c['history_days']>0)q("DELETE FROM $t WHERE created<TIMESTAMPADD(DAY,-?,UTC_TIMESTAMP())",[(int)$c['history_days']]);echo 'OK';}finally{q("SELECT RELEASE_LOCK('DNS_tracker_cron')");}
