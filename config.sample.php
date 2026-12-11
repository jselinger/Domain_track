<?php
return [
 'dsn'=>'mysql:host=localhost;dbname=domaintracker;charset=utf8mb4', 'db_user'=>'CHANGE', 'db_pass'=>'CHANGE',
 'base_url'=>'https://example.com/domain-tracker', 'admin_email'=>'admin@example.com', 'alert_email'=>'admin@example.com',
 'smtp_host'=>'smtp.example.com','smtp_port'=>587,'smtp_user'=>'CHANGE','smtp_pass'=>'CHANGE','smtp_from'=>'tracker@example.com',
 'cron_token'=>'CHANGE_TO_RANDOM_64_CHARACTER_SECRET','history_days'=>365,'batch'=>5,'dns_minutes'=>60,'rdap_hours'=>24,
 'doh'=>'https://cloudflare-dns.com/dns-query', 'timeout'=>8,
];
