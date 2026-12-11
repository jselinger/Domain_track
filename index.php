<?php
require 'bootstrap.php';
require_once __DIR__ . '/dns-types.php';
header('Cache-Control: no-store');
$p = $_GET['p'] ?? 'home';
$u = user();
$error = '';
try {
    if (isset($_GET['verify'])) {
        q('UPDATE DNS_users SET verified=1,verify_hash=NULL WHERE verify_hash=? AND verify_until>UTC_TIMESTAMP()', [hash('sha256', $_GET['verify'])]);
        header('Location: index.php');
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        checkcsrf();
        $a = $_POST['action'] ?? '';
        if ($a === 'register') {
            $email = strtolower(trim($_POST['email']));
            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($_POST['password']) < 12) {
                throw new RuntimeException('Valid email and password of 12+ characters required');
            }
            $token = bin2hex(random_bytes(32));
            q('INSERT INTO DNS_users(email,password,admin,totp,verify_hash,verify_until) VALUES(?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(),INTERVAL 1 DAY))', [$email, password_hash($_POST['password'], PASSWORD_DEFAULT), (int)($email === strtolower($c['admin_email'])), secret(), hash('sha256', $token)]);
            mailout($email, 'Verify Domain Tracker account', $c['base_url'] . '/index.php?verify=' . $token);
            $error = 'Check your email for verification.';
        } elseif ($a === 'login') {
            $v = q('SELECT * FROM DNS_users WHERE email=? AND verified=1', [strtolower(trim($_POST['email']))])->fetch();
            if (!$v || !password_verify($_POST['password'], $v['password'])) {
                throw new RuntimeException('Invalid credentials');
            }
            session_regenerate_id(true);
            $_SESSION['pending'] = $v['id'];
            $_SESSION['pending_until'] = time() + 300;
        } elseif ($a === 'totp') {
            $v = q('SELECT * FROM DNS_users WHERE id=? AND verified=1', [$_SESSION['pending'] ?? 0])->fetch();
            if (!$v || time() > ($_SESSION['pending_until'] ?? 0) || !verifytotp($v, $_POST['code'])) {
                sleep(2);
                throw new RuntimeException('Invalid or expired code');
            }
            session_regenerate_id(true);
            $_SESSION['uid'] = $v['id'];
            unset($_SESSION['pending']);
            header('Location: index.php');
            exit;
        } elseif (!$u)throw new RuntimeException('Login required');
        elseif ($a === 'logout') {
            session_destroy();
            header('Location: index.php');
            exit;
        } elseif ($a === 'tenant' && $u['admin'])q('INSERT INTO DNS_tenants(name,email) VALUES(?,?)', [trim($_POST['name']), trim($_POST['email'])]);
        elseif ($a === 'member' && $u['admin']) {
            q('INSERT IGNORE INTO DNS_members VALUES(?,?)', [(int)$_POST['user_id'], (int)$_POST['tenant_id']]);
        }
        elseif ($a === 'add') {
            $t = filter_var($_POST['tenant_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            if (!$t || !q('SELECT id FROM DNS_tenants WHERE id=?', [$t])->fetchColumn()) {
                throw new RuntimeException('Select a valid tenant before adding domains.');
            }
            if (!allowed($u, $t)) {
                throw new RuntimeException('Forbidden');
            }
            foreach (preg_split('/[\s,]+/', trim($_POST['names'])) as $n) {
                q('INSERT IGNORE INTO DNS_domains(tenant_id,name) VALUES(?,?)', [$t, hostname($n)]);
            }
        } elseif ($a === 'edit') {
            $d = domain((int)$_POST['id'], $u);
            q('UPDATE DNS_domains SET notes=?,policy=?,active=? WHERE id=?', [$_POST['notes'], $_POST['policy'], isset($_POST['active']) ? 1:0, $d['id']]);
        } elseif ($a === 'host') {
            $d = domain((int)$_POST['id'], $u);
            $h = hostname($_POST['host']);
            if ($h !== $d['name'] && !str_ends_with($h, '.' . $d['name'])) {
                throw new RuntimeException('Hostname outside domain');
            }
            if (!preg_match('/^\d{1,5}(,\d{1,5})*$/', $_POST['types'])) {
                throw new RuntimeException('Invalid types');
            }
            q('REPLACE INTO DNS_hostnames(domain_id,host,types,policy) VALUES(?,?,?,?)', [$d['id'], $h, $_POST['types'], $_POST['policy'] ? :null]);
        } elseif ($a === 'token') {
            $token = bin2hex(random_bytes(32));
            q('UPDATE DNS_users SET api_hash=? WHERE id=?', [hash('sha256', $token), $u['id']]);
            $error = 'Copy token now: ' . $token;
        }
    }
} catch (Throwable $ex) {
    $error = $ex instanceof PDOException ? 'Database operation failed':$ex->getMessage();
}
headpage('Domain Tracker');
if ($error) {
    echo '<p class="notice">' . e($error) . '</p>';
}

function action($a)
{
    formstart();
    echo '<input type="hidden" name="action" value="' . e($a) . '">';
}

function tableout($rows)
{
    echo '<div class="scroll"><table>';
    if ($rows) {
        echo '<tr>';
        foreach (array_keys($rows[0]) as $k) {
            echo '<th>' . e($k) . '</th>';
        }
        echo '</tr>';
        foreach ($rows as $r) {
            echo '<tr>';
            foreach ($r as $k => $v) {
                if ($k === 'type') {
                    $v = dns_type_name($v);
                }
                elseif ($k === 'types') {
                    $v = implode(', ', array_map('dns_type_name', explode(',', (string)$v)));
                }
                if (in_array($k, ['records', 'old_value', 'new_value'], true)) {
                    echo '<td>' . nl2br(e(dns_record_text($v))) . '</td>';
                } else {
                    echo '<td>' . e($v) . '</td>';
                }
            }
            echo '</tr>';
        }
    }
    echo '</table></div>';
}

function scanbutton($d)
{
    echo '<form class="manual-scan" action="scan.php" method="post"><input type="hidden" name="csrf" value="' . e(csrf()) . '"><input type="hidden" name="id" value="' . (int)$d['id'] . '"><button type="submit">Scan Now</button><span role="status" class="scan-status"></span></form>';
}

function policies($selected = 'auto')
{
    echo '<select name="policy">';
    foreach (['auto', 'strict', 'dynamic', 'availability', 'disabled'] as $v) {
        echo '<option ' . ($selected === $v ? 'selected':'') . '>' . $v . '</option>';
    }
    echo '</select>';
}
if (!$u) {
    if (isset($_SESSION['pending']) && time() <= ($_SESSION['pending_until'] ?? 0)) {
        $v = q('SELECT * FROM DNS_users WHERE id=? AND verified=1', [$_SESSION['pending']])->fetch();
        if ($v) {
            if ((int)$v['last_step'] === 0) {
                $issuer = 'Domain Tracker';
                $uri = 'otpauth://totp/' . rawurlencode($issuer) . ':' . rawurlencode($v['email']) . '?secret=' . rawurlencode($v['totp']) . '&issuer=' . rawurlencode($issuer) . '&algorithm=SHA1&digits=6&period=30';
                echo '<h2>Authenticator setup</h2>';
                echo '<p>Scan this QR code using your authenticator app.</p>';
                echo '<canvas id="totp-qr" hidden aria-label="Authenticator enrollment QR code" role="img" style="max-width:100%;height:auto;image-rendering:pixelated"></canvas>';
                echo '<p id="qr-fallback">If the QR code is unavailable, use the manual key below.</p>';
                echo '<input type="hidden" id="totp-uri" value="' . e($uri) . '">';
                echo '<p>Manual secret: <code>' . e($v['totp']) . '</code></p>';
                echo '<script src="totp-qr.js" defer></script>';
            }
            action('totp');
            echo '<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" placeholder="6 digit code" required><button>Verify TOTP</button></form>';
            exit;
        }
    }
    unset($_SESSION['pending'], $_SESSION['pending_until']);
    foreach (['login', 'register'] as $a) {
        echo '<h2>' . ucfirst($a) . '</h2>';
        action($a);
        echo '<input type="email" name="email" required placeholder="Email"><input type="password" name="password" required placeholder="Password"><button>' . ucfirst($a) . '</button></form>';
    }
    exit;
}
$tenants = array_values(array_filter(q('SELECT * FROM DNS_tenants ORDER BY name')->fetchAll(), fn($t) => allowed($u, $t['id'])));
$domains = array_values(array_filter(q('SELECT d.*,t.name tenant FROM DNS_domains d JOIN DNS_tenants t ON t.id=d.tenant_id ORDER BY expires IS NULL,expires')->fetchAll(), fn($d) => allowed($u, $d['tenant_id'])));
if ($p === 'admin' && $u['admin']) {
    echo '<h2>Tenants</h2><p><a href="tenants.php">Manage tenants</a></p>';
    tableout($tenants);
    action('tenant');
    echo '<input name="name" required placeholder="Tenant"><input name="email" type="email" placeholder="Alert email"><button>Add tenant</button></form><h2>Users</h2>';
    tableout(q('SELECT id,email,verified,admin FROM DNS_users')->fetchAll());
    action('member');
    echo '<input name="user_id" type="number" required placeholder="User ID"><input name="tenant_id" type="number" required placeholder="Tenant ID"><button>Assign membership</button></form>';
    tableout(q('SELECT * FROM DNS_members')->fetchAll());
} elseif ($p === 'account') {
    action('token');
    echo '<button>Generate / replace API token</button></form>';
    action('logout');
    echo '<button>Logout</button></form>';
} elseif ($p === 'logs' && $u['admin']) {
    tableout(q('SELECT * FROM DNS_logs ORDER BY id DESC LIMIT 200')->fetchAll());
} elseif ($p === 'domain') {
    $d = domain((int)$_GET['id'], $u);
    echo '<h2>' . e($d['name']) . '</h2><p>Registrar: ' . e($d['registrar'] ?? 'Unknown') . ' · Expiration: ' . e($d['expires'] ?? 'Unknown') . '</p>';
    action('edit');
    echo '<input type="hidden" name="id" value="' . $d['id'] . '"><textarea name="notes">' . e($d['notes']) . '</textarea>';
    policies($d['policy']);
    echo '<label><input type="checkbox" name="active" ' . ($d['active'] ? 'checked':'') . '>Active</label><button>Save</button></form>';
    scanbutton($d);
    echo '<h2>Custom hostnames</h2>';
    action('host');
    echo '<input type="hidden" name="id" value="' . $d['id'] . '"><input name="host" required placeholder="selector._domainkey.example.com"><input name="types" value="16" required>';
    policies();
    echo '<button>Add hostname</button></form>';
    tableout(q('SELECT host,types,policy FROM DNS_hostnames WHERE domain_id=?', [$d['id']])->fetchAll());
    echo '<h2>Current DNS records</h2>';
    tableout(q('SELECT host,type,records,checked FROM DNS_records WHERE domain_id=? AND JSON_LENGTH(records)>0 ORDER BY host,type', [$d['id']])->fetchAll());
    echo '<h2>Change history</h2>';
    tableout(q('SELECT host,type,old_value,new_value,classification,reason,created FROM DNS_history WHERE domain_id=? ORDER BY id DESC LIMIT 200', [$d['id']])->fetchAll());
    echo '<h2>Alerts</h2>';
    tableout(q('SELECT message,created,sent FROM DNS_alerts WHERE domain_id=? ORDER BY id DESC LIMIT 100', [$d['id']])->fetchAll());
    echo '<details><summary>Raw RDAP</summary><pre>' . e($d['rdap']) . '</pre></details>';
} else {
    echo '<p>' . count($domains) . ' tracked domains</p>';
    if (!$tenants) {
        echo '<p class="notice">No accessible tenants. ' . ($u['admin'] ? '<a href="tenants.php">Create a tenant first</a>.':'Contact your administrator to request tenant access.') . '</p>';
    } else {
        action('add');
        echo '<select name="tenant_id" required><option value="">Select tenant</option>';
        foreach ($tenants as $t) {
            echo '<option value="' . $t['id'] . '">' . e($t['name']) . '</option>';
        }
        echo '</select><textarea name="names" placeholder="One domain per line" required></textarea><button>Import domains</button></form>';
    }
    echo '<table><tr><th>Domain</th><th>Tenant</th><th>Registrar</th><th>Expiration UTC</th><th>Days left</th><th>Last DNS scan</th><th>Action</th></tr>';
    foreach ($domains as $d) {
        $days = $d['expires'] ? floor((strtotime($d['expires'] . ' UTC') - time()) / 86400):null;
        echo '<tr><td><a href="?p=domain&id=' . $d['id'] . '">' . e($d['name']) . '</a></td><td>' . e($d['tenant']) . '</td><td>' . e($d['registrar'] ?? 'Unknown') . '</td><td>' . e($d['expires'] ?? 'Unknown') . '</td><td class="' . ($days !== null && $days <= 30 ? 'warn':'') . '">' . e($days ?? 'Unknown') . '</td><td>' . e($d['dns_at'] ?? 'Never') . '</td><td>';
        scanbutton($d);
        echo '</td></tr>';
    }
    echo '</table><p><a href="export.php">Export CSV</a> · <a href="export.php?format=records">Export DNS records CSV</a></p>';
}
echo '<script src="manual-scan.js" defer></script></main></html>';
