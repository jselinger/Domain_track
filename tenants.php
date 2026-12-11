<?php
require_once __DIR__.'/bootstrap.php';
header('Cache-Control: no-store');
$u=user();
if (!$u || !$u['admin']) { http_response_code(403); exit('Administrator access required'); }
$error='';
if ($_SERVER['REQUEST_METHOD']==='POST') {
    try {
        checkcsrf();
        $action=$_POST['action']??'';
        $id=filter_var($_POST['id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
        if ($action!=='add' && (!$id || !q('SELECT id FROM DNS_tenants WHERE id=?',[$id])->fetchColumn())) throw new RuntimeException('Invalid tenant.');
        if (in_array($action,['add','edit'],true)) {
            $name=trim($_POST['name']??''); $email=trim($_POST['email']??'');
            if ($name==='' || strlen($name)>200) throw new RuntimeException('Enter a tenant name of up to 200 bytes.');
            if ($email!=='' && (strlen($email)>254 || !filter_var($email,FILTER_VALIDATE_EMAIL))) throw new RuntimeException('Invalid notification email.');
            if ($action==='add') q('INSERT INTO DNS_tenants(name,email) VALUES(?,?)',[$name,$email]);
            else q('UPDATE DNS_tenants SET name=?,email=? WHERE id=?',[$name,$email,$id]);
        } elseif ($action==='delete') {
            if (($_POST['confirm']??'')!=='yes') throw new RuntimeException('Confirm deletion first.');
            $db->beginTransaction();
            q('SELECT id FROM DNS_tenants WHERE id=? FOR UPDATE',[$id]);
            if (q('SELECT 1 FROM DNS_domains WHERE tenant_id=? LIMIT 1',[$id])->fetchColumn() || q('SELECT 1 FROM DNS_members WHERE tenant_id=? LIMIT 1',[$id])->fetchColumn()) throw new RuntimeException('Tenant still has domains or assigned users.');
            q('DELETE FROM DNS_tenants WHERE id=?',[$id]); $db->commit();
        } elseif (in_array($action,['assign','remove'],true)) {
            $uid=filter_var($_POST['user_id']??null,FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
            if (!$uid || !q('SELECT id FROM DNS_users WHERE id=?',[$uid])->fetchColumn()) throw new RuntimeException('Invalid user.');
            if ($action==='assign') q('INSERT INTO DNS_members(user_id,tenant_id) VALUES(?,?) ON DUPLICATE KEY UPDATE user_id=user_id',[$uid,$id]);
            else q('DELETE FROM DNS_members WHERE user_id=? AND tenant_id=?',[$uid,$id]);
        } else throw new RuntimeException('Invalid action.');
        $_SESSION['tenant_notice']='Tenant changes saved.';
        header('Location: tenants.php'); exit;
    } catch(Throwable $ex) {
        if ($db->inTransaction()) $db->rollBack();
        $error=$ex instanceof PDOException?'Database operation failed. Check tenant dependencies and try again.':$ex->getMessage();
    }
}
function tenantform($action,$id=0) {
    formstart(); echo '<input type="hidden" name="action" value="'.e($action).'"><input type="hidden" name="id" value="'.e($id).'">';
}
$search=trim($_GET['search']??'');
$tenants=q('SELECT t.*, (SELECT COUNT(*) FROM DNS_domains d WHERE d.tenant_id=t.id) AS domain_count, (SELECT COUNT(*) FROM DNS_members m WHERE m.tenant_id=t.id) AS member_count FROM DNS_tenants t WHERE t.name LIKE ? OR t.email LIKE ? ORDER BY t.name,t.id',['%'.$search.'%','%'.$search.'%'])->fetchAll();
$users=q('SELECT id,email FROM DNS_users WHERE verified=1 ORDER BY email')->fetchAll();
headpage('Tenant Management');
if ($error) echo '<p class="notice">'.e($error).'</p>';
if (isset($_SESSION['tenant_notice'])) { echo '<p class="notice">'.e($_SESSION['tenant_notice']).'</p>'; unset($_SESSION['tenant_notice']); }
echo '<p><a href="index.php?p=admin">Administration</a> · <a href="index.php">Domains</a></p><h2>Add tenant</h2>';
tenantform('add'); echo '<label>Name <input name="name" maxlength="200" required></label> <label>Notification email <input type="email" name="email" maxlength="254"></label> <button>Add tenant</button></form>';
echo '<h2>Existing tenants</h2><form method="get"><input name="search" placeholder="Search name or email" value="'.e($search).'"><button>Search</button> <a href="tenants.php">Clear</a></form><p>'.count($tenants).' tenant(s)</p>';
foreach ($tenants as $t) {
    $id=(int)$t['id'];
    echo '<section style="border:1px solid #888;padding:16px;margin:16px 0;border-radius:6px"><h3>'.e($t['name']).' (#'.$id.')</h3><p>'.e($t['domain_count']).' domains · '.e($t['member_count']).' assigned users</p>';
    tenantform('edit',$id); echo '<label>Name <input name="name" required maxlength="200" value="'.e($t['name']).'"></label> <label>Notification email <input type="email" name="email" maxlength="254" value="'.e($t['email']).'"></label> <button>Save changes</button></form>';
    echo '<h4>Assigned users</h4>';
    $members=q('SELECT u.id,u.email FROM DNS_members m JOIN DNS_users u ON u.id=m.user_id WHERE m.tenant_id=? ORDER BY u.email',[$id])->fetchAll();
    $assigned=array_column($members,'id');
    if (!$members) echo '<p>No assigned users.</p>';
    foreach ($members as $m) { tenantform('remove',$id); echo '<input type="hidden" name="user_id" value="'.e($m['id']).'">'.e($m['email']).' <button>Remove access</button></form>'; }
    $available=array_filter($users,fn($v)=>!in_array($v['id'],$assigned));
    if ($available) { tenantform('assign',$id); echo '<select name="user_id" required><option value="">Select verified user</option>'; foreach($available as $v) echo '<option value="'.e($v['id']).'">'.e($v['email']).'</option>'; echo '</select> <button>Assign user</button></form>'; }
    if (!$t['domain_count'] && !$t['member_count']) { tenantform('delete',$id); echo '<label><input type="checkbox" name="confirm" value="yes" required> Confirm permanent deletion</label> <button>Delete tenant</button></form>'; }
    else echo '<p>Deletion blocked while domains or users are assigned.</p>';
    echo '</section>';
}
echo '</main></html>';
