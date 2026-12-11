<?php
declare(strict_types=1);
$c=require __DIR__.'/config.php';
$db=new PDO($c['dsn'],$c['db_user'],$c['db_pass'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_DEFAULT_FETCH_MODE=>PDO::FETCH_ASSOC,PDO::ATTR_EMULATE_PREPARES=>false]);
$db->exec("SET time_zone = '+00:00'");
if(PHP_SAPI!=='cli'){session_set_cookie_params(['secure'=>true,'httponly'=>true,'samesite'=>'Lax']);session_start();}
function q($sql,$args=[]){global $db;$s=$db->prepare($sql);$s->execute($args);return $s;}
function e($s){return htmlspecialchars((string)$s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function j($v){return json_encode($v,JSON_THROW_ON_ERROR|JSON_UNESCAPED_SLASHES);}
function csrf(){return $_SESSION['csrf']??=bin2hex(random_bytes(32));}
function checkcsrf(){if(!hash_equals(csrf(),$_POST['csrf']??''))throw new RuntimeException('Invalid request token');}
function user(){return isset($_SESSION['uid'])?q('SELECT * FROM DNS_users WHERE id=? AND verified=1',[$_SESSION['uid']])->fetch():false;}
function allowed($u,$tenant){return $u&&($u['admin']||q('SELECT 1 FROM DNS_members WHERE user_id=? AND tenant_id=?',[$u['id'],$tenant])->fetchColumn());}
function domain($id,$u){$d=q('SELECT * FROM DNS_domains WHERE id=?',[$id])->fetch();if(!$d||!allowed($u,$d['tenant_id'])){http_response_code(403);exit('Forbidden');}return $d;}
function mailout($to,$subject,$body)
{global $c;
#require_once __DIR__.'/vendor/autoload.php';
require_once __DIR__ . '/PHPMailer/Exception.php';
require_once __DIR__ . '/PHPMailer/PHPMailer.php';
require_once __DIR__ . '/PHPMailer/SMTP.php';

$m=new PHPMailer\PHPMailer\PHPMailer(true);$m->isSMTP();$m->Host=$c['smtp_host'];$m->Port=$c['smtp_port'];$m->SMTPAuth=true;$m->Username=$c['smtp_user'];$m->Password=$c['smtp_pass'];$m->SMTPSecure=$m->Port===465?'ssl':'tls';$m->Timeout=15;$m->setFrom($c['smtp_from']);$m->addAddress($to);$m->Subject=$subject;$m->Body=$body;$m->send();}
function secret(){ $a='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';$s='';for($i=0;$i<32;$i++)$s.=$a[random_int(0,31)];return $s;}
function totp($s,$step){$bits='';foreach(str_split($s) as $ch)$bits.=str_pad(decbin(strpos('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567',$ch)),5,'0',STR_PAD_LEFT);$key='';foreach(str_split($bits,8) as $b)if(strlen($b)===8)$key.=chr(bindec($b));$h=hash_hmac('sha1',pack('N2',0,$step),$key,true);$o=ord($h[19])&15;return str_pad((string)((unpack('N',substr($h,$o,4))[1]&0x7fffffff)%1000000),6,'0',STR_PAD_LEFT);}
function verifytotp($u,$code){$t=intdiv(time(),30);foreach([$t-1,$t,$t+1] as $s)if($s>$u['last_step']&&hash_equals(totp($u['totp'],$s),$code))return q('UPDATE DNS_users SET last_step=? WHERE id=? AND last_step<?',[$s,$u['id'],$s])->rowCount()===1;return false;}
function hostname($s){$s=strtolower(rtrim(trim($s),'.'));if(!preg_match('/^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/D',$s))throw new RuntimeException('Invalid hostname; use ASCII/punycode');return $s;}
function headpage($title){echo '<!doctype html><html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="style.css"><link rel="icon" href="favicon.ico"><title>'.e($title).'</title><nav><a href="index.php">Domain Tracker</a> · <a href="index.php?p=admin">Administration</a> · <a href="index.php?p=logs">Logs</a> · <a href="index.php?p=account">Account</a></nav><main><h1>'.e($title).'</h1>';}
function formstart(){echo '<form method="post"><input type="hidden" name="csrf" value="'.e(csrf()).'">';}
