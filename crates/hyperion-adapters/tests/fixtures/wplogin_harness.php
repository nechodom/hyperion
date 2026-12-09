<?php
/**
 * Runs the one-time login module outside WordPress.
 *
 *   php wplogin_harness.php <login.php> <site dir> <token the node issued>
 *
 * <site dir> holds `htdocs/wp-content` and `tmp`, and `tmp/hyperion-login.json`
 * is the ticket the node wrote for <token> and user 7. Stubs just enough of
 * WordPress for the module to run as it does on a site, prints one line per
 * failed expectation and exits non-zero if any.
 */
if ($argc < 4) { fwrite(STDERR, "usage: wplogin_harness.php <login.php> <site dir> <token>\n"); exit(2); }
define('ABSPATH', $argv[2] . '/htdocs/');
define('WP_CONTENT_DIR', $argv[2] . '/htdocs/wp-content');
$TICKET = $argv[2] . '/tmp/hyperion-login.json';

$GLOBALS['hooks'] = array();
$GLOBALS['users'] = array(
    7 => (object) array('ID' => 7, 'user_login' => 'alice', 'roles' => array('administrator')),
    8 => (object) array('ID' => 8, 'user_login' => 'bob', 'roles' => array('editor')),
);
$GLOBALS['cookies'] = array();
$GLOBALS['failed'] = 0;

function add_action($hook, $cb, $prio = 10, $args = 1) { $GLOBALS['hooks'][$hook][$prio][] = $cb; }
function get_userdata($id) { return isset($GLOBALS['users'][$id]) ? $GLOBALS['users'][$id] : false; }
function admin_url($path = '') { return 'https://example.com/wp-admin/' . $path; }
function wp_set_auth_cookie($id, $remember = false) {
    // The ticket must be gone before anybody is signed in.
    check('ticket deleted before the cookie is set', !file_exists($GLOBALS['TICKET']));
    $GLOBALS['cookies'][] = array($id, $remember);
}
function check($what, $cond) {
    if (!$cond) { $GLOBALS['failed']++; echo "FAIL: $what\n"; }
}
/** A ticket in the node's format. */
function ticket($token, $uid, $expires) {
    file_put_contents($GLOBALS['TICKET'], json_encode(array('h' => hash('sha256', $token), 'u' => $uid, 'e' => $expires)));
}
function fresh() { $GLOBALS['cookies'] = array(); return bin2hex(random_bytes(32)); }

// An ordinary request hooks nothing.
$_GET = array();
require $argv[1];
check('no hook without the parameter', empty($GLOBALS['hooks']));
check('module declares itself', defined('HYPERION_LOGIN_VERSION') && class_exists('Hyperion_Login', false));
check('ticket path matches the node', Hyperion_Login::ticket_file() === $TICKET);
$_GET = array('hyperion_login' => 'x');
Hyperion_Login::boot();
check('hooked on init, early', isset($GLOBALS['hooks']['init'][-1000]));

// 1. The ticket the node wrote: a wrong token first, which must not spend it.
$issued = $argv[3];
$r = Hyperion_Login::answer(str_repeat('0', 64));
check('wrong token refused', $r === array('ok' => false));
check('wrong token leaves the ticket', file_exists($TICKET));
check('wrong token sets no cookie', $GLOBALS['cookies'] === array());

$r = Hyperion_Login::answer($issued);
check('valid token accepted', !empty($r['ok']));
check('valid token lands in wp-admin without the token', isset($r['to']) && $r['to'] === 'https://example.com/wp-admin/');
check('valid token signs in the named user, as a session cookie', $GLOBALS['cookies'] === array(array(7, false)));
check('valid token spends the ticket', !file_exists($TICKET));

// 2. Used a second time.
$GLOBALS['cookies'] = array();
$r = Hyperion_Login::answer($issued);
check('reused token refused', $r === array('ok' => false) && $GLOBALS['cookies'] === array());

// 3. Expired: refused, and spent all the same.
$t = fresh(); ticket($t, 7, time() - 1);
$r = Hyperion_Login::answer($t);
check('expired token refused', $r === array('ok' => false) && $GLOBALS['cookies'] === array());
check('expired ticket removed', !file_exists($TICKET));
$t = fresh(); ticket($t, 7, time() + 60);
check('claim honours the clock it is given', Hyperion_Login::claim($t, time() + 61) === 0);

// 4. The user is no longer an administrator, or no longer exists.
$t = fresh(); ticket($t, 8, time() + 60);
$r = Hyperion_Login::answer($t);
check('demoted user refused', $r === array('ok' => false) && $GLOBALS['cookies'] === array());
check('demoted user: ticket spent', !file_exists($TICKET));
$t = fresh(); ticket($t, 99, time() + 60);
$r = Hyperion_Login::answer($t);
check('deleted user refused', $r === array('ok' => false) && $GLOBALS['cookies'] === array());

// 5. Things that are not tokens.
$t = fresh(); ticket($t, 7, time() + 60);
foreach (array('', 'abc', array($t), null, strtoupper($t), $t . '0', ' ' . $t) as $bad) {
    $r = Hyperion_Login::answer($bad);
    check('malformed token refused: ' . json_encode($bad), $r === array('ok' => false));
}
check('malformed tokens leave the ticket', file_exists($TICKET) && $GLOBALS['cookies'] === array());
check('the real token still works after them', !empty(Hyperion_Login::answer($t)['ok']));

// 6. Tickets that are not what the node writes.
$t = fresh();
foreach (array(
    'not json',
    '[]',
    json_encode(array('h' => hash('sha256', $t), 'u' => '7', 'e' => time() + 60)),
    json_encode(array('h' => hash('sha256', $t), 'u' => 7)),
    json_encode(array('h' => 12, 'u' => 7, 'e' => time() + 60)),
    json_encode(array('h' => hash('sha256', $t), 'u' => 0, 'e' => time() + 60)),
    json_encode(array('h' => hash('sha256', $t), 'u' => -7, 'e' => time() + 60)),
) as $body) {
    $GLOBALS['cookies'] = array();
    file_put_contents($TICKET, $body);
    $r = Hyperion_Login::answer($t);
    check('bad ticket refused: ' . $body, $r === array('ok' => false) && $GLOBALS['cookies'] === array());
}
@unlink($TICKET);

// 7. A link where the ticket should be is not read through.
$t = fresh();
$elsewhere = $argv[2] . '/elsewhere.json';
file_put_contents($elsewhere, json_encode(array('h' => hash('sha256', $t), 'u' => 7, 'e' => time() + 60)));
symlink($elsewhere, $TICKET);
$r = Hyperion_Login::answer($t);
check('symlinked ticket refused', $r === array('ok' => false) && $GLOBALS['cookies'] === array());
check('symlink target untouched', file_exists($elsewhere));
@unlink($TICKET);

// 8. No ticket at all.
$r = Hyperion_Login::answer(fresh());
check('no ticket: refused', $r === array('ok' => false));

if ($GLOBALS['failed']) { exit(1); }
echo "ok\n";
