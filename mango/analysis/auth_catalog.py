"""Small auth-evidence catalog, adapted from fwmap's data/auth.txt.

It only answers "is there an authentication action in this handler", not
"is the authentication correct". Caller checks are intentionally not done
here, so the result is labelled handler-only.
"""
import re

FUNCS = {
    'websSecurityHandler', 'check_auth', 'checkAuth', 'authCheck', 'auth_check',
    'check_login', 'checkLogin', 'login_check', 'session_check', 'check_session',
    'validate_session', 'verify_session', 'check_cookie', 'validate_cookie',
    'is_logged_in', 'authenticate', 'do_auth', 'web_auth', 'http_auth',
    'basic_auth', 'check_permission', 'check_privilege', 'check_user', 'verify_user',
    'UserCheck',
}

INLINE = [
    ('HTTP_COOKIE', re.compile(r'\bHTTP_COOKIE\b', re.I)),
    ('stok', re.compile(r'\bstok\b', re.I)),
    ('sessionid', re.compile(r'sessionid', re.I)),
    ('session_id', re.compile(r'session_id', re.I)),
    ('sess_id', re.compile(r'sess_id', re.I)),
    ('SESSID', re.compile(r'\bSESSID\b', re.I)),
    ('PHPSESSID', re.compile(r'PHPSESSID', re.I)),
    ('authenticated', re.compile(r'\bauthenticated\b', re.I)),
    ('isLogin', re.compile(r'\bisLogin\b', re.I)),
    ('is_login', re.compile(r'\bis_login\b', re.I)),
]


def _line(text, position):
    start = text.rfind('\n', 0, position) + 1
    end = text.find('\n', position)
    return ' '.join(text[start:end if end >= 0 else len(text)].split())[:180]


def find(text):
    """Return {'evidence', 'line'} if a handler-local auth action exists."""
    if not text:
        return None
    for name in sorted(FUNCS):
        match = re.search(rf'\b{re.escape(name)}\s*\(', text)
        if match:
            return {'evidence': f'调用鉴权函数 {name}()', 'line': _line(text, match.start()),
                    'scope': 'handler_only'}
    for label, pattern in INLINE:
        match = pattern.search(text)
        if match:
            return {'evidence': f'内联会话检查（{label}）', 'line': _line(text, match.start()),
                    'scope': 'handler_only'}
    return None
