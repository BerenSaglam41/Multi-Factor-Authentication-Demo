from flask import Flask, jsonify, render_template, request, redirect, url_for, session
import base64
import hashlib
import hmac
import io
import os
import json
import qrcode
import random
import struct
import time
from urllib.parse import quote

app = Flask(__name__)
app.secret_key = 'demo_secret_key'  # For session management

USERS_FILE = 'users.json'
STOLEN_FILE = 'stolen_credentials.json'
DEMO_PORTAL_USER = 'demo@mfa-secure.local'
DEMO_PORTAL_PASSWORD = 'DemoPass123!'
DEMO_BRUTE_USER = 'brute_demo'
DEMO_BRUTE_PASSWORD = '0420'
PRESENTATION_STATE = {
    'masked_user': '',
    'password_entered': False,
    'password_length': 0,
    'code_source': '',
    'sms_sent': False,
    'sms_code': '',
    'code_entered': False,
    'relay_complete': False,
    'updated_at': ''
}

def demo_timestamp():
    return time.strftime('%Y-%m-%d %H:%M:%S')

def mask_identifier(value):
    value = value.strip()
    if len(value) <= 4:
        return '*' * len(value)
    return value[:2] + ('*' * (len(value) - 4)) + value[-2:]

def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')

def load_users():
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, 'r') as f:
            return json.load(f)
    return {}

def save_users(users):
    with open(USERS_FILE, 'w') as f:
        json.dump(users, f)

def security_methods(record):
    if not isinstance(record, dict):
        return set()
    methods = set(record.get('mfa_methods', [])) if isinstance(record, dict) else set()
    methods.intersection_update({'sms', 'totp', 'biometric'})
    if not record.get('passkey_credential_id'):
        methods.discard('biometric')
    if record.get('passkey_credential_id'):
        methods.add('biometric')
    return methods

def set_mfa_method(username, method, enabled=True):
    record = get_user_record(username)
    if not record:
        return
    methods = security_methods(record)
    if enabled:
        methods.add(method)
    else:
        methods.discard(method)
    if method == 'biometric' and not enabled:
        record['passkey_credential_id'] = ''
    record['mfa_methods'] = sorted(methods)
    users[username] = record
    save_users(users)

def security_summary(username):
    record = get_user_record(username) or {}
    methods = security_methods(record)
    password = str(record.get('password', '')) if isinstance(record, dict) else ''
    score = 20
    if len(password) >= 6:
        score += 10
    elif len(password) >= 4:
        score += 5
    if 'sms' in methods:
        score += 15
    if 'totp' in methods:
        score += 25
    if 'biometric' in methods:
        score += 30
    score = min(score, 100)

    method_labels = {
        'sms': 'SMS kodu',
        'totp': 'Authenticator QR/TOTP',
        'biometric': 'Touch ID / Passkey'
    }
    enabled = [{'key': key, 'label': method_labels[key]} for key in ('sms', 'totp', 'biometric') if key in methods]
    disabled = [{'key': key, 'label': method_labels[key]} for key in ('sms', 'totp', 'biometric') if key not in methods]
    factor_count = 1 + len(enabled)
    if factor_count == 1:
        factor_label = '1FA'
    elif factor_count == 2:
        factor_label = '2FA'
    else:
        factor_label = 'MFA'
    return {
        'score': score,
        'factor_count': factor_count,
        'factor_label': factor_label,
        'enabled': enabled,
        'disabled': disabled
    }

def ensure_demo_user():
    if DEMO_PORTAL_USER not in users:
        users[DEMO_PORTAL_USER] = {
            'password': DEMO_PORTAL_PASSWORD,
            'totp_secret': make_totp_secret(DEMO_PORTAL_USER),
            'mfa_methods': ['sms', 'totp'],
            'passkey_credential_id': '',
            'profile': demo_profile()
        }
        save_users(users)
    elif isinstance(users[DEMO_PORTAL_USER], dict):
        users[DEMO_PORTAL_USER].setdefault('passkey_credential_id', '')
        users[DEMO_PORTAL_USER].setdefault('profile', demo_profile())
        users[DEMO_PORTAL_USER]['mfa_methods'] = sorted(security_methods(users[DEMO_PORTAL_USER]) | {'sms', 'totp'})
        save_users(users)
    if users.get(DEMO_BRUTE_USER) != DEMO_BRUTE_PASSWORD:
        users[DEMO_BRUTE_USER] = DEMO_BRUTE_PASSWORD
        save_users(users)

def load_stolen():
    if os.path.exists(STOLEN_FILE):
        with open(STOLEN_FILE, 'r') as f:
            return json.load(f)
    return []

def save_stolen(stolen):
    with open(STOLEN_FILE, 'w') as f:
        json.dump(stolen, f, indent=2)

def update_presentation_state(**updates):
    PRESENTATION_STATE.update(updates)
    PRESENTATION_STATE['updated_at'] = demo_timestamp()

def sanitize_stolen_entry(entry):
    safe_entry = dict(entry)
    if 'username' in safe_entry:
        safe_entry['username'] = mask_identifier(str(safe_entry['username']))
    if 'password' in safe_entry:
        safe_entry['password_entered'] = True
        safe_entry['password_length'] = len(str(safe_entry.pop('password')))
    if 'code' in safe_entry:
        safe_entry['code_entered'] = True
        safe_entry['code_length'] = len(str(safe_entry.pop('code')))
    return safe_entry

def get_user_record(username):
    record = users.get(username)
    if isinstance(record, dict):
        return record
    if isinstance(record, str):
        return {
            'password': record,
            'totp_secret': make_totp_secret(username),
            'mfa_methods': [],
            'passkey_credential_id': ''
        }
    return None

def make_totp_secret(username):
    digest = hashlib.sha256(f'mfa-demo:{username}'.encode()).digest()
    return base64.b32encode(digest[:20]).decode().rstrip('=')

def totp_code(secret, interval=None):
    if interval is None:
        interval = int(time.time() // 30)
    padded_secret = secret + ('=' * ((8 - len(secret) % 8) % 8))
    key = base64.b32decode(padded_secret, casefold=True)
    msg = struct.pack('>Q', interval)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    token = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(token % 1000000).zfill(6)

def qr_matrix(text, size=21):
    digest = hashlib.sha256(text.encode()).digest()
    bits = ''.join(f'{byte:08b}' for byte in digest)
    matrix = []
    for row in range(size):
        line = []
        for col in range(size):
            finder = (
                (row < 7 and col < 7) or
                (row < 7 and col >= size - 7) or
                (row >= size - 7 and col < 7)
            )
            if finder:
                edge = row in (0, 6, size - 7, size - 1) or col in (0, 6, size - 7, size - 1)
                center = 2 <= row % (size - 7) <= 4 and 2 <= col % (size - 7) <= 4
                line.append(edge or center)
            else:
                bit = bits[(row * size + col) % len(bits)]
                line.append(bit == '1')
        matrix.append(line)
    return matrix

def qr_data_uri(text):
    image = qrcode.make(text, border=2, box_size=10)
    buffer = io.BytesIO()
    image.save(buffer, format='PNG')
    encoded = base64.b64encode(buffer.getvalue()).decode()
    return f'data:image/png;base64,{encoded}'

def demo_risk_events():
    return [
        {'label': 'Sadece şifre', 'risk': 'Yüksek', 'detail': 'Brute force, sızıntı ve yeniden kullanılan şifrelerle hesap ele geçirilebilir.'},
        {'label': 'SMS/e-posta kodu', 'risk': 'Orta', 'detail': 'Şifreye ek katman sağlar; phishing veya SIM swap ile kandırılabilir.'},
        {'label': 'Authenticator QR/TOTP', 'risk': 'Düşük-Orta', 'detail': 'Kod cihazda üretilir, ağdan gönderilmez; yine de sahte site koda canlı olarak isteyebilir.'},
        {'label': 'Passkey/parmak izi', 'risk': 'Düşük', 'detail': 'Biyometri cihazdan çıkmaz, site alan adına bağlı kriptografik imza kullanılır.'}
    ]

def demo_profile():
    return {
        'plan': 'Standart Demo',
        'phone': 'Kayıtlı cihaz',
        'invoice': 'Yok',
        'renewal': 'Yok',
        'email': DEMO_PORTAL_USER,
        'security_score': 86,
        'recent_events': ['SMS 2FA basarili', 'Touch ID hazir', 'Yeni cihaz kontrol edildi']
    }

users = load_users()
ensure_demo_user()
stolen_credentials = load_stolen()

@app.route('/')
def home():
    return render_template(
        'home.html',
        risks=demo_risk_events(),
        registered_user=request.args.get('registered', '').strip()
    )

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        if username in users:
            return render_template('register.html', error="Username already exists")
        if not password.isdigit() or len(password) > 10:
            return render_template('register.html', error="Şifre sadece sayı içermeli ve en fazla 10 hane olmalı")
        users[username] = {
            'password': password,
            'totp_secret': make_totp_secret(username),
            'mfa_methods': [],
            'passkey_credential_id': '',
            'profile': {
                'plan': 'Demo hesap',
                'phone': 'Tanımlı değil',
                'invoice': 'Yok',
                'renewal': 'Yok',
                'email': username,
                'recent_events': ['Hesap oluşturuldu']
            }
        }
        save_users(users)
        return redirect(url_for('home', registered=username))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        record = get_user_record(username)
        if record and record['password'] == password:
            session['username'] = username
            mode = 'totp'
            session['mfa_mode'] = mode
            session['2fa_code'] = totp_code(record['totp_secret'])
            return redirect(url_for('verify_2fa'))
        else:
            return render_template('login.html', error="Invalid credentials")
    return render_template('login.html')

@app.route('/basic_login', methods=['GET', 'POST'])
def basic_login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        record = get_user_record(username)
        if record and record['password'] == password:
            session['basic_username'] = username
            return redirect(url_for('basic_dashboard'))
        return render_template('basic_login.html', error='Hatalı kullanıcı adı veya şifre')
    return render_template('basic_login.html', demo_user=DEMO_BRUTE_USER, demo_password=DEMO_BRUTE_PASSWORD)

@app.route('/basic_dashboard')
def basic_dashboard():
    username = session.get('basic_username')
    if not username:
        return redirect(url_for('basic_login'))
    return render_template('basic_dashboard.html', username=username, security=security_summary(username))

@app.route('/fake_login', methods=['GET', 'POST'])
def fake_login():
    error = None
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if not username.strip() or not password:
            return render_template('fake_login.html', error="Telefon numarası ve şifre zorunludur")

        # Training-safe log: do not store passwords or usable credentials.
        stolen_entry = {
            'timestamp': demo_timestamp(),
            'username': mask_identifier(username),
            'password_entered': True,
            'password_length': len(password),
            'type': 'login_attempt'
        }
        stolen_credentials.append(stolen_entry)
        save_stolen(stolen_credentials)

        session['phished_username'] = mask_identifier(username)
        session['relay_username'] = mask_identifier(username)
        relay_code = str(random.randint(100000, 999999))
        session['phished_2fa_code'] = relay_code
        update_presentation_state(
            masked_user=mask_identifier(username),
            password_entered=True,
            password_length=len(password),
            code_source='NovaCell',
            sms_sent=True,
            sms_code=relay_code,
            code_entered=False,
            relay_complete=False
        )
        print(f"Phishing simulation login step: user={mask_identifier(username)}, password_entered=True")
        return redirect(url_for('fake_verify_2fa'))
    return render_template('fake_login.html', error=error, demo_user=DEMO_PORTAL_USER, demo_password=DEMO_PORTAL_PASSWORD)

@app.route('/fake_verify_2fa', methods=['GET', 'POST'])
def fake_verify_2fa():
    if 'phished_username' not in session or 'phished_2fa_code' not in session:
        return redirect(url_for('fake_login'))
    if request.method == 'POST':
        code = request.form['code']
        username = session['phished_username']

        if not code.isdigit() or len(code) != 6:
            return render_template('fake_verify_2fa.html', error="Lütfen 6 haneli doğrulama kodunu giriniz")
        if code != session.get('phished_2fa_code'):
            return render_template('fake_verify_2fa.html', error="Kod hatalı veya süresi doldu")

        # Training-safe log: record only that a code was submitted, not the code.
        stolen_entry = {
            'timestamp': demo_timestamp(),
            'username': username,
            'code_entered': True,
            'code_length': len(code),
            'type': '2fa_attempt'
        }
        stolen_credentials.append(stolen_entry)
        save_stolen(stolen_credentials)

        session['relay_completed'] = True
        update_presentation_state(code_entered=True, relay_complete=True)
        session.pop('phished_2fa_code')
        session.pop('phished_username')
        print(f"Phishing simulation MFA step completed: user={username}, code_entered=True")
        return redirect(url_for('fake_maintenance'))
    return render_template('fake_verify_2fa.html')

@app.route('/fake_maintenance')
def fake_maintenance():
    if not session.get('relay_completed'):
        return redirect(url_for('fake_login'))
    session['portal_username'] = DEMO_PORTAL_USER
    session['portal_auth_method'] = 'phishing_relay_simulation'
    session.pop('relay_completed', None)
    return render_template('fake_maintenance.html')

@app.route('/presentation')
def presentation():
    update_presentation_state(
        masked_user='',
        password_entered=False,
        password_length=0,
        code_source='',
        sms_sent=False,
        sms_code='',
        code_entered=False,
        relay_complete=False
    )
    return render_template('presentation.html')

@app.route('/real_relay_view')
def real_relay_view():
    return render_template('real_relay_view.html')

@app.route('/relay_state')
def relay_state():
    return PRESENTATION_STATE

@app.route('/sms_inbox')
def sms_inbox():
    return render_template('sms_inbox.html', state=PRESENTATION_STATE)

@app.route('/portal', methods=['GET', 'POST'])
def portal_login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        record = get_user_record(username)
        if record and record['password'] == password:
            session['portal_pending_user'] = username
            code = str(random.randint(100000, 999999))
            session['portal_code'] = code
            set_mfa_method(username, 'sms', True)
            update_presentation_state(
                masked_user=mask_identifier(username),
                password_entered=True,
                password_length=len(password),
                code_source='MFA Secure',
                sms_sent=True,
                sms_code=code,
                code_entered=False,
                relay_complete=False
            )
            return redirect(url_for('portal_mfa'))
        return render_template('portal_login.html', error='Kullanici adi veya sifre hatali')
    return render_template('portal_login.html')

@app.route('/portal/mfa', methods=['GET', 'POST'])
def portal_mfa():
    if 'portal_pending_user' not in session or 'portal_code' not in session:
        return redirect(url_for('portal_login'))
    if request.method == 'POST':
        if request.form.get('code') == session['portal_code']:
            session['portal_username'] = session.pop('portal_pending_user')
            session.pop('portal_code', None)
            session['portal_auth_method'] = 'legitimate_mfa'
            update_presentation_state(code_entered=True, relay_complete=True)
            return redirect(url_for('portal_dashboard'))
        return render_template('portal_mfa.html', error='Kod hatali')
    return render_template('portal_mfa.html')

@app.route('/portal/dashboard')
def portal_dashboard():
    username = session.get('portal_username')
    if not username:
        return redirect(url_for('portal_login'))
    record = get_user_record(username) or {}
    profile = record.get('profile', demo_profile()) if isinstance(record, dict) else demo_profile()
    return render_template(
        'portal_dashboard.html',
        username=username,
        profile=profile,
        security=security_summary(username),
        auth_method=session.get('portal_auth_method', 'unknown')
    )

@app.route('/verify_2fa', methods=['GET', 'POST'])
def verify_2fa():
    if 'username' not in session or '2fa_code' not in session:
        return redirect(url_for('login'))
    mode = session.get('mfa_mode', 'totp')
    username = session['username']
    record = get_user_record(username)
    current_totp = totp_code(record['totp_secret']) if record else None
    if request.method == 'POST':
        code = request.form.get('code', '')
        if code == current_totp:
            session.pop('2fa_code', None)
            session.pop('mfa_mode', None)
            return redirect(url_for('dashboard'))
        else:
            return render_template('verify_2fa.html', error="Invalid MFA proof", mode=mode)
    return render_template('verify_2fa.html', mode=mode)

@app.route('/mfa_lab')
def mfa_lab():
    return render_template('mfa_lab.html', risks=demo_risk_events())

@app.route('/qr_setup')
def qr_setup():
    selected_user = request.args.get('user', '').strip()
    if not selected_user:
        return render_template(
            'qr_setup.html',
            selected_user='',
            secret='',
            otpauth_uri='',
            qr_image='',
            error=None
        )

    record = get_user_record(selected_user)
    if not record:
        return render_template(
            'qr_setup.html',
            selected_user=selected_user,
            secret='',
            otpauth_uri='',
            qr_image='',
            error='Bu kullanıcı bulunamadı. Önce kayıt oluştur.'
        )

    secret = record['totp_secret']
    set_mfa_method(selected_user, 'totp', True)
    issuer = 'MFA Sunum Laboratuvari'
    uri = f"otpauth://totp/{quote(issuer)}:{quote(selected_user)}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"
    return render_template(
        'qr_setup.html',
        selected_user=selected_user,
        secret=secret,
        otpauth_uri=uri,
        qr_image=qr_data_uri(uri),
        error=None,
        seconds_left=30 - int(time.time() % 30)
    )

@app.route('/biometric_login')
def biometric_login():
    return render_template('biometric_login.html', username=DEMO_PORTAL_USER)

@app.route('/passkey/register/options', methods=['POST'])
def passkey_register_options():
    username = request.json.get('username', DEMO_PORTAL_USER)
    record = get_user_record(username)
    if not record:
        return jsonify({'error': 'Kullanici bulunamadi'}), 404
    challenge = b64url(os.urandom(32))
    session['passkey_register_challenge'] = challenge
    session['passkey_register_user'] = username
    options = {
        'challenge': challenge,
        'rp': {'name': 'MFA Secure Local'},
        'user': {
            'id': b64url(hashlib.sha256(username.encode()).digest()[:16]),
            'name': username,
            'displayName': username
        },
        'pubKeyCredParams': [
            {'type': 'public-key', 'alg': -7},
            {'type': 'public-key', 'alg': -257}
        ],
        'authenticatorSelection': {
            'authenticatorAttachment': 'platform',
            'residentKey': 'required',
            'requireResidentKey': True,
            'userVerification': 'required'
        },
        'timeout': 60000,
        'attestation': 'none'
    }
    return jsonify(options)

@app.route('/passkey/register/verify', methods=['POST'])
def passkey_register_verify():
    username = session.get('passkey_register_user')
    credential_id = request.json.get('rawId', '')
    record = get_user_record(username) if username else None
    if not record or not credential_id:
        return jsonify({'ok': False}), 400
    record['passkey_credential_id'] = credential_id
    record['mfa_methods'] = sorted(security_methods(record) | {'biometric'})
    users[username] = record
    save_users(users)
    return jsonify({'ok': True})

@app.route('/passkey/reset', methods=['POST'])
def passkey_reset():
    username = request.json.get('username', DEMO_PORTAL_USER)
    record = get_user_record(username)
    if not record:
        return jsonify({'ok': False, 'error': 'Kullanici bulunamadi'}), 404
    set_mfa_method(username, 'biometric', False)
    return jsonify({'ok': True})

@app.route('/passkey/login/options', methods=['POST'])
def passkey_login_options():
    username = request.json.get('username', DEMO_PORTAL_USER)
    record = get_user_record(username)
    credential_id = record.get('passkey_credential_id') if record else ''
    if not credential_id:
        return jsonify({'error': 'Once Touch ID kaydet'}), 400
    challenge = b64url(os.urandom(32))
    session['passkey_login_challenge'] = challenge
    session['passkey_login_user'] = username
    return jsonify({
        'challenge': challenge,
        'allowCredentials': [{'type': 'public-key', 'id': credential_id}],
        'userVerification': 'required',
        'timeout': 60000
    })

@app.route('/passkey/login/verify', methods=['POST'])
def passkey_login_verify():
    username = session.get('passkey_login_user')
    credential_id = request.json.get('rawId', '')
    record = get_user_record(username) if username else None
    if not record or credential_id != record.get('passkey_credential_id'):
        return jsonify({'ok': False}), 400
    set_mfa_method(username, 'biometric', True)
    session['portal_username'] = username
    session['portal_auth_method'] = 'passkey_touch_id'
    return jsonify({'ok': True, 'redirect': url_for('portal_dashboard')})

@app.route('/attack_story')
def attack_story():
    return render_template('attack_story.html', risks=demo_risk_events())

@app.route('/stolen_data')
def stolen_data():
    safe_stolen = [sanitize_stolen_entry(entry) for entry in stolen_credentials]
    return render_template('stolen_data.html', stolen=safe_stolen)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    username = session['username']
    return render_template('dashboard.html', username=username, security=security_summary(username))

@app.route('/logout')
def logout():
    session.pop('username', None)
    session.pop('portal_username', None)
    session.pop('portal_pending_user', None)
    session.pop('portal_code', None)
    session.pop('portal_auth_method', None)
    session.pop('basic_username', None)
    return redirect(url_for('home'))

if __name__ == '__main__':
    app.run(debug=True, port=5001)
