from flask import Flask, request, jsonify, session
from flask_cors import CORS
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
import jwt
import datetime
import requests
from functools import wraps
import os
from dotenv import load_dotenv
from models import db, User, CloudflareAccount, AuditLog
import pyotp
import qrcode
import io
import base64

# Load environment variables
load_dotenv()

app = Flask(__name__)
CORS(app, supports_credentials=True, origins=["http://localhost:3000"])

# Configuration
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///cloudflare_bot.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True in production with HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Initialize extensions
db.init_app(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager()
login_manager.init_app(app)

# JWT Configuration
JWT_SECRET = os.getenv('JWT_SECRET', 'jwt-secret-key-change-in-production')
JWT_ALGORITHM = 'HS256'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def create_token(user_id):
    """Create JWT token"""
    payload = {
        'exp': datetime.datetime.utcnow() + datetime.timedelta(days=1),
        'iat': datetime.datetime.utcnow(),
        'sub': user_id
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def token_required(f):
    """Decorator for token authentication"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            token = request.headers['Authorization'].split(" ")[1]
        
        if not token:
            return jsonify({'error': 'Token is missing'}), 401
        
        try:
            data = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            current_user = User.query.get(data['sub'])
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token has expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid token'}), 401
        except:
            return jsonify({'error': 'Token verification failed'}), 401
        
        return f(current_user, *args, **kwargs)
    return decorated

def log_audit(user_id, action, details):
    """Log audit trail"""
    audit = AuditLog(
        user_id=user_id,
        action=action,
        details=details,
        ip_address=request.remote_addr
    )
    db.session.add(audit)
    db.session.commit()

# Cloudflare API Functions
class CloudflareAPI:
    @staticmethod
    def verify_token(api_token):
        """Verify Cloudflare API token"""
        headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        try:
            response = requests.get('https://api.cloudflare.com/client/v4/user/tokens/verify', headers=headers)
            return response.status_code == 200, response.json()
        except Exception as e:
            return False, {'error': str(e)}
    
    @staticmethod
    def list_zones(api_token):
        """List all zones accessible by the token"""
        headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        try:
            response = requests.get('https://api.cloudflare.com/client/v4/zones', headers=headers)
            if response.status_code == 200:
                return True, response.json()['result']
            return False, response.json()
        except Exception as e:
            return False, {'error': str(e)}
    
    @staticmethod
    def list_dns_records(api_token, zone_id):
        """List DNS records for a zone"""
        headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        try:
            response = requests.get(f'https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records', headers=headers)
            if response.status_code == 200:
                return True, response.json()['result']
            return False, response.json()
        except Exception as e:
            return False, {'error': str(e)}
    
    @staticmethod
    def create_dns_record(api_token, zone_id, record_data):
        """Create a new DNS record"""
        headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        try:
            response = requests.post(
                f'https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records',
                headers=headers,
                json=record_data
            )
            if response.status_code == 200:
                return True, response.json()['result']
            return False, response.json()
        except Exception as e:
            return False, {'error': str(e)}
    
    @staticmethod
    def update_dns_record(api_token, zone_id, record_id, record_data):
        """Update a DNS record"""
        headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        try:
            response = requests.put(
                f'https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}',
                headers=headers,
                json=record_data
            )
            if response.status_code == 200:
                return True, response.json()['result']
            return False, response.json()
        except Exception as e:
            return False, {'error': str(e)}
    
    @staticmethod
    def delete_dns_record(api_token, zone_id, record_id):
        """Delete a DNS record"""
        headers = {
            'Authorization': f'Bearer {api_token}',
            'Content-Type': 'application/json'
        }
        try:
            response = requests.delete(
                f'https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}',
                headers=headers
            )
            if response.status_code == 200:
                return True, response.json()['result']
            return False, response.json()
        except Exception as e:
            return False, {'error': str(e)}

# Authentication Routes
@app.route('/api/register', methods=['POST'])
def register():
    """Register a new user"""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    if User.query.filter_by(username=username).first():
        return jsonify({'error': 'Username already exists'}), 400
    
    # Generate 2FA secret
    two_factor_secret = pyotp.random_base32()
    
    user = User(
        username=username,
        password_hash=bcrypt.generate_password_hash(password).decode('utf-8'),
        two_factor_secret=two_factor_secret
    )
    
    db.session.add(user)
    db.session.commit()
    
    # Generate QR code for 2FA setup
    uri = user.get_2fa_uri()
    qr = qrcode.make(uri)
    buffered = io.BytesIO()
    qr.save(buffered)
    qr_base64 = base64.b64encode(buffered.getvalue()).decode()
    
    return jsonify({
        'message': 'User created successfully',
        'qr_code': qr_base64,
        'secret': two_factor_secret,
        'setup_uri': uri
    }), 201

@app.route('/api/login', methods=['POST'])
def login():
    """User login with password"""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')
    
    user = User.query.filter_by(username=username).first()
    
    if not user or not bcrypt.check_password_hash(user.password_hash, password):
        return jsonify({'error': 'Invalid credentials'}), 401
    
    # Return success but require 2FA verification
    return jsonify({
        'message': 'Password verified, 2FA required',
        'user_id': user.id,
        'requires_2fa': True
    }), 200

@app.route('/api/verify-2fa', methods=['POST'])
def verify_2fa():
    """Verify 2FA token"""
    data = request.get_json()
    user_id = data.get('user_id')
    token = data.get('token')
    
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    if not user.verify_2fa(token):
        return jsonify({'error': 'Invalid 2FA token'}), 401
    
    # Generate JWT token
    jwt_token = create_token(user.id)
    
    log_audit(user.id, 'LOGIN', 'User logged in successfully')
    
    return jsonify({
        'message': 'Authentication successful',
        'token': jwt_token,
        'user': {
            'id': user.id,
            'username': user.username
        }
    }), 200

@app.route('/api/logout', methods=['POST'])
@token_required
def logout(current_user):
    """Logout user"""
    log_audit(current_user.id, 'LOGOUT', 'User logged out')
    return jsonify({'message': 'Logged out successfully'}), 200

# Cloudflare Account Management
@app.route('/api/cloudflare/accounts', methods=['POST'])
@token_required
def add_cloudflare_account(current_user):
    """Add Cloudflare account with API token"""
    data = request.get_json()
    account_name = data.get('account_name')
    api_token = data.get('api_token')
    zone_id = data.get('zone_id')
    
    # Verify the API token
    is_valid, result = CloudflareAPI.verify_token(api_token)
    if not is_valid:
        return jsonify({'error': 'Invalid Cloudflare API token'}), 400
    
    # Get zone information if zone_id is provided
    zone_name = None
    if zone_id:
        success, zones = CloudflareAPI.list_zones(api_token)
        if success:
            zone = next((z for z in zones if z['id'] == zone_id), None)
            if zone:
                zone_name = zone['name']
    
    account = CloudflareAccount(
        user_id=current_user.id,
        account_name=account_name,
        api_token=api_token,
        zone_id=zone_id,
        zone_name=zone_name
    )
    
    db.session.add(account)
    db.session.commit()
    
    log_audit(current_user.id, 'ADD_ACCOUNT', f'Added Cloudflare account: {account_name}')
    
    return jsonify({
        'message': 'Cloudflare account added successfully',
        'account_id': account.id
    }), 201

@app.route('/api/cloudflare/accounts', methods=['GET'])
@token_required
def get_cloudflare_accounts(current_user):
    """Get user's Cloudflare accounts"""
    accounts = CloudflareAccount.query.filter_by(user_id=current_user.id).all()
    
    result = []
    for account in accounts:
        # Mask API token for security
        masked_token = account.api_token[:8] + '...' + account.api_token[-4:]
        
        result.append({
            'id': account.id,
            'account_name': account.account_name,
            'api_token_masked': masked_token,
            'zone_id': account.zone_id,
            'zone_name': account.zone_name,
            'is_default': account.is_default,
            'created_at': account.created_at.isoformat()
        })
    
    return jsonify(result), 200

# DNS Management Routes
@app.route('/api/cloudflare/zones', methods=['GET'])
@token_required
def get_zones(current_user):
    """Get all zones for a specific account"""
    account_id = request.args.get('account_id')
    account = CloudflareAccount.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not account:
        return jsonify({'error': 'Account not found or access denied'}), 404
    
    success, result = CloudflareAPI.list_zones(account.api_token)
    
    if not success:
        return jsonify({'error': 'Failed to fetch zones'}), 500
    
    log_audit(current_user.id, 'LIST_ZONES', f'Listed zones for account: {account.account_name}')
    
    return jsonify(result), 200

@app.route('/api/cloudflare/dns-records', methods=['GET'])
@token_required
def get_dns_records(current_user):
    """Get DNS records for a zone"""
    account_id = request.args.get('account_id')
    zone_id = request.args.get('zone_id')
    
    account = CloudflareAccount.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not account:
        return jsonify({'error': 'Account not found or access denied'}), 404
    
    success, result = CloudflareAPI.list_dns_records(account.api_token, zone_id)
    
    if not success:
        return jsonify({'error': 'Failed to fetch DNS records'}), 500
    
    log_audit(current_user.id, 'LIST_RECORDS', f'Listed DNS records for zone: {zone_id}')
    
    return jsonify(result), 200

@app.route('/api/cloudflare/dns-records', methods=['POST'])
@token_required
def create_dns_record(current_user):
    """Create a new DNS record"""
    data = request.get_json()
    account_id = data.get('account_id')
    zone_id = data.get('zone_id')
    record_data = data.get('record_data')
    
    account = CloudflareAccount.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not account:
        return jsonify({'error': 'Account not found or access denied'}), 404
    
    success, result = CloudflareAPI.create_dns_record(account.api_token, zone_id, record_data)
    
    if not success:
        return jsonify({'error': 'Failed to create DNS record'}), 500
    
    log_audit(current_user.id, 'CREATE_RECORD', 
              f'Created DNS record: {record_data.get("type")} {record_data.get("name")}')
    
    return jsonify(result), 201

@app.route('/api/cloudflare/dns-records/<record_id>', methods=['PUT'])
@token_required
def update_dns_record(current_user, record_id):
    """Update a DNS record"""
    data = request.get_json()
    account_id = data.get('account_id')
    zone_id = data.get('zone_id')
    record_data = data.get('record_data')
    
    account = CloudflareAccount.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not account:
        return jsonify({'error': 'Account not found or access denied'}), 404
    
    success, result = CloudflareAPI.update_dns_record(account.api_token, zone_id, record_id, record_data)
    
    if not success:
        return jsonify({'error': 'Failed to update DNS record'}), 500
    
    log_audit(current_user.id, 'UPDATE_RECORD', 
              f'Updated DNS record: {record_id}')
    
    return jsonify(result), 200

@app.route('/api/cloudflare/dns-records/<record_id>', methods=['DELETE'])
@token_required
def delete_dns_record(current_user, record_id):
    """Delete a DNS record"""
    account_id = request.args.get('account_id')
    zone_id = request.args.get('zone_id')
    
    account = CloudflareAccount.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not account:
        return jsonify({'error': 'Account not found or access denied'}), 404
    
    success, result = CloudflareAPI.delete_dns_record(account.api_token, zone_id, record_id)
    
    if not success:
        return jsonify({'error': 'Failed to delete DNS record'}), 500
    
    log_audit(current_user.id, 'DELETE_RECORD', 
              f'Deleted DNS record: {record_id}')
    
    return jsonify({'message': 'DNS record deleted successfully'}), 200

# Audit Logs
@app.route('/api/audit-logs', methods=['GET'])
@token_required
def get_audit_logs(current_user):
    """Get user's audit logs"""
    logs = AuditLog.query.filter_by(user_id=current_user.id).order_by(AuditLog.timestamp.desc()).limit(100).all()
    
    result = []
    for log in logs:
        result.append({
            'id': log.id,
            'action': log.action,
            'details': log.details,
            'ip_address': log.ip_address,
            'timestamp': log.timestamp.isoformat()
        })
    
    return jsonify(result), 200

# Health Check
@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy'}), 200

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        # Create admin user if not exists
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                password_hash=bcrypt.generate_password_hash('admin123').decode('utf-8'),
                two_factor_secret=pyotp.random_base32()
            )
            db.session.add(admin)
            db.session.commit()
            print("Admin user created: username='admin', password='admin123'")
    
    app.run(debug=True, port=5000)
