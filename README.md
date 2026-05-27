"""
app.py
Flask web application with SQL injection detection and role-based access.
"""

from flask import Flask, render_template, request, redirect, session, abort
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
from predictor import check_for_sqli, sqli_score
import os
import subprocess
import re
from datetime import datetime

app = Flask(__name__)
app.secret_key = "your-secret-key-12345-change-in-production"

# Database configuration
DB_CONFIG = {
    "host": "localhost",
    "user": "root", 
    "password": "pass123",
    "database": "secure_login_db"
}

def get_db_connection():
    """Create database connection."""
    try:
        return mysql.connector.connect(**DB_CONFIG)
    except Exception as e:
        print(f"Database connection error: {e}")
        return None

def get_client_mac(ip_address):
    """Get MAC address from IP address."""
    try:
        if ip_address in ['127.0.0.1', 'localhost']:
            result = subprocess.run(['getmac'], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Device' not in line and len(line.strip()) > 0:
                        mac_match = re.search(r'([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})', line)
                        if mac_match:
                            return mac_match.group(0)
        return "Unknown"
    except Exception as e:
        print(f"MAC address lookup failed: {e}")
        return "Lookup_Failed"

def get_client_info():
    """Get comprehensive client information."""
    ip_address = request.remote_addr
    user_agent = request.headers.get('User-Agent', 'Unknown')
    mac_address = get_client_mac(ip_address)
    
    return {
        'ip_address': ip_address,
        'mac_address': mac_address,
        'user_agent': user_agent[:200]
    }

def is_ip_blocked(ip_address):
    """Check if IP address is blocked."""
    conn = get_db_connection()
    if conn is None:
        return False
    
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM blocked_ips WHERE ip_address = %s", (ip_address,))
        result = cursor.fetchone()
        cursor.close()
        return result is not None
    except Exception as e:
        print(f"Error checking blocked IPs: {e}")
        return False
    finally:
        conn.close()

def log_security_event(input_text, prediction, confidence, client_info):
    """Log security events to database."""
    conn = get_db_connection()
    if conn is None:
        return False
    
    try:
        cursor = conn.cursor()
        truncated_input = input_text[:500] if input_text else ''
        
        cursor.execute(
            """INSERT INTO security_logs 
               (input_text, prediction, confidence, ip_address, mac_address, user_agent) 
               VALUES (%s, %s, %s, %s, %s, %s)""",
            (truncated_input, prediction, float(confidence), 
             client_info['ip_address'], client_info['mac_address'],
             client_info['user_agent'])
        )
        conn.commit()
        cursor.close()
        print(f"🔒 Security event logged: {prediction} from {client_info['ip_address']}")
        return True
    except Exception as e:
        print(f"Logging error: {e}")
        return False
    finally:
        conn.close()

def block_ip_address(ip_address, mac_address, reason, blocked_by="system"):
    """Block an IP address."""
    conn = get_db_connection()
    if conn is None:
        return False
    
    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT IGNORE INTO blocked_ips (ip_address, mac_address, reason, blocked_by) VALUES (%s, %s, %s, %s)",
            (ip_address, mac_address, reason, blocked_by)
        )
        conn.commit()
        cursor.close()
        print(f"⛔ IP blocked: {ip_address} - {reason}")
        return True
    except Exception as e:
        print(f"Error blocking IP: {e}")
        return False
    finally:
        conn.close()

# Emergency unblock routes
@app.route('/emergency-unblock')
def emergency_unblock():
    """Emergency route to unblock current IP."""
    client_info = get_client_info()
    ip_address = client_info['ip_address']
    
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM blocked_ips WHERE ip_address = %s", (ip_address,))
            cursor.execute("DELETE FROM security_logs WHERE ip_address = %s", (ip_address,))
            conn.commit()
            cursor.close()
            
            return f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>IP Unblocked</title>
                <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
            </head>
            <body class="bg-success text-white">
                <div class="container text-center" style="padding: 100px;">
                    <h1>✅ IP Successfully Unblocked!</h1>
                    <h3>Your IP {ip_address} has been unblocked</h3>
                    <p class="fs-5">You can now login normally</p>
                    <a href="/" class="btn btn-light btn-lg mt-3">➡️ Go to Login Page</a>
                </div>
            </body>
            </html>
            """
        except Exception as e:
            return f"Error: {e}"
        finally:
            conn.close()
    return "Database connection failed"

@app.route('/nuclear-unblock')
def nuclear_unblock():
    """Unblock ALL IP addresses and clear all logs."""
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM blocked_ips")
            cursor.execute("DELETE FROM security_logs")
            conn.commit()
            cursor.close()
            
            return """
            <!DOCTYPE html>
            <html>
            <head>
                <title>All IPs Unblocked</title>
                <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet">
            </head>
            <body class="bg-warning">
                <div class="container text-center" style="padding: 100px;">
                    <h1>☢️ Nuclear Unblock Complete!</h1>
                    <h3>All IP addresses have been unblocked</h3>
                    <p class="fs-5">All security logs have been cleared</p>
                    <a href="/" class="btn btn-primary btn-lg mt-3">➡️ Go to Login Page</a>
                </div>
            </body>
            </html>
            """
        except Exception as e:
            return f"Error: {e}"
        finally:
            conn.close()
    return "Database connection failed"

# Main application routes
@app.route('/')
def home():
    """Home page with login form."""
    client_info = get_client_info()
    
    # Check if IP is blocked
    if is_ip_blocked(client_info['ip_address']):
        return render_template('blocked.html', 
                             ip_address=client_info['ip_address'],
                             reason="Your IP address has been blocked for security violations.",
                             now=datetime.now())
    
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    """Handle user login with SQL injection detection."""
    client_info = get_client_info()
    
    # Check if IP is blocked before processing
    if is_ip_blocked(client_info['ip_address']):
        return render_template('blocked.html', 
                             ip_address=client_info['ip_address'],
                             reason="Your IP address has been blocked for security violations.",
                             now=datetime.now())
    
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()

    if not username or not password:
        return render_template('error.html', message="Username and password are required.")

    # ML-based SQL injection detection
    combined_input = f"username:{username} password:{password}"
    try:
        sql_score = sqli_score(combined_input)
        is_malicious = check_for_sqli(combined_input)
        
        # Log all login attempts
        log_security_event(combined_input, "LOGIN_ATTEMPT", sql_score, client_info)
        
    except Exception as e:
        print(f"ML Model Error: {e}")
        return render_template('error.html', message="Security system error.")

    # BLOCK malicious attempts and block IP
    if is_malicious:
        # Block the IP address
        block_reason = f"SQL injection attempt: {combined_input[:100]}"
        block_ip_address(client_info['ip_address'], client_info['mac_address'], block_reason)
        
        log_security_event(combined_input, "SQLi_BLOCKED_IP_BANNED", sql_score, client_info)
        
        return render_template('blocked.html',
                             ip_address=client_info['ip_address'],
                             reason="SQL injection attempt detected. Your IP has been blocked.",
                             now=datetime.now())

    # Authenticate user
    conn = get_db_connection()
    if conn is None:
        return render_template('error.html', message="Database connection failed.")

    try:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, username, password, role FROM users WHERE username = %s", 
            (username,)
        )
        user = cursor.fetchone()
        cursor.close()
    except Exception as e:
        print(f"Database query error: {e}")
        return render_template('error.html', message="Authentication error.")
    finally:
        conn.close()

    if user and check_password_hash(user['password'], password):
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        session['client_ip'] = client_info['ip_address']
        session['client_mac'] = client_info['mac_address']
        
        # Log successful login
        log_security_event(f"SUCCESS_LOGIN: {username}", "LEGITIMATE_LOGIN", 0.0, client_info)
        
        # Redirect based on role
        if user['role'] == 'admin':
            return redirect('/admin/dashboard')
        else:
            return redirect('/user/dashboard')
    else:
        log_security_event(combined_input, "FAILED_LOGIN", sql_score, client_info)
        return render_template('error.html', message="Invalid username or password.")

@app.route('/user/dashboard')
def user_dashboard():
    """User dashboard."""
    if 'user_id' not in session or session['role'] != 'user':
        return redirect('/')
    
    return render_template('user_dashboard.html', 
                         username=session['username'],
                         ip_address=session['client_ip'])

@app.route('/admin/dashboard')
def admin_dashboard():
    """Admin dashboard with security monitoring."""
    if 'user_id' not in session or session['role'] != 'admin':
        return redirect('/')
    
    conn = get_db_connection()
    users = []
    security_logs = []
    blocked_ips = []
    
    if conn:
        try:
            cursor = conn.cursor(dictionary=True)
            
            # Get all users
            cursor.execute("SELECT id, username, role, created_at FROM users ORDER BY created_at DESC")
            users = cursor.fetchall()
            
            # Get security logs
            cursor.execute("""
                SELECT input_text, prediction, confidence, ip_address, mac_address, user_agent, timestamp 
                FROM security_logs 
                ORDER BY timestamp DESC 
                LIMIT 50
            """)
            security_logs = cursor.fetchall()
            
            # Get blocked IPs
            cursor.execute("SELECT ip_address, mac_address, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC")
            blocked_ips = cursor.fetchall()
            
            cursor.close()
        except Exception as e:
            print(f"Error fetching admin data: {e}")
        finally:
            conn.close()
    
    return render_template('admin_dashboard.html',
                         username=session['username'],
                         users=users,
                         security_logs=security_logs,
                         blocked_ips=blocked_ips)

@app.route('/admin/block-ip', methods=['POST'])
def admin_block_ip():
    """Admin manually block an IP address."""
    if 'user_id' not in session or session['role'] != 'admin':
        abort(403)
    
    ip_address = request.form.get('ip_address', '').strip()
    reason = request.form.get('reason', 'Manual block by admin').strip()
    
    if ip_address:
        client_info = get_client_info()
        success = block_ip_address(ip_address, "Unknown", reason, session['username'])
        
        if success:
            log_security_event(f"Manual IP block: {ip_address}", "ADMIN_BLOCK", 1.0, client_info)
    
    return redirect('/admin/dashboard')

@app.route('/admin/unblock-ip/<ip_address>')
def admin_unblock_ip(ip_address):
    """Admin unblock an IP address."""
    if 'user_id' not in session or session['role'] != 'admin':
        abort(403)
    
    conn = get_db_connection()
    if conn:
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM blocked_ips WHERE ip_address = %s", (ip_address,))
            conn.commit()
            cursor.close()
            
            # Log the action
            client_info = get_client_info()
            log_security_event(f"Manual IP unblock: {ip_address}", "ADMIN_UNBLOCK", 0.0, client_info)
            
        except Exception as e:
            print(f"Error unblocking IP: {e}")
        finally:
            conn.close()
    
    return redirect('/admin/dashboard')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration."""
    client_info = get_client_info()
    
    # Check if IP is blocked
    if is_ip_blocked(client_info['ip_address']):
        return render_template('blocked.html', 
                             ip_address=client_info['ip_address'],
                             reason="Your IP address has been blocked for security violations.",
                             now=datetime.now())
    
    if request.method == 'GET':
        return render_template('register.html')
    
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()

    if not username or not password:
        return render_template('error.html', message="Username and password required.")

    # Basic validation
    if len(username) < 3 or len(username) > 50:
        return render_template('error.html', message="Username must be 3-50 characters long.")
    
    if len(password) < 4:
        return render_template('error.html', message="Password must be at least 4 characters long.")

    # SQL injection check for registration
    combined_input = f"register_username:{username} password:{password}"
    sql_score = sqli_score(combined_input)
    is_malicious = check_for_sqli(combined_input)
    
    if is_malicious:
        # Block IP for registration SQLi attempt
        block_reason = f"SQL injection in registration: {combined_input[:100]}"
        block_ip_address(client_info['ip_address'], client_info['mac_address'], block_reason)
        
        log_security_event(combined_input, "REGISTER_SQLi_BLOCKED_IP_BANNED", sql_score, client_info)
        
        return render_template('blocked.html',
                             ip_address=client_info['ip_address'],
                             reason="SQL injection attempt detected during registration. Your IP has been blocked.",
                             now=datetime.now())

    # Create user account
    hashed_password = generate_password_hash(password)
    conn = get_db_connection()
    if conn is None:
        return render_template('error.html', message="Database unavailable.")

    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password, role) VALUES (%s, %s, 'user')",
            (username, hashed_password)
        )
        conn.commit()
        cursor.close()
        
        log_security_event(f"REGISTER_SUCCESS: {username}", "USER_REGISTERED", 0.0, client_info)
        
        return render_template('error.html', 
                             message="Registration successful! You can now login.",
                             success=True)
        
    except mysql.connector.IntegrityError:
        return render_template('error.html', message="Username already exists.")
    except Exception as e:
        print(f"Registration error: {e}")
        return render_template('error.html', message="Registration failed.")
    finally:
        conn.close()

@app.route('/logout')
def logout():
    """User logout."""
    if 'user_id' in session:
        # Log logout event
        client_info = get_client_info()
        log_security_event(
            f"LOGOUT: {session['username']}", 
            "USER_LOGOUT", 
            0.0,
            client_info
        )
    
    session.clear()
    return redirect('/')

if __name__ == '__main__':
    print("🚀 Starting SQL Injection Detection System...")
    print("📊 Default credentials:")
    print("   Admin: admin / admin123")
    print("   User:  user1 / user123")
    print("🔧 Emergency unblock routes:")
    print("   http://localhost:5000/emergency-unblock")
    print("   http://localhost:5000/nuclear-unblock")
    app.run(debug=True, host='0.0.0.0', port=5000)
