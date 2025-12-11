const API_BASE_URL = 'http://localhost:5000/api';
let currentToken = null;
let currentUserId = null;

// Authentication Functions
async function login() {
    const username = document.getElementById('username').value;
    const password = document.getElementById('password').value;
    
    try {
        const response = await fetch(`${API_BASE_URL}/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentUserId = data.user_id;
            // Show 2FA form
            document.getElementById('login-form').style.display = 'none';
            document.getElementById('2fa-form').style.display = 'block';
        } else {
            alert(data.error || 'Login failed');
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

async function register() {
    const username = document.getElementById('reg-username').value;
    const password = document.getElementById('reg-password').value;
    const confirm = document.getElementById('reg-confirm').value;
    
    if (password !== confirm) {
        alert('Passwords do not match');
        return;
    }
    
    try {
        const response = await fetch(`${API_BASE_URL}/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            // Show QR code for 2FA setup
            const qrContainer = document.getElementById('qr-container');
            qrContainer.innerHTML = `
                <p>Scan this QR code with your authenticator app:</p>
                <img src="data:image/png;base64,${data.qr_code}" alt="QR Code">
                <p><strong>Secret:</strong> ${data.secret}</p>
                <p><small>Save this secret in a safe place!</small></p>
            `;
            
            // Switch to 2FA form
            document.getElementById('register-form').style.display = 'none';
            document.getElementById('2fa-form').style.display = 'block';
        } else {
            alert(data.error || 'Registration failed');
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

async function verify2FA() {
    const token = document.getElementById('2fa-token').value;
    
    if (!currentUserId) {
        alert('Session expired. Please login again.');
        return;
    }
    
    try {
        const response = await fetch(`${API_BASE_URL}/verify-2fa`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: currentUserId, token })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentToken = data.token;
            document.getElementById('current-user').textContent = `Welcome, ${data.user.username}`;
            showDashboard();
            loadAccounts();
            loadAuditLogs();
        } else {
            alert(data.error || '2FA verification failed');
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

async function logout() {
    try {
        await fetch(`${API_BASE_URL}/logout`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${currentToken}`,
                'Content-Type': 'application/json'
            }
        });
        
        currentToken = null;
        currentUserId = null;
        showLogin();
    } catch (error) {
        console.error('Logout error:', error);
        showLogin();
    }
}

// UI Navigation
function showLogin() {
    document.getElementById('login-form').style.display = 'block';
    document.getElementById('register-form').style.display = 'none';
    document.getElementById('2fa-form').style.display = 'none';
    document.getElementById('login-screen').style.display = 'flex';
    document.getElementById('dashboard').style.display = 'none';
}

function showRegister() {
    document.getElementById('login-form').style.display = 'none';
    document.getElementById('register-form').style.display = 'block';
    document.getElementById('2fa-form').style.display = 'none';
}

function showDashboard() {
    document.getElementById('login-screen').style.display = 'none';
    document.getElementById('dashboard').style.display = 'block';
}

function showSection(sectionId) {
    // Hide all sections
    document.querySelectorAll('.content-section').forEach(section => {
        section.style.display = 'none';
    });
    
    // Remove active class from all menu items
    document.querySelectorAll('.menu-item').forEach(item => {
        item.classList.remove('active');
    });
    
    // Show selected section
    document.getElementById(`${sectionId}-section`).style.display = 'block';
    
    // Activate corresponding menu item
    const menuItem = document.querySelector(`.menu-item[onclick="showSection('${sectionId}')"]`);
    if (menuItem) {
        menuItem.classList.add('active');
    }
}

// Cloudflare Account Management
async function addCloudflareAccount() {
    const accountName = document.getElementById('account-name').value;
    const apiToken = document.getElementById('api-token').value;
    const zoneId = document.getElementById('zone-id').value;
    
    if (!accountName || !apiToken) {
        alert('Account name and API token are required');
        return;
    }
    
    try {
        const response = await fetch(`${API_BASE_URL}/cloudflare/accounts`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${currentToken}`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                account_name: accountName,
                api_token: apiToken,
                zone_id: zoneId || null
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            alert('Account added successfully');
            // Clear form
            document.getElementById('account-name').value = '';
            document.getElementById('api-token').value = '';
            document.getElementById('zone-id').value = '';
            
            // Reload accounts
            loadAccounts();
            showSection('accounts');
        } else {
            alert(data.error || 'Failed to add account');
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

async function loadAccounts() {
    try {
        const response = await fetch(`${API_BASE_URL}/cloudflare/accounts`, {
            method: 'GET',
            headers: {
                'Authorization': `Bearer ${currentToken}`
            }
        });
        
        const accounts = await response.json();
        
        if (response.ok) {
            const accountsList = document.getElementById('accounts-list');
            const dnsAccountSelect = document.getElementById('dns-account');
            
            accountsList.innerHTML = '';
            dnsAccountSelect.innerHTML = '<option value="">Select an account</option>';
            
            accounts.forEach(account => {
                // Add to accounts list
                accountsList.innerHTML += `
                    <div class="card">
                        <h3><i class="fas fa-server"></i> ${account.account_name}</h3>
                        <p><strong>Token:</strong> ${account.api_token_masked}</p>
                        <p><strong>Zone:</strong> ${account.zone_name || 'Not set'}</p>
                        <p><strong>Added:</strong> ${new Date(account.created_at).toLocaleDateString()}</p>
                        ${account.is_default ? '<span class="badge">Default</span>' : ''}
                    </div>
                `;
                
                // Add to DNS account select
                const option = document.createElement('option');
                option.value = account.id;
                option.textContent = account.account_name;
                dnsAccountSelect.appendChild(option);
            });
        }
    } catch (error) {
        console.error('Error loading accounts:', error);
    }
}

// DNS Management
async function loadZones() {
    const accountId = document.getElementById('dns-account').value;
    
    if (!accountId) {
        document.getElementById('dns-zone').innerHTML = '<option value="">Select a zone</option>';
        return;
    }
    
    try {
        const response = await fetch(`${API_BASE_URL}/cloudflare/zones?account_id=${accountId}`, {
            method: 'GET',
            headers: {
                'Authorization': `Bearer ${currentToken}`
            }
        });
        
        const zones = await response.json();
        
        if (response.ok) {
            const zoneSelect = document.getElementById('dns-zone');
            zoneSelect.innerHTML = '<option value="">Select a zone</option>';
            
            zones.forEach(zone => {
                const option = document.createElement('option');
                option.value = zone.id;
                option.textContent = `${zone.name} (${zone.status})`;
                zoneSelect.appendChild(option);
            });
        }
    } catch (error) {
        console.error('Error loading zones:', error);
    }
}

async function loadDNSRecords() {
    const accountId = document.getElementById('dns-account').value;
    const zoneId = document.getElementById('dns-zone').value;
    
    if (!accountId || !zoneId) {
        return;
    }
    
    try {
        const response = await fetch(
            `${API_BASE_URL}/cloudflare/dns-records?account_id=${accountId}&zone_id=${zoneId}`,
            {
                method: 'GET',
                headers: {
                    'Authorization': `Bearer ${currentToken}`
                }
            }
        );
        
        const records = await response.json();
        
        if (response.ok) {
            const tbody = document.getElementById('dns-records-body');
            tbody.innerHTML = '';
            
            records.forEach(record => {
                const row = tbody.insertRow();
                row.innerHTML = `
                    <td><span class="record-type">${record.type}</span></td>
                    <td>${record.name}</td>
                    <td>${record.content}</td>
                    <td>${record.ttl}</td>
                    <td>
                        <button onclick="editRecord('${record.id}')" class="btn btn-sm">
                            <i class="fas fa-edit"></i>
                        </button>
                        <button onclick="deleteRecord('${record.id}')" class="btn btn-sm btn-danger">
                            <i class="fas fa-trash"></i>
                        </button>
                    </td>
                `;
            });
        }
    } catch (error) {
        console.error('Error loading DNS records:', error);
    }
}

function showAddRecordForm() {
    document.getElementById('add-record-modal').style.display = 'flex';
}

function closeModal() {
    document.getElementById('add-record-modal').style.display = 'none';
}

async function createDNSRecord() {
    const accountId = document.getElementById('dns-account').value;
    const zoneId = document.getElementById('dns-zone').value;
    
    if (!accountId || !zoneId) {
        alert('Please select an account and zone first');
        return;
    }
    
    const recordData = {
        type: document.getElementById('record-type').value,
        name: document.getElementById('record-name').value,
        content: document.getElementById('record-content').value,
        ttl: parseInt(document.getElementById('record-ttl').value),
        proxied: document.getElementById('record-proxied').checked
    };
    
    try {
        const response = await fetch(`${API_BASE_URL}/cloudflare/dns-records`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${currentToken}`,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                account_id: accountId,
                zone_id: zoneId,
                record_data: recordData
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            alert('DNS record created successfully');
            closeModal();
            loadDNSRecords();
        } else {
            alert(data.error || 'Failed to create DNS record');
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

async function deleteRecord(recordId) {
    if (!confirm('Are you sure you want to delete this DNS record?')) {
        return;
    }
    
    const accountId = document.getElementById('dns-account').value;
    const zoneId = document.getElementById('dns-zone').value;
    
    try {
        const response = await fetch(
            `${API_BASE_URL}/cloudflare/dns-records/${recordId}?account_id=${accountId}&zone_id=${zoneId}`,
            {
                method: 'DELETE',
                headers: {
                    'Authorization': `Bearer ${currentToken}`
                }
            }
        );
        
        if (response.ok) {
            alert('DNS record deleted successfully');
            loadDNSRecords();
        } else {
            const data = await response.json();
            alert(data.error || 'Failed to delete DNS record');
        }
    } catch (error) {
        alert('Network error: ' + error.message);
    }
}

// Audit Logs
async function loadAuditLogs() {
    try {
        const response = await fetch(`${API_BASE_URL}/audit-logs`, {
            method: 'GET',
            headers: {
                'Authorization': `Bearer ${currentToken}`
            }
        });
        
        const logs = await response.json();
        
        if (response.ok) {
            const tbody = document.getElementById('audit-logs-body');
            tbody.innerHTML = '';
            
            logs.forEach(log => {
                const row = tbody.insertRow();
                row.innerHTML = `
                    <td>${new Date(log.timestamp).toLocaleString()}</td>
                    <td><span class="badge">${log.action}</span></td>
                    <td>${log.details}</td>
                    <td>${log.ip_address}</td>
                `;
            });
        }
    } catch (error) {
        console.error('Error loading audit logs:', error);
    }
}

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    showLogin();
});
