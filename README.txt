Manual Setup
============

# Clone or create the project
mkdir cloudflare-dns-bot
cd cloudflare-dns-bot

# Setup backend
mkdir backend
# Copy backend files to backend directory

# Install dependencies
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt

# Set environment variables
cp .env.example .env
# Edit .env with your secrets

# Initialize database
python app.py
# This creates the admin user (admin/admin123)

# Setup frontend
cd ../frontend
# Copy frontend files to frontend directory

# Open frontend in browser: http://localhost:3000



Docker Setup
============

# Create .env file in project root
echo "SECRET_KEY=your-super-secret-key-change-in-production" > .env
echo "JWT_SECRET=your-jwt-secret-key-change-this-too" >> .env

# Build and run with Docker Compose
docker-compose up -d

# Access the application
# Frontend: http://localhost:3000
# Backend API: http://localhost:5000/api/health



Cloudflare API Token Setup
==========================

Go to Cloudflare Dashboard: https://dash.cloudflare.com
Navigate to My Profile → API Tokens
Create a custom token with these permissions:
    Zone.Zone: Read
    Zone.DNS: Edit
Copy the generated token
Add it to the bot via "Add Account" section



Security Recommendations
========================

    Production Deployment:
        Use HTTPS with valid SSL certificate
        Change all default passwords and secrets
        Use environment variables for sensitive data
        Enable secure cookies in production

    Database:
        Use PostgreSQL or MySQL in production
        Regular backups
        Database encryption at rest

    API Security:
        Rate limiting implementation
        IP whitelisting for admin access
        Regular token rotation
        Audit logging enabled

    Additional Security Measures:
        Implement session timeout
        Add brute-force protection
        Regular security updates
        Use Web Application Firewall (WAF)



Features Implemented
====================

    Secure Authentication:
        User registration with strong password hashing
        Two-factor authentication with TOTP
        JWT-based session management

    Cloudflare DNS Management:
        Multiple Cloudflare account support
        Zone and DNS record listing
        Create, update, delete DNS records
        TTL and proxy settings

    Audit Trail:
        Comprehensive logging of all actions
        IP address tracking
        Timestamped activity records

    User Interface:
        Responsive design
        Intuitive dashboard
        QR code generation for 2FA setup
        Real-time feedback
