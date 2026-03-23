const express = require('express');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = 3000;

// Security middleware
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
        },
    },
}));

// Rate limiting to prevent brute force
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // limit each IP to 5 requests per windowMs
    message: 'Too many login attempts, please try again later.'
});

app.use(express.json());
app.use(express.static(path.join(__dirname)));

// Initialize SQLite database
const db = new sqlite3.Database(':memory:');

// Create users table with prepared statement
db.serialize(() => {
    db.run(`CREATE TABLE users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    
    // Create a demo user with bcrypt hashed password
    const demoEmail = 'admin@juice-sh.op';
    const demoPassword = 'admin123456';
    
    bcrypt.hash(demoPassword, 12, (err, hash) => {
        if (err) {
            console.error('Error hashing password:', err);
            return;
        }
        
        // Use prepared statement to prevent SQL injection
        const stmt = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)');
        stmt.run(demoEmail, hash, (err) => {
            if (err) {
                console.error('Error creating demo user:', err);
            } else {
                console.log('✓ Demo user created: admin@juice-sh.op / admin123456');
            }
        });
        stmt.finalize();
    });
});

// Input validation and sanitization
function validateEmail(email) {
    if (!email || typeof email !== 'string') {
        return { valid: false, message: 'Email is required' };
    }
    
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return { valid: false, message: 'Invalid email format' };
    }
    
    // Prevent SQL injection patterns
    const sqlInjectionPatterns = /['";\\--]/;
    if (sqlInjectionPatterns.test(email)) {
        return { valid: false, message: 'Invalid characters in email' };
    }
    
    return { valid: true };
}

function validatePassword(password) {
    if (!password || typeof password !== 'string') {
        return { valid: false, message: 'Password is required' };
    }
    
    if (password.length < 8) {
        return { valid: false, message: 'Password must be at least 8 characters' };
    }
    
    return { valid: true };
}

function sanitizeInput(input) {
    if (typeof input !== 'string') return '';
    // Remove any HTML tags and script content
    return input.replace(/<[^>]*>/g, '').trim();
}

// Login endpoint with security measures
app.post('/api/login', loginLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;
        
        // Server-side validation
        const emailValidation = validateEmail(email);
        if (!emailValidation.valid) {
            return res.status(400).json({
                success: false,
                message: emailValidation.message
            });
        }
        
        const passwordValidation = validatePassword(password);
        if (!passwordValidation.valid) {
            return res.status(400).json({
                success: false,
                message: passwordValidation.message
            });
        }
        
        // Sanitize inputs
        const sanitizedEmail = sanitizeInput(email);
        
        // Use prepared statement to prevent SQL injection
        const query = 'SELECT id, email, password_hash FROM users WHERE email = ?';
        
        db.get(query, [sanitizedEmail], async (err, user) => {
            if (err) {
                console.error('Database error:', err);
                return res.status(500).json({
                    success: false,
                    message: 'An error occurred. Please try again.'
                });
            }
            
            if (!user) {
                // Don't reveal whether email exists (prevent user enumeration)
                return res.status(401).json({
                    success: false,
                    message: 'Invalid email or password'
                });
            }
            
            // Compare password with bcrypt hash
            const passwordMatch = await bcrypt.compare(password, user.password_hash);
            
            if (!passwordMatch) {
                return res.status(401).json({
                    success: false,
                    message: 'Invalid email or password'
                });
            }
            
            // Login successful
            // In production: generate JWT token, create session, etc.
            res.json({
                success: true,
                message: 'Login successful',
                user: {
                    id: user.id,
                    email: user.email
                }
            });
        });
        
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred. Please try again.'
        });
    }
});

// Registration endpoint (bonus - also secure)
app.post('/api/register', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        // Validate inputs
        const emailValidation = validateEmail(email);
        if (!emailValidation.valid) {
            return res.status(400).json({
                success: false,
                message: emailValidation.message
            });
        }
        
        const passwordValidation = validatePassword(password);
        if (!passwordValidation.valid) {
            return res.status(400).json({
                success: false,
                message: passwordValidation.message
            });
        }
        
        // Sanitize email
        const sanitizedEmail = sanitizeInput(email);
        
        // Hash password with bcrypt
        const saltRounds = 12;
        const passwordHash = await bcrypt.hash(password, saltRounds);
        
        // Use prepared statement to insert user
        const stmt = db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)');
        
        stmt.run(sanitizedEmail, passwordHash, function(err) {
            if (err) {
                if (err.message.includes('UNIQUE')) {
                    return res.status(409).json({
                        success: false,
                        message: 'Email already registered'
                    });
                }
                return res.status(500).json({
                    success: false,
                    message: 'Registration failed'
                });
            }
            
            res.status(201).json({
                success: true,
                message: 'Registration successful',
                user: {
                    id: this.lastID,
                    email: sanitizedEmail
                }
            });
        });
        
        stmt.finalize();
        
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({
            success: false,
            message: 'An error occurred. Please try again.'
        });
    }
});

// Start server
app.listen(PORT, () => {
    console.log(`\n🔒 Secure Login Server Running`);
    console.log(`📍 http://localhost:${PORT}`);
    console.log(`\n🛡️  Security Features:`);
    console.log('  ✓ Prepared statements (SQL injection prevention)');
    console.log('  ✓ Bcrypt password hashing');
    console.log('  ✓ Input validation & sanitization');
    console.log('  ✓ Rate limiting (5 attempts per 15 min)');
    console.log('  ✓ Helmet.js security headers');
    console.log('  ✓ Content Security Policy');
    console.log(`\n👤 Demo credentials: admin@juice-sh.op / admin123456\n`);
});

// Graceful shutdown
process.on('SIGINT', () => {
    db.close((err) => {
        if (err) {
            console.error('Error closing database:', err);
        }
        console.log('\n✓ Database closed');
        process.exit(0);
    });
});
