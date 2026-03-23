// Client-side validation functions
const validators = {
    // Check if email contains @ and has valid format
    isValidEmail: (email) => {
        if (!email || email.trim() === '') {
            return { valid: false, message: 'Email is required' };
        }
        
        if (!email.includes('@')) {
            return { valid: false, message: 'Email must contain @' };
        }
        
        // More thorough email validation
        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return { valid: false, message: 'Please enter a valid email address' };
        }
        
        return { valid: true, message: '' };
    },

    // Check if password is at least 8 characters
    isValidPassword: (password) => {
        if (!password || password.trim() === '') {
            return { valid: false, message: 'Password is required' };
        }
        
        if (password.length < 8) {
            return { valid: false, message: 'Password must be at least 8 characters long' };
        }
        
        return { valid: true, message: '' };
    }
};

// DOM elements
const loginForm = document.getElementById('loginForm');
const emailInput = document.getElementById('email');
const passwordInput = document.getElementById('password');
const emailError = document.getElementById('emailError');
const passwordError = document.getElementById('passwordError');
const responseMessage = document.getElementById('responseMessage');

// Real-time validation on input
emailInput.addEventListener('blur', () => {
    validateField(emailInput, emailError, validators.isValidEmail);
});

passwordInput.addEventListener('blur', () => {
    validateField(passwordInput, passwordError, validators.isValidPassword);
});

// Clear error on focus
emailInput.addEventListener('focus', () => {
    clearError(emailInput, emailError);
});

passwordInput.addEventListener('focus', () => {
    clearError(passwordInput, passwordError);
});

// Validate individual field
function validateField(input, errorElement, validator) {
    const result = validator(input.value);
    
    if (!result.valid) {
        input.classList.add('error');
        input.classList.remove('success');
        errorElement.textContent = result.message;
        return false;
    } else {
        input.classList.remove('error');
        input.classList.add('success');
        errorElement.textContent = '';
        return true;
    }
}

// Clear error styling
function clearError(input, errorElement) {
    input.classList.remove('error');
    errorElement.textContent = '';
}

// Show response message
function showMessage(message, isSuccess) {
    responseMessage.textContent = message;
    responseMessage.className = 'response-message ' + (isSuccess ? 'success' : 'error');
    
    // Auto-hide after 5 seconds
    setTimeout(() => {
        responseMessage.style.display = 'none';
    }, 5000);
}

// Handle form submission
loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    
    // Clear previous messages
    responseMessage.style.display = 'none';
    
    // Get form values
    const email = emailInput.value;
    const password = passwordInput.value;
    
    // Validate all fields
    const emailValid = validateField(emailInput, emailError, validators.isValidEmail);
    const passwordValid = validateField(passwordInput, passwordError, validators.isValidPassword);
    
    // Stop if validation fails
    if (!emailValid || !passwordValid) {
        showMessage('Please fix the errors above', false);
        return;
    }
    
    // Prepare data for server
    const loginData = {
        email: email,
        password: password
    };
    
    try {
        // Simulate server request
        // In production, this would be: await fetch('/api/login', { method: 'POST', ... })
        const response = await simulateServerLogin(loginData);
        
        if (response.success) {
            showMessage('✓ Login successful! Redirecting...', true);
            // In production: window.location.href = '/dashboard';
        } else {
            showMessage('✗ ' + response.message, false);
        }
    } catch (error) {
        showMessage('✗ An error occurred. Please try again.', false);
        console.error('Login error:', error);
    }
});

// Simulate server-side login (for demonstration)
async function simulateServerLogin(data) {
    return new Promise((resolve) => {
        setTimeout(() => {
            // This simulates server-side validation
            // In production, the server would:
            // 1. Validate and sanitize inputs
            // 2. Use prepared statements to query database
            // 3. Compare bcrypt hashed passwords
            // 4. Return JWT token or session
            
            // For demo: accept specific credentials
            if (data.email === 'admin@juice-sh.op' && data.password === 'admin123456') {
                resolve({
                    success: true,
                    message: 'Login successful',
                    token: 'demo-jwt-token'
                });
            } else {
                resolve({
                    success: false,
                    message: 'Invalid email or password'
                });
            }
        }, 800);
    });
}

// Additional security: Prevent common XSS attempts
function sanitizeInput(input) {
    const div = document.createElement('div');
    div.textContent = input;
    return div.innerHTML;
}

// Log validation attempts (for educational purposes)
console.log('🔒 Security Features Active:');
console.log('- Client-side validation enabled');
console.log('- Email format checking');
console.log('- Password length requirement (8+ chars)');
console.log('- Ready for server-side prepared statements');
console.log('- Ready for bcrypt password verification');
