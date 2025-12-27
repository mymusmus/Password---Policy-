"""
Flask Web Application for Password Policy Enforcer
Connects the HTML frontend with Python backend
Author: Musa Musitongo
Date: December 2025
"""

from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from password_enforcer import PasswordPolicyEnforcer
import os

app = Flask(__name__)
CORS(app)  # Enable CORS for API requests

# Initialize the password enforcer
enforcer = PasswordPolicyEnforcer()

@app.route('/')
def index():
    """Serve the main web interface"""
    return render_template('index.html')

@app.route('/api/validate', methods=['POST'])
def validate_password():
    """
    API endpoint to validate passwords
    Expects JSON: {"password": "...", "username": "..."}
    Returns JSON with validation results
    """
    try:
        data = request.get_json()
        
        if not data or 'password' not in data:
            return jsonify({
                'error': 'Password is required'
            }), 400
        
        password = data['password']
        username = data.get('username', '')
        
        # Validate the password
        is_valid, errors, metrics = enforcer.validate_password(password, username)
        
        # Prepare response
        response = {
            'isValid': is_valid,
            'errors': errors,
            'metrics': {
                'length': metrics['length'],
                'strengthScore': metrics['strength_score'],
                'entropy': metrics['entropy'],
                'passedChecks': metrics['passed_checks'],
                'failedChecks': metrics['failed_checks']
            }
        }
        
        return jsonify(response), 200
        
    except Exception as e:
        return jsonify({
            'error': f'Validation error: {str(e)}'
        }), 500

@app.route('/api/policy', methods=['GET'])
def get_policy():
    """
    API endpoint to get current password policy
    Returns JSON with policy configuration
    """
    try:
        policy = {
            'minLength': enforcer.policy['min_length'],
            'maxLength': enforcer.policy['max_length'],
            'requireUppercase': enforcer.policy['require_uppercase'],
            'requireLowercase': enforcer.policy['require_lowercase'],
            'requireDigits': enforcer.policy['require_digits'],
            'requireSpecial': enforcer.policy['require_special'],
            'specialChars': enforcer.policy['special_chars'],
            'preventCommon': enforcer.policy['prevent_common'],
            'preventSequential': enforcer.policy['prevent_sequential'],
            'preventRepeated': enforcer.policy['prevent_repeated']
        }
        
        return jsonify(policy), 200
        
    except Exception as e:
        return jsonify({
            'error': f'Policy error: {str(e)}'
        }), 500

@app.route('/api/statistics', methods=['GET'])
def get_statistics():
    """
    API endpoint to get validation statistics
    Returns JSON with statistics
    """
    try:
        if not enforcer.validation_history:
            return jsonify({
                'total': 0,
                'valid': 0,
                'invalid': 0,
                'avgScore': 0,
                'avgEntropy': 0
            }), 200
        
        total = len(enforcer.validation_history)
        valid = sum(1 for entry in enforcer.validation_history if entry['is_valid'])
        invalid = total - valid
        avg_score = sum(entry['strength_score'] for entry in enforcer.validation_history) / total
        avg_entropy = sum(entry['entropy'] for entry in enforcer.validation_history) / total
        
        stats = {
            'total': total,
            'valid': valid,
            'invalid': invalid,
            'avgScore': round(avg_score, 1),
            'avgEntropy': round(avg_entropy, 1)
        }
        
        return jsonify(stats), 200
        
    except Exception as e:
        return jsonify({
            'error': f'Statistics error: {str(e)}'
        }), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'Password Policy Enforcer API',
        'version': '1.0.0'
    }), 200

if __name__ == '__main__':
    # Create templates directory if it doesn't exist
    if not os.path.exists('templates'):
        os.makedirs('templates')
    
    print("="*70)
    print("🔐 PASSWORD POLICY ENFORCER - WEB SERVER")
    print("="*70)
    print("\n📡 Starting Flask web server...")
    print("🌐 Open your browser and navigate to: http://localhost:5000")
    print("\n📚 API Endpoints:")
    print("   POST /api/validate    - Validate a password")
    print("   GET  /api/policy      - Get password policy")
    print("   GET  /api/statistics  - Get validation statistics")
    print("   GET  /api/health      - Health check")
    print("\n⌨️  Press CTRL+C to stop the server")
    print("="*70)
    print()
    
    app.run(debug=True, host='0.0.0.0', port=5000)
