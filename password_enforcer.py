"""
Password Policy Enforcer
A production-grade password validation system with comprehensive security checks
Author: [Your Name]
Date: December 2025
"""

import re
import json
import hashlib
from datetime import datetime
from typing import Dict, List, Tuple
import sys

class PasswordPolicyEnforcer:
    """
    Enterprise-grade password policy enforcement system.
    Validates passwords against NIST and industry best practices.
    """
    
    def __init__(self):
        self.policy = {
            "min_length": 12,
            "max_length": 128,
            "require_uppercase": True,
            "require_lowercase": True,
            "require_digits": True,
            "require_special": True,
            "special_chars": "!@#$%^&*()_+-=[]{}|;:,.<>?",
            "prevent_common": True,
            "prevent_sequential": True,
            "prevent_repeated": True
        }
        
        # Common weak passwords (sample list)
        self.common_passwords = {
            "password123", "123456", "qwerty", "admin123", 
            "letmein", "welcome123", "password", "12345678",
            "abc123", "monkey", "1234567890", "football"
        }
        
        # Log file for tracking validation attempts
        self.log_file = "password_validation_log.json"
        self.validation_history = []
    
    def validate_password(self, password: str, username: str = "") -> Tuple[bool, List[str], Dict]:
        """
        Main validation function that checks password against all policy rules.
        
        Args:
            password: The password to validate
            username: Optional username to prevent password reuse
            
        Returns:
            Tuple of (is_valid, error_messages, strength_metrics)
        """
        errors = []
        metrics = {
            "length": len(password),
            "strength_score": 0,
            "entropy": 0,
            "passed_checks": [],
            "failed_checks": []
        }
        
        # Check 1: Length requirements
        if len(password) < self.policy["min_length"]:
            errors.append(f"Password must be at least {self.policy['min_length']} characters long")
            metrics["failed_checks"].append("minimum_length")
        else:
            metrics["passed_checks"].append("minimum_length")
            metrics["strength_score"] += 20
        
        if len(password) > self.policy["max_length"]:
            errors.append(f"Password must not exceed {self.policy['max_length']} characters")
            metrics["failed_checks"].append("maximum_length")
        else:
            metrics["passed_checks"].append("maximum_length")
        
        # Check 2: Character complexity
        if self.policy["require_uppercase"] and not re.search(r'[A-Z]', password):
            errors.append("Password must contain at least one uppercase letter")
            metrics["failed_checks"].append("uppercase")
        else:
            metrics["passed_checks"].append("uppercase")
            metrics["strength_score"] += 15
        
        if self.policy["require_lowercase"] and not re.search(r'[a-z]', password):
            errors.append("Password must contain at least one lowercase letter")
            metrics["failed_checks"].append("lowercase")
        else:
            metrics["passed_checks"].append("lowercase")
            metrics["strength_score"] += 15
        
        if self.policy["require_digits"] and not re.search(r'\d', password):
            errors.append("Password must contain at least one digit")
            metrics["failed_checks"].append("digits")
        else:
            metrics["passed_checks"].append("digits")
            metrics["strength_score"] += 20
        
        if self.policy["require_special"]:
            special_pattern = f"[{re.escape(self.policy['special_chars'])}]"
            if not re.search(special_pattern, password):
                errors.append(f"Password must contain at least one special character: {self.policy['special_chars']}")
                metrics["failed_checks"].append("special_characters")
            else:
                metrics["passed_checks"].append("special_characters")
                metrics["strength_score"] += 30
        
        # Check 3: Common passwords
        if self.policy["prevent_common"] and password.lower() in self.common_passwords:
            errors.append("Password is too common and easily guessable")
            metrics["failed_checks"].append("common_password")
        else:
            metrics["passed_checks"].append("common_password")
        
        # Check 4: Sequential characters (e.g., "123", "abc")
        if self.policy["prevent_sequential"] and self._has_sequential(password):
            errors.append("Password contains sequential characters (e.g., 123, abc)")
            metrics["failed_checks"].append("sequential_characters")
        else:
            metrics["passed_checks"].append("sequential_characters")
        
        # Check 5: Repeated characters (e.g., "aaa", "111")
        if self.policy["prevent_repeated"] and self._has_repeated(password):
            errors.append("Password contains repeated characters (e.g., aaa, 111)")
            metrics["failed_checks"].append("repeated_characters")
        else:
            metrics["passed_checks"].append("repeated_characters")
        
        # Check 6: Username similarity
        if username and username.lower() in password.lower():
            errors.append("Password must not contain your username")
            metrics["failed_checks"].append("username_similarity")
        else:
            metrics["passed_checks"].append("username_similarity")
        
        # Calculate entropy
        metrics["entropy"] = self._calculate_entropy(password)
        
        # Determine overall validity
        is_valid = len(errors) == 0
        
        # Log the attempt
        self._log_validation(password, username, is_valid, errors, metrics)
        
        return is_valid, errors, metrics
    
    def _has_sequential(self, password: str) -> bool:
        """Check for sequential characters (3+ in a row)"""
        sequences = [
            "012345678", "abcdefghijklmnopqrstuvwxyz",
            "987654321", "zyxwvutsrqponmlkjihgfedcba"
        ]
        password_lower = password.lower()
        
        for seq in sequences:
            for i in range(len(seq) - 2):
                if seq[i:i+3] in password_lower:
                    return True
        return False
    
    def _has_repeated(self, password: str) -> bool:
        """Check for repeated characters (3+ same character)"""
        for i in range(len(password) - 2):
            if password[i] == password[i+1] == password[i+2]:
                return True
        return False
    
    def _calculate_entropy(self, password: str) -> float:
        """Calculate password entropy in bits"""
        charset_size = 0
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'\d', password):
            charset_size += 10
        if re.search(f"[{re.escape(self.policy['special_chars'])}]", password):
            charset_size += len(self.policy['special_chars'])
        
        if charset_size == 0:
            return 0
        
        import math
        entropy = len(password) * math.log2(charset_size)
        return round(entropy, 2)
    
    def _log_validation(self, password: str, username: str, is_valid: bool, 
                       errors: List[str], metrics: Dict):
        """Log validation attempt (passwords are hashed for security)"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "password_hash": hashlib.sha256(password.encode()).hexdigest()[:16],
            "username": username,
            "is_valid": is_valid,
            "errors": errors,
            "strength_score": metrics["strength_score"],
            "entropy": metrics["entropy"],
            "length": metrics["length"]
        }
        
        self.validation_history.append(log_entry)
        
        # Write to log file
        try:
            with open(self.log_file, 'a') as f:
                f.write(json.dumps(log_entry) + '\n')
        except Exception as e:
            print(f"Warning: Could not write to log file: {e}")
    
    def get_policy_summary(self) -> str:
        """Return a formatted summary of the current password policy"""
        summary = """
╔══════════════════════════════════════════════════════════════╗
║           PASSWORD POLICY REQUIREMENTS                       ║
╠══════════════════════════════════════════════════════════════╣
║ • Minimum Length: {min_length} characters                    
║ • Maximum Length: {max_length} characters                    
║ • Uppercase Letters: {uppercase}                             
║ • Lowercase Letters: {lowercase}                             
║ • Numbers: {numbers}                                         
║ • Special Characters: {special}                              
║ • Prevent Common Passwords: {common}                         
║ • Prevent Sequential Characters: {sequential}                
║ • Prevent Repeated Characters: {repeated}                    
╚══════════════════════════════════════════════════════════════╝
        """.format(
            min_length=self.policy["min_length"],
            max_length=self.policy["max_length"],
            uppercase="Required" if self.policy["require_uppercase"] else "Optional",
            lowercase="Required" if self.policy["require_lowercase"] else "Optional",
            numbers="Required" if self.policy["require_digits"] else "Optional",
            special="Required" if self.policy["require_special"] else "Optional",
            common="Yes" if self.policy["prevent_common"] else "No",
            sequential="Yes" if self.policy["prevent_sequential"] else "No",
            repeated="Yes" if self.policy["prevent_repeated"] else "No"
        )
        return summary
    
    def generate_report(self) -> str:
        """Generate a validation statistics report"""
        if not self.validation_history:
            return "No validation attempts recorded yet."
        
        total = len(self.validation_history)
        valid = sum(1 for entry in self.validation_history if entry["is_valid"])
        invalid = total - valid
        avg_strength = sum(entry["strength_score"] for entry in self.validation_history) / total
        avg_entropy = sum(entry["entropy"] for entry in self.validation_history) / total
        
        report = f"""
╔══════════════════════════════════════════════════════════════╗
║                  VALIDATION STATISTICS                        ║
╠══════════════════════════════════════════════════════════════╣
║ Total Attempts: {total}
║ Valid Passwords: {valid} ({valid/total*100:.1f}%)
║ Invalid Passwords: {invalid} ({invalid/total*100:.1f}%)
║ Average Strength Score: {avg_strength:.1f}/100
║ Average Entropy: {avg_entropy:.1f} bits
╚══════════════════════════════════════════════════════════════╝
        """
        return report


def interactive_demo():
    """Interactive demonstration mode"""
    enforcer = PasswordPolicyEnforcer()
    
    print("\n" + "="*70)
    print("  PASSWORD POLICY ENFORCER - INTERACTIVE DEMONSTRATION")
    print("="*70)
    print(enforcer.get_policy_summary())
    
    test_passwords = [
        ("weak", "john_doe"),
        ("Pass123", "john_doe"),
        ("SecureP@ssw0rd2024!", "john_doe"),
        ("password123", "admin"),
        ("Abcd1234!!!", "testuser"),
        ("MyS3cur3P@ssw0rd!", "")
    ]
    
    print("\n" + "="*70)
    print("  TESTING SAMPLE PASSWORDS")
    print("="*70)
    
    for idx, (password, username) in enumerate(test_passwords, 1):
        print(f"\n[TEST {idx}] Password: '{password}' | Username: '{username or 'N/A'}'")
        print("-" * 70)
        
        is_valid, errors, metrics = enforcer.validate_password(password, username)
        
        if is_valid:
            print("✓ STATUS: VALID")
            print(f"✓ Strength Score: {metrics['strength_score']}/100")
            print(f"✓ Entropy: {metrics['entropy']} bits")
        else:
            print("✗ STATUS: INVALID")
            print("✗ Errors:")
            for error in errors:
                print(f"  - {error}")
            print(f"  Strength Score: {metrics['strength_score']}/100")
            print(f"  Entropy: {metrics['entropy']} bits")
    
    print("\n" + "="*70)
    print(enforcer.generate_report())
    print("="*70)
    
    # Interactive mode
    print("\n" + "="*70)
    print("  INTERACTIVE MODE")
    print("="*70)
    print("Test your own passwords! (Type 'quit' to exit)\n")
    
    while True:
        try:
            user_password = input("\nEnter password to test: ").strip()
            if user_password.lower() == 'quit':
                print("\nThank you for using Password Policy Enforcer!")
                break
            
            username = input("Enter username (optional): ").strip()
            
            is_valid, errors, metrics = enforcer.validate_password(user_password, username)
            
            print("\n" + "-" * 70)
            if is_valid:
                print("✓ PASSWORD ACCEPTED")
                print(f"✓ Strength Score: {metrics['strength_score']}/100")
                print(f"✓ Entropy: {metrics['entropy']} bits")
                print(f"✓ Passed Checks: {', '.join(metrics['passed_checks'])}")
            else:
                print("✗ PASSWORD REJECTED")
                print("\nErrors found:")
                for error in errors:
                    print(f"  ✗ {error}")
                print(f"\nStrength Score: {metrics['strength_score']}/100")
                print(f"Entropy: {metrics['entropy']} bits")
            print("-" * 70)
            
        except KeyboardInterrupt:
            print("\n\nExiting...")
            break


if __name__ == "__main__":
    interactive_demo()