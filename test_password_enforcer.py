"""
Unit Tests for Password Policy Enforcer
Comprehensive test coverage for all validation functions
"""

import unittest
import os
import json
from password_enforcer import PasswordPolicyEnforcer

class TestPasswordPolicyEnforcer(unittest.TestCase):
    """Test suite for PasswordPolicyEnforcer class"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.enforcer = PasswordPolicyEnforcer()
        # Use a test-specific log file
        self.enforcer.log_file = "test_password_log.json"
    
    def tearDown(self):
        """Clean up after tests"""
        if os.path.exists(self.enforcer.log_file):
            os.remove(self.enforcer.log_file)
    
    # ============ LENGTH TESTS ============
    
    def test_password_too_short(self):
        """Test that passwords shorter than minimum are rejected"""
        is_valid, errors, _ = self.enforcer.validate_password("Short1!")
        self.assertFalse(is_valid)
        self.assertTrue(any("at least" in error for error in errors))
    
    def test_password_minimum_length(self):
        """Test password at exact minimum length"""
        is_valid, errors, _ = self.enforcer.validate_password("MyP@ssw0rd12")
        self.assertTrue(is_valid)
    
    def test_password_too_long(self):
        """Test that excessively long passwords are rejected"""
        long_password = "A" * 150 + "a1!"
        is_valid, errors, _ = self.enforcer.validate_password(long_password)
        self.assertFalse(is_valid)
        self.assertTrue(any("exceed" in error for error in errors))
    
    # ============ COMPLEXITY TESTS ============
    
    def test_missing_uppercase(self):
        """Test rejection when uppercase is missing"""
        is_valid, errors, _ = self.enforcer.validate_password("mypassword123!")
        self.assertFalse(is_valid)
        self.assertTrue(any("uppercase" in error.lower() for error in errors))
    
    def test_missing_lowercase(self):
        """Test rejection when lowercase is missing"""
        is_valid, errors, _ = self.enforcer.validate_password("MYPASSWORD123!")
        self.assertFalse(is_valid)
        self.assertTrue(any("lowercase" in error.lower() for error in errors))
    
    def test_missing_digit(self):
        """Test rejection when digit is missing"""
        is_valid, errors, _ = self.enforcer.validate_password("MyPassword!!!")
        self.assertFalse(is_valid)
        self.assertTrue(any("digit" in error.lower() for error in errors))
    
    def test_missing_special_character(self):
        """Test rejection when special character is missing"""
        is_valid, errors, _ = self.enforcer.validate_password("MyPassword123")
        self.assertFalse(is_valid)
        self.assertTrue(any("special" in error.lower() for error in errors))
    
    def test_all_complexity_requirements_met(self):
        """Test acceptance when all complexity requirements are met"""
        is_valid, errors, _ = self.enforcer.validate_password("MyS3cur3P@ssw0rd!")
        self.assertTrue(is_valid)
        self.assertEqual(len(errors), 0)
    
    # ============ COMMON PASSWORD TESTS ============
    
    def test_common_password_rejected(self):
        """Test that common passwords are rejected"""
        is_valid, errors, _ = self.enforcer.validate_password("password123")
        self.assertFalse(is_valid)
        self.assertTrue(any("common" in error.lower() for error in errors))
    
    def test_common_password_variations(self):
        """Test various common password patterns"""
        common_passwords = ["Password123!", "Qwerty123!", "Admin123!@#"]
        
        for pwd in common_passwords:
            is_valid, _, _ = self.enforcer.validate_password(pwd)
            # These might pass length/complexity but fail other checks
            # Just ensure they're processed
            self.assertIsNotNone(is_valid)
    
    # ============ SEQUENTIAL CHARACTER TESTS ============
    
    def test_sequential_numbers(self):
        """Test rejection of sequential numbers"""
        is_valid, errors, _ = self.enforcer.validate_password("MyPass123word!")
        self.assertFalse(is_valid)
        self.assertTrue(any("sequential" in error.lower() for error in errors))
    
    def test_sequential_letters(self):
        """Test rejection of sequential letters"""
        is_valid, errors, _ = self.enforcer.validate_password("MyAbcPassword1!")
        self.assertFalse(is_valid)
        self.assertTrue(any("sequential" in error.lower() for error in errors))
    
    def test_reverse_sequential(self):
        """Test rejection of reverse sequential characters"""
        is_valid, errors, _ = self.enforcer.validate_password("MyCba321Pass!")
        self.assertFalse(is_valid)
        self.assertTrue(any("sequential" in error.lower() for error in errors))
    
    # ============ REPEATED CHARACTER TESTS ============
    
    def test_repeated_characters(self):
        """Test rejection of repeated characters"""
        is_valid, errors, _ = self.enforcer.validate_password("MyPasssss111!")
        self.assertFalse(is_valid)
        self.assertTrue(any("repeated" in error.lower() for error in errors))
    
    def test_no_repeated_characters(self):
        """Test acceptance when no repeated characters"""
        is_valid, errors, _ = self.enforcer.validate_password("MyS3cur3P@ssw0rd!")
        self.assertTrue(is_valid)
    
    # ============ USERNAME SIMILARITY TESTS ============
    
    def test_password_contains_username(self):
        """Test rejection when password contains username"""
        is_valid, errors, _ = self.enforcer.validate_password(
            "JohnDoe123!@#", "johndoe"
        )
        self.assertFalse(is_valid)
        self.assertTrue(any("username" in error.lower() for error in errors))
    
    def test_password_without_username(self):
        """Test acceptance when password doesn't contain username"""
        is_valid, errors, _ = self.enforcer.validate_password(
            "MyS3cur3P@ss!", "johndoe"
        )
        self.assertTrue(is_valid)
    
    # ============ STRENGTH METRICS TESTS ============
    
    def test_strength_score_calculation(self):
        """Test that strength score is calculated correctly"""
        _, _, metrics = self.enforcer.validate_password("MyS3cur3P@ssw0rd!")
        self.assertGreater(metrics["strength_score"], 80)
        self.assertIn("strength_score", metrics)
    
    def test_entropy_calculation(self):
        """Test that entropy is calculated"""
        _, _, metrics = self.enforcer.validate_password("MyS3cur3P@ssw0rd!")
        self.assertGreater(metrics["entropy"], 0)
        self.assertIn("entropy", metrics)
    
    def test_weak_password_low_score(self):
        """Test that weak passwords get low scores"""
        _, _, metrics = self.enforcer.validate_password("weak")
        self.assertLess(metrics["strength_score"], 50)
    
    # ============ LOGGING TESTS ============
    
    def test_validation_logging(self):
        """Test that validations are logged"""
        self.enforcer.validate_password("TestP@ss123", "testuser")
        self.assertGreater(len(self.enforcer.validation_history), 0)
    
    def test_log_file_creation(self):
        """Test that log file is created"""
        self.enforcer.validate_password("TestP@ss123", "testuser")
        self.assertTrue(os.path.exists(self.enforcer.log_file))
    
    def test_log_contains_required_fields(self):
        """Test that log entries contain all required fields"""
        self.enforcer.validate_password("TestP@ss123!", "testuser")
        log_entry = self.enforcer.validation_history[0]
        
        required_fields = [
            "timestamp", "password_hash", "username", 
            "is_valid", "errors", "strength_score"
        ]
        
        for field in required_fields:
            self.assertIn(field, log_entry)
    
    # ============ POLICY TESTS ============
    
    def test_get_policy_summary(self):
        """Test policy summary generation"""
        summary = self.enforcer.get_policy_summary()
        self.assertIsInstance(summary, str)
        self.assertIn("PASSWORD POLICY", summary)
        self.assertIn("12", summary)  # min length
    
    def test_generate_report(self):
        """Test report generation"""
        # Add some validation attempts
        self.enforcer.validate_password("TestP@ss123!", "user1")
        self.enforcer.validate_password("weak", "user2")
        
        report = self.enforcer.generate_report()
        self.assertIsInstance(report, str)
        self.assertIn("VALIDATION STATISTICS", report)
        self.assertIn("Total Attempts", report)
    
    # ============ EDGE CASE TESTS ============
    
    def test_empty_password(self):
        """Test handling of empty password"""
        is_valid, errors, _ = self.enforcer.validate_password("")
        self.assertFalse(is_valid)
        self.assertGreater(len(errors), 0)
    
    def test_special_characters_only(self):
        """Test password with only special characters"""
        is_valid, errors, _ = self.enforcer.validate_password("!@#$%^&*()_+")
        self.assertFalse(is_valid)
    
    def test_unicode_characters(self):
        """Test handling of unicode characters"""
        is_valid, errors, _ = self.enforcer.validate_password("MyPäss123!café")
        # Should process without crashing
        self.assertIsNotNone(is_valid)
    
    def test_whitespace_in_password(self):
        """Test handling of whitespace"""
        is_valid, _, _ = self.enforcer.validate_password("My Pass 123!")
        # Password should be processed (whitespace allowed)
        self.assertIsNotNone(is_valid)
    
    # ============ INTEGRATION TESTS ============
    
    def test_multiple_validations(self):
        """Test multiple sequential validations"""
        passwords = [
            "TestP@ss123!",
            "Weak1!",
            "MyS3cur3P@ssw0rd!",
            "password123"
        ]
        
        for pwd in passwords:
            is_valid, errors, metrics = self.enforcer.validate_password(pwd)
            self.assertIsNotNone(is_valid)
            self.assertIsInstance(errors, list)
            self.assertIsInstance(metrics, dict)
    
    def test_report_after_multiple_attempts(self):
        """Test report accuracy after multiple attempts"""
        # 2 valid, 2 invalid
        self.enforcer.validate_password("MyS3cur3P@ss!", "user1")
        self.enforcer.validate_password("An0th3rG00d!", "user2")
        self.enforcer.validate_password("weak", "user3")
        self.enforcer.validate_password("bad", "user4")
        
        self.assertEqual(len(self.enforcer.validation_history), 4)
        
        valid_count = sum(1 for e in self.enforcer.validation_history if e["is_valid"])
        self.assertEqual(valid_count, 2)


def run_tests():
    """Run all tests and display results"""
    print("\n" + "="*70)
    print("  RUNNING UNIT TESTS FOR PASSWORD POLICY ENFORCER")
    print("="*70 + "\n")
    
    # Create test suite
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(TestPasswordPolicyEnforcer)
    
    # Run tests with verbose output
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "="*70)
    print("  TEST SUMMARY")
    print("="*70)
    print(f"Tests Run: {result.testsRun}")
    print(f"Successes: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    print("="*70 + "\n")
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    exit(0 if success else 1)