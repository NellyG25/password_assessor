import re
import math
from typing import Dict, List, Tuple
import argparse
import getpass

class PasswordStrengthAssessor:
    def __init__(self):
        self.common_passwords = {
            'password', '123456', '123456789', 'qwerty', 'abc123', 'password123',
            'admin', 'letmein', 'welcome', 'monkey', '1234567890', 'password1',
            '123123', '1234', '12345', 'dragon', 'master', 'hello', 'freedom',
            'whatever', 'qazwsx', 'trustno1', '123qwe', '1q2w3e4r', 'zxcvbnm',
            'iloveyou', 'starwars', 'football', 'baseball', 'superman'
        }
        
        self.keyboard_patterns = [
            'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
            'qwertyuiop[]', 'asdfghjkl;', 'zxcvbnm,./',
            '1234567890', '0987654321', '1qaz', 'qwe', 'asd', 'zxc'
        ]
        
        self.char_categories = {
            'lowercase': 'abcdefghijklmnopqrstuvwxyz',
            'uppercase': 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
            'numbers': '0123456789',
            'special': '!@#$%^^&*()_+-=[]{}|;:,.<>?/~`'
        }
    
    def calculate_entropy(self, password: str) -> float:
        """Calculate password entropy based on character set size"""
        char_set_size = 0
        
        if any(c in self.char_categories['lowercase'] for c in password):
            char_set_size += 26
        if any(c in self.char_categories['uppercase'] for c in password):
            char_set_size += 26
        if any(c in self.char_categories['numbers'] for c in password):
            char_set_size += 10
        if any(c in self.char_categories['special'] for c in password):
            char_set_size += 32
        
        if char_set_size == 0:
            return 0
        
        entropy = len(password) * math.log2(char_set_size)
        return entropy
    
    def check_common_password(self, password: str) -> bool:
        """Check if password is in common passwords list"""
        return password.lower() in self.common_passwords
    
    def check_keyboard_patterns(self, password: str) -> List[str]:
        """Check for keyboard patterns"""
        found_patterns = []
        password_lower = password.lower()
        
        for pattern in self.keyboard_patterns:
            if pattern in password_lower:
                found_patterns.append(pattern)
        
        # Check for reverse patterns
        for pattern in self.keyboard_patterns:
            reverse_pattern = pattern[::-1]
            if reverse_pattern in password_lower:
                found_patterns.append(f"reverse-{pattern}")
        
        return found_patterns
    
    def check_repeated_chars(self, password: str) -> Dict[str, int]:
        """Check for repeated characters"""
        repeats = {}
        for char in set(password):
            count = password.count(char)
            if count > 1:
                repeats[char] = count
        return repeats
    
    def check_sequential_chars(self, password: str) -> List[str]:
        """Check for sequential characters"""
        sequences = []
        password_lower = password.lower()
        
        # Check for alphabetical sequences
        for i in range(len(password_lower) - 2):
            substr = password_lower[i:i+3]
            if substr in 'abcdefghijklmnopqrstuvwxyz':
                sequences.append(substr)
            if substr in 'zyxwvutsrqponmlkjihgfedcba':
                sequences.append(f"reverse-{substr}")
        
        # Check for numerical sequences
        for i in range(len(password) - 2):
            substr = password[i:i+3]
            if substr.isdigit():
                num = int(substr)
                if num in range(123) or num in range(987, 0, -1):
                    sequences.append(substr)
        
        return sequences
    
    def calculate_base_score(self, password: str) -> Dict[str, any]:
        """Calculate base score from various criteria"""
        score = 0
        feedback = []
        
        # Length scoring
        length = len(password)
        if length < 8:
            score += 5
            feedback.append("❌ Password is too short (minimum 8 characters recommended)")
        elif length < 12:
            score += 15
            feedback.append("⚠️  Password length is acceptable but could be longer")
        elif length < 16:
            score += 25
            feedback.append("✅ Good password length")
        else:
            score += 35
            feedback.append("✅ Excellent password length")
        
        # Character variety scoring
        has_lower = any(c.islower() for c in password)
        has_upper = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in self.char_categories['special'] for c in password)
        
        char_variety_score = 0
        if has_lower:
            char_variety_score += 10
            feedback.append("✅ Contains lowercase letters")
        else:
            feedback.append("❌ Missing lowercase letters")
        
        if has_upper:
            char_variety_score += 10
            feedback.append("✅ Contains uppercase letters")
        else:
            feedback.append("❌ Missing uppercase letters")
        
        if has_digit:
            char_variety_score += 10
            feedback.append("✅ Contains numbers")
        else:
            feedback.append("❌ Missing numbers")
        
        if has_special:
            char_variety_score += 15
            feedback.append("✅ Contains special characters")
        else:
            feedback.append("❌ Missing special characters")
        
        score += char_variety_score
        
        return {
            'score': score,
            'feedback': feedback,
            'has_lower': has_lower,
            'has_upper': has_upper,
            'has_digit': has_digit,
            'has_special': has_special
        }
    
    def calculate_deductions(self, password: str) -> Dict[str, any]:
        """Calculate score deductions for weaknesses"""
        deductions = 0
        feedback = []
        
        # Common password check
        if self.check_common_password(password):
            deductions += 50
            feedback.append("❌ This is a very common password - easily guessable!")
        
        # Keyboard patterns
        patterns = self.check_keyboard_patterns(password)
        if patterns:
            deductions += len(patterns) * 10
            feedback.append(f"❌ Contains keyboard patterns: {', '.join(patterns)}")
        
        # Repeated characters
        repeats = self.check_repeated_chars(password)
        if repeats:
            total_repeats = sum(count - 1 for count in repeats.values())
            deductions += total_repeats * 5
            feedback.append(f"⚠️  Contains repeated characters: {repeats}")
        
        # Sequential characters
        sequences = self.check_sequential_chars(password)
        if sequences:
            deductions += len(sequences) * 8
            feedback.append(f"❌ Contains sequential patterns: {', '.join(sequences)}")
        
        return {
            'deductions': deductions,
            'feedback': feedback
        }
    
    def assess_password(self, password: str) -> Dict[str, any]:
        """Main password assessment function"""
        # Calculate base score
        base_result = self.calculate_base_score(password)
        
        # Calculate deductions
        deduction_result = self.calculate_deductions(password)
        
        # Calculate final score
        final_score = max(0, base_result['score'] - deduction_result['deductions'])
        
        # Calculate entropy
        entropy = self.calculate_entropy(password)
        
        # Determine strength level
        if final_score >= 80:
            strength = "Very Strong"
            color = "🟢"
        elif final_score >= 60:
            strength = "Strong"
            color = "🟡"
        elif final_score >= 40:
            strength = "Moderate"
            color = "🟠"
        elif final_score >= 20:
            strength = "Weak"
            color = "🔴"
        else:
            strength = "Very Weak"
            color = "💀"
        
        # Combine all feedback
        all_feedback = base_result['feedback'] + deduction_result['feedback']
        
        # Time to crack estimate (very rough approximation)
        if entropy < 40:
            crack_time = "Seconds to minutes"
        elif entropy < 60:
            crack_time = "Hours to days"
        elif entropy < 80:
            crack_time = "Weeks to months"
        elif entropy < 100:
            crack_time = "Years to centuries"
        else:
            crack_time = "Centuries to millennia"
        
        return {
            'password': password,
            'strength': strength,
            'score': final_score,
            'max_score': 100,
            'entropy': round(entropy, 2),
            'crack_time': crack_time,
            'color': color,
            'feedback': all_feedback,
            'length': len(password),
            'char_variety': {
                'lowercase': base_result['has_lower'],
                'uppercase': base_result['has_upper'],
                'numbers': base_result['has_digit'],
                'special': base_result['has_special']
            }
        }
    
    def print_assessment(self, result: Dict[str, any]):
        """Print the assessment results to stdout in a human-readable format.
        """
        print()
        print(f"{result['color']}  Password assessment for: {result['password']}")
        print(f"Strength: {result['strength']} ({result['score']}/{result['max_score']})")
        print(f"Entropy: {result['entropy']} bits")
        print(f"Estimated crack time: {result['crack_time']}")
        print(f"Length: {result['length']} characters")
        cv = result['char_variety']
        print("Character variety:")
        print(f"  - Lowercase: {'Yes' if cv['lowercase'] else 'No'}")
        print(f"  - Uppercase: {'Yes' if cv['uppercase'] else 'No'}")
        print(f"  - Numbers:   {'Yes' if cv['numbers'] else 'No'}")
        print(f"  - Special:   {'Yes' if cv['special'] else 'No'}")
        if result['feedback']:
            print()
            print("Feedback and issues:")
            for item in result['feedback']:
                print(f"  - {item}")


def main():
    parser = argparse.ArgumentParser(description='Assess password strength')
    parser.add_argument('password', nargs='?', help='Password to assess')
    args = parser.parse_args()

    if args.password:
        pw = args.password
    else:
        try:
            pw = getpass.getpass('Enter password to assess: ')
        except Exception:
            # Fallback to input if getpass fails (e.g., redirected input)
            pw = input('Enter password to assess: ')

    assessor = PasswordStrengthAssessor()
    result = assessor.assess_password(pw)
    assessor.print_assessment(result)


if __name__ == '__main__':
    main()