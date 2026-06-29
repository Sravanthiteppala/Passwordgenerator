import string
import secrets
import math

def generate_password(length=12, use_upper=True, use_lower=True, use_digits=True, use_symbols=False):
    """
    Generates a cryptographically secure random password based on user preferences.
    """
    # Build the pool of available characters
    chars = ""
    if use_upper:
        chars += string.ascii_uppercase
    if use_lower:
        chars += string.ascii_lowercase
    if use_digits:
        chars += string.digits
    if use_symbols:
        chars += string.punctuation

    # If no character types are selected, default to lowercase
    if not chars:
        print("⚠️ Warning: No character sets selected. Defaulting to lowercase letters.")
        chars = string.ascii_lowercase

    # Ensure the password contains at least one character from each selected set
    # to guarantee structural diversity.
    password_pool = []
    if use_upper and string.ascii_uppercase:
        password_pool.append(secrets.choice(string.ascii_uppercase))
    if use_lower and string.ascii_lowercase:
        password_pool.append(secrets.choice(string.ascii_lowercase))
    if use_digits and string.digits:
        password_pool.append(secrets.choice(string.digits))
    if use_symbols and string.punctuation:
        password_pool.append(secrets.choice(string.punctuation))

    # Fill the rest of the password length from the full character pool
    remaining_length = length - len(password_pool)
    if remaining_length > 0:
        password_pool.extend(secrets.choice(chars) for _ in range(remaining_length))

    # Shuffle the list securely so the guaranteed characters aren't always at the beginning
    secrets.SystemRandom().shuffle(password_pool)
    
    return "".join(password_pool)

def calculate_entropy(password, use_upper, use_lower, use_digits, use_symbols):
    """
    Calculates password strength using information entropy (bits).
    Formula: Entropy = length * log2(pool_size)
    """
    pool_size = 0
    if use_upper: pool_size += 26
    if use_lower: pool_size += 26
    if use_digits: pool_size += 10
    if use_symbols: pool_size += len(string.punctuation)
    
    if pool_size == 0 or len(password) == 0:
        return 0
        
    entropy = len(password) * math.log2(pool_size)
    return entropy

def get_strength_label(entropy):
    """Returns a user-friendly strength classification based on entropy bits."""
    if entropy < 40:
        return "🔴 Weak (Easily crackable)"
    elif entropy < 60:
        return "🟡 Medium (Decent for low-risk accounts)"
    elif entropy < 80:
        return "🟢 Strong (Highly secure)"
    else:
        return "⚡ Excellent (Enterprise grade)"

# --- Quick Test Execution ---
if __name__ == "__main__":
    # Configuration parameters
    LENGTH = 16
    UPPER = True
    LOWER = True
    DIGITS = True
    SYMBOLS = True

    # Execution
    new_password = generate_password(
        length=LENGTH, 
        use_upper=UPPER, 
        use_lower=LOWER, 
        use_digits=DIGITS, 
        use_symbols=SYMBOLS
    )
    
    bits = calculate_entropy(new_password, UPPER, LOWER, DIGITS, SYMBOLS)
    strength = get_strength_label(bits)

    print("=" * 40)
    print("🔐 SECURE PASSWORD GENERATOR")
    print("=" * 40)
    print(f"Generated Password :  {new_password}")
    print(f"Password Length    :  {len(new_password)} characters")
    print(f"Entropy Strength   :  {bits:.1f} bits")
    print(f"Security Rating    :  {strength}")
    print("=" * 40)
