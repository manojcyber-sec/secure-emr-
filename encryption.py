from cryptography.fernet import Fernet

# FIXED KEY (generate once and reuse)
key = b'3F0mXJwH6x8YbKpNqR2sT4uV6wXyZ1234567890abcd='
cipher = Fernet(key)

def encrypt_data(data):
    return cipher.encrypt(data.encode()).decode()

def decrypt_data(data):
    return cipher.decrypt(data.encode()).decode()
