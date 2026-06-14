import random

def generate_mfa_code():
    return str(random.randint(100000, 999999))

def main():
    print("Multi-Factor Authentication Demo")
    print("=================================")

    # Simulated user database
    users = {
        "user1": "password123",
        "admin": "adminpass"
    }

    # Step 1: Username and Password
    username = input("Enter username: ")
    password = input("Enter password: ")

    if username in users and users[username] == password:
        print("Password correct. Sending MFA code...")

        # Step 2: Generate and "send" MFA code
        mfa_code = generate_mfa_code()
        print(f"MFA code sent to your phone: {mfa_code}")  # In real app, this would be sent via SMS/email

        # Step 3: Verify MFA code
        entered_code = input("Enter the MFA code: ")

        if entered_code == mfa_code:
            print("Login successful! Welcome,", username)
        else:
            print("Invalid MFA code. Login failed.")
    else:
        print("Invalid username or password.")

if __name__ == "__main__":
    main()