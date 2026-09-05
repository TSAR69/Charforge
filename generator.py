import random
import string

GREEN = '\033[92m'
RESET = '\033[0m'

def load_banner():
    with open('banner.txt', 'r') as f:
        return f.read()

def generate_random(length=56):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))

def generate_onion(length=56):
    return generate_random(length) + '.onion'

def generate_custom(prefix):
    random_length = 56 - len(prefix)
    if random_length <= 0:
        return prefix[:56]
    return prefix + generate_random(random_length)

def show_banner():
    print(f"{GREEN}{load_banner()}{RESET}")

def menu():
    show_banner()
    print(f"{GREEN}[1]{RESET} Random characters")
    print(f"{GREEN}[2]{RESET} Random + .onion")
    print(f"{GREEN}[3]{RESET} Custom random")
    print(f"{GREEN}[4]{RESET} Exit")
    print()

def main():
    while True:
        menu()
        choice = input(f"{GREEN}Select option: {RESET}").strip()

        if choice == '1':
            result = generate_random()
            print(f"\n{GREEN}Generated:{RESET} {result}\n")
        elif choice == '2':
            result = generate_onion()
            print(f"\n{GREEN}Generated:{RESET} {result}\n")
        elif choice == '3':
            prefix = input(f"{GREEN}Enter prefix: {RESET}").strip()
            result = generate_custom(prefix)
            print(f"\n{GREEN}Generated:{RESET} {result}\n")
        elif choice == '4':
            print(f"{GREEN}Exiting...{RESET}")
            break
        else:
            print(f"{GREEN}Invalid option!{RESET}\n")
            continue

        again = input(f"{GREEN}Generate another? (y/N): {RESET}").strip().lower()
        if again != 'y':
            print(f"{GREEN}Exiting...{RESET}")
            break
        print()

if __name__ == '__main__':
    main()
