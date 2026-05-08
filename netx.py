import random
import sys

def generate_random_ip(a, b, count):
    for _ in range(count):
        c = random.randint(0, 255)
        d = random.randint(0, 255)
        print(f"{a}.{b}.{c}.{d}")

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python generate_ip.py <a> <b> <count>")
        sys.exit(1)
    
    try:
        a = int(sys.argv[1])
        b = int(sys.argv[2])
        count = int(sys.argv[3])
        
        if not (0 <= a <= 255 and 0 <= b <= 255):
            raise ValueError("a and b must be between 0 and 255")
        if count <= 0:
            raise ValueError("count must be a positive integer")
            
        generate_random_ip(a, b, count)
        
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
