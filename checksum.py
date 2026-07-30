import hashlib


def calculate_sha256(filename):

    sha256 = hashlib.sha256()

    with open(filename, "rb") as file:

        while chunk := file.read(4096):
            sha256.update(chunk)

    return sha256.hexdigest()


print("Input file hash:")
print(calculate_sha256("sample_mixed_logs.txt"))

print("\nCSV file hash:")
print(calculate_sha256("sample_clean.csv"))

print("\nJSON file hash:")
print(calculate_sha256("sample_clean.json"))